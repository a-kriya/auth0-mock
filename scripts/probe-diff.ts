/**
 * Compares two result files written by scripts/probe-auth0.ts and lists where the answers differ.
 *
 *   node scripts/probe-diff.ts [reference.json] [candidate.json]
 *
 * Defaults to probe-results/auth0.json and probe-results/mock.json.
 * Options: --only a,b  (suites)   --summary  (counts only)
 */
import { isObject, readResults, type Result } from './probe/record.ts';

const args = process.argv.slice(2);
const files = args.filter((a, i) => !a.startsWith('--') && args[i - 1] !== '--only');
const onlyIndex = args.indexOf('--only');
const only = onlyIndex >= 0 ? args[onlyIndex + 1]?.split(',') : undefined;
const summaryOnly = args.includes('--summary');

function load(file: string) {
    const results = readResults(file);
    if (!results) {
        console.error(`${file} is missing or was written by an older version of the probe. Run the probe again.`);
        process.exit(1);
    }
    return results;
}
const reference = load(files[0] ?? 'probe-results/auth0.json');
const candidate = load(files[1] ?? 'probe-results/mock.json');

/** Every leaf of a value, keyed by its path. */
function flatten(value: unknown, path: string, out: Map<string, string>): Map<string, string> {
    if (Array.isArray(value) && value.length > 0) value.forEach((item, i) => flatten(item, `${path}[${i}]`, out));
    else if (isObject(value) && Object.keys(value).length > 0) {
        for (const [key, child] of Object.entries(value)) flatten(child, path ? `${path}.${key}` : key, out);
    } else out.set(path, JSON.stringify(value));
    return out;
}

const comparable = (r: Result) => flatten({ status: r.status, body: r.body, extra: r.extra }, '', new Map());
const short = (text: string | undefined) =>
    text === undefined ? '(absent)' : text.length > 240 ? `${text.slice(0, 237)}...` : text;

function differences(a: Result, b: Result): string[] {
    const left = comparable(a);
    const right = comparable(b);
    const lines: string[] = [];
    // When only one side failed, the bodies have nothing in common; show each whole instead of path by path.
    if (a.status >= 400 !== b.status >= 400) {
        for (const [target, r] of [
            [reference.target, a],
            [candidate.target, b],
        ] as const) {
            lines.push(
                `      ${target}: ${r.status} ${short(JSON.stringify(r.status >= 400 ? r.body : (r.extra ?? r.body)))}`
            );
        }
        return lines;
    }
    for (const path of new Set([...left.keys(), ...right.keys()])) {
        if (left.get(path) === right.get(path)) continue;
        lines.push(`      ${path}`);
        lines.push(`        ${reference.target}: ${short(left.get(path))}`);
        lines.push(`        ${candidate.target}: ${short(right.get(path))}`);
    }
    return lines;
}

let totalSame = 0;
let totalDifferent = 0;
let totalUnmatched = 0;
const suiteNames = [...new Set([...Object.keys(reference.suites), ...Object.keys(candidate.suites)])];
for (const suite of suiteNames) {
    if (only && !only.includes(suite)) continue;
    const left = reference.suites[suite] ?? [];
    const right = new Map((candidate.suites[suite] ?? []).map((r) => [r.case, r]));
    const output: string[] = [];
    let same = 0;
    let different = 0;
    let unmatched = 0;
    for (const result of left) {
        const other = right.get(result.case);
        right.delete(result.case);
        if (!other) {
            unmatched++;
            output.push(`  ? ${result.case}: only in ${reference.target}`);
            continue;
        }
        const lines = differences(result, other);
        if (lines.length === 0) same++;
        else {
            different++;
            output.push(`  x ${result.case}`, ...lines);
        }
    }
    for (const name of right.keys()) {
        unmatched++;
        output.push(`  ? ${name}: only in ${candidate.target}`);
    }
    totalSame += same;
    totalDifferent += different;
    totalUnmatched += unmatched;
    const extra = unmatched > 0 ? `, ${unmatched} in one file only` : '';
    console.log(`${suite}: ${same} identical, ${different} different${extra}`);
    if (!summaryOnly && output.length > 0) console.log(`${output.join('\n')}\n`);
}
const unmatchedNote = totalUnmatched > 0 ? `, ${totalUnmatched} in one file only` : '';
console.log(`\nTotal: ${totalSame} identical, ${totalDifferent} different${unmatchedNote}`);
