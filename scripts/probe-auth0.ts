/**
 * Records how an Auth0-compatible server answers a fixed set of requests, so the mock can be compared with a
 * real tenant. See scripts/probe/README.md.
 *
 *   node scripts/probe-auth0.ts            # the tenant configured in .env.probe -> probe-results/auth0.json
 *   node scripts/probe-auth0.ts --mock     # the mock from this repository      -> probe-results/mock.json
 *   node scripts/probe-diff.ts             # compare the two
 *
 * Options: --only a,b  --skip a,b  --out <file>  --list
 */
import { cleanup, foreignBindings } from './probe/fixtures.ts';
import { Probe } from './probe/probe.ts';
import { writeResults } from './probe/record.ts';
import { suites } from './probe/suites/index.ts';
import { openTarget } from './probe/target.ts';

const args = process.argv.slice(2);
const flag = (name: string) => args.includes(`--${name}`);
const option = (name: string) => {
    const index = args.indexOf(`--${name}`);
    return index >= 0 ? args[index + 1] : undefined;
};
const names = (value: string | undefined) => (value ? value.split(',').map((n) => n.trim()) : undefined);

if (flag('list')) {
    for (const suite of suites) console.log(`${suite.name.padEnd(20)} ${suite.about}`);
    process.exit(0);
}

const only = names(option('only'));
const skip = names(option('skip')) ?? [];
const unknown = [...(only ?? []), ...skip].filter((name) => !suites.some((s) => s.name === name));
if (unknown.length > 0) {
    console.error(`Unknown suite: ${unknown.join(', ')}. Run with --list to see the names.`);
    process.exit(1);
}
const selected = suites.filter((s) => (only ? only.includes(s.name) : true) && !skip.includes(s.name));

const target = await openTarget(flag('mock'));
const outFile = option('out') ?? `probe-results/${target.name}.json`;
const probe = new Probe(target);
console.log(`Probing ${target.base} (${target.name})`);

let aborted = 0;
try {
    probe.originalBindings = await foreignBindings(probe);
    await cleanup(probe);
    for (const suite of selected) {
        console.log(`\n${suite.name}: ${suite.about}`);
        probe.begin(suite.name);
        try {
            await suite.run(probe);
        } catch (error) {
            probe.abort(error);
            aborted++;
        }
    }
} finally {
    await cleanup(probe);
    await target.close();
}

// A partial run keeps the other suites already in the file, so one suite can be repeated on its own.
writeResults(outFile, target.name, probe.results, selected.length < suites.length);
const cases = Object.values(probe.results).reduce((sum, results) => sum + results.length, 0);
console.log(`\n${cases} cases in ${selected.length} suites written to ${outFile}`);
if (aborted > 0) {
    console.error(`${aborted} suite(s) stopped early; see "suite aborted" in the output.`);
    process.exitCode = 1;
}
