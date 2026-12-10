/** Result files, and the normalization that makes a real tenant's answers comparable with the mock's. */
import { existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { dirname } from 'node:path';

export type Json = Record<string, unknown>;

export interface Result {
    case: string;
    request: { method: string; path: string; body?: unknown };
    status: number;
    body: unknown;
    /** State read after the request, such as what was stored. */
    extra?: unknown;
}

export interface ResultFile {
    target: string;
    suites: Record<string, Result[]>;
}

/** Turns a successful response body into what is worth comparing. Error bodies are always recorded whole. */
export type View = (body: unknown) => unknown;

export const isObject = (value: unknown): value is Json =>
    typeof value === 'object' && value !== null && !Array.isArray(value);

/** The body as an object, or an empty object when it is anything else. */
export const obj = (value: unknown): Json => (isObject(value) ? value : {});

const pick = (value: unknown, keys: string[]): unknown =>
    isObject(value) ? Object.fromEntries(keys.filter((k) => k in value).map((k) => [k, value[k]])) : value;

function shapeOf(value: unknown): unknown {
    if (Array.isArray(value)) return value.length > 0 ? [shapeOf(value[0])] : [];
    if (isObject(value)) return Object.fromEntries(Object.entries(value).map(([k, v]) => [k, shapeOf(v)]));
    return value === null ? 'null' : typeof value;
}

/** The payload of a JWT, or `undefined` for anything else (Auth0 issues opaque access tokens without an audience). */
export function decodeJwt(token: unknown): Json | undefined {
    const parts = typeof token === 'string' ? token.split('.') : [];
    if (parts.length !== 3) return undefined;
    try {
        const payload = JSON.parse(Buffer.from(parts[1]!, 'base64url').toString('utf8')) as unknown;
        return isObject(payload) ? payload : undefined;
    } catch {
        return undefined;
    }
}

/** The claims of a JWT without its timestamps, `opaque` for any other token, `absent` when there is none. */
function describeToken(token: unknown): unknown {
    if (typeof token !== 'string') return 'absent';
    const payload = decodeJwt(token);
    if (!payload) return 'opaque';
    const { iat, exp, ...claims } = payload;
    return { ...claims, lifetime: typeof iat === 'number' && typeof exp === 'number' ? exp - iat : null };
}

export const view = {
    /** Only the status matters. */
    ok: (): View => () => '<ok>',
    /** Selected properties of an object. */
    fields:
        (...keys: string[]): View =>
        (body) =>
            pick(body, keys),
    /** Apply a view to every item of an array. */
    each:
        (item: View): View =>
        (body) =>
            Array.isArray(body) ? body.map(item) : body,
    /** Property names and value types, for documents whose values are tenant-specific. */
    shape: (): View => shapeOf,
    /** A token response with the tokens replaced by their claims. */
    tokens: (): View => (body) => {
        if (!isObject(body)) return body;
        const { access_token, id_token, refresh_token, ...rest } = body;
        return {
            ...rest,
            access_token_claims: describeToken(access_token),
            id_token_claims: describeToken(id_token),
            refresh_token_issued: typeof refresh_token === 'string',
        };
    },
};

/** Values that differ on every run or between targets. */
const VOLATILE = new Set([
    'ip',
    'last_ip',
    'user_agent',
    '_id',
    'log_id',
    'session_id',
    'sid',
    'jti',
    'auth_time',
    'nonce',
    'at_hash',
    'c_hash',
    'kid',
    'signing_keys',
    'tenant',
]);
const SECRET = new Set(['access_token', 'id_token', 'refresh_token', 'client_secret', 'password', 'token']);
const ISO_DATE = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d+)?Z$/;
const JWT = /^eyJ[\w-]+\.[\w-]+\.[\w-]*$/;
/**
 * Identifiers the server generates, for values no suite gave a label. The type prefix is kept, so a target
 * that formats an identifier differently still shows up as a difference.
 */
const GENERATED: Array<[RegExp, string]> = [
    [/^auth0\|[0-9a-f]{24}$/, 'auth0|<generated>'],
    [/^[0-9a-f]{24}$/, '<generated>'],
    [/^(rol|con|cgr)_[A-Za-z0-9]{16}$/, '$1_<generated>'],
    [/^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$/, '<uuid>'],
    [/^[A-Za-z0-9]{32}$/, '<generated>'],
];

export class Normalizer {
    private readonly aliases = new Map<string, string>();
    private readonly base: string;
    private readonly host: string;

    constructor(base: string) {
        this.base = base;
        this.host = new URL(base).host;
    }

    /** Replace a generated identifier with a stable label wherever it appears in recorded output. */
    alias(value: unknown, label: string): void {
        if (typeof value !== 'string' || value.length < 6) return;
        this.aliases.set(value, `<${label}>`);
        this.aliases.set(encodeURIComponent(value), `<${label}>`);
    }

    apply(value: unknown, key?: string): unknown {
        if (key !== undefined && value !== null && value !== undefined) {
            if (SECRET.has(key) && typeof value === 'string') return '<redacted>';
            if (VOLATILE.has(key)) return '<volatile>';
        }
        if (typeof value === 'string') return this.text(value);
        if (Array.isArray(value)) return value.map((item) => this.apply(item));
        if (isObject(value)) {
            return Object.fromEntries(Object.entries(value).map(([k, v]) => [this.text(k), this.apply(v, k)]));
        }
        return value;
    }

    private text(value: string): string {
        if (ISO_DATE.test(value)) return '<date>';
        if (JWT.test(value)) return '<jwt>';
        let out = value;
        const longestFirst = [...this.aliases].sort((a, b) => b[0].length - a[0].length);
        for (const [from, to] of longestFirst) out = out.replaceAll(from, to);
        for (const [pattern, to] of GENERATED) if (pattern.test(out)) return out.replace(pattern, to);
        return out
            .replaceAll(this.base, '<base>')
            .replaceAll(encodeURIComponent(this.base), '<base>')
            .replaceAll(this.host, '<host>')
            .replace(/\b(ticket|state)=[\w.~-]+/g, '$1=<volatile>');
    }
}

export function readResults(file: string): ResultFile | undefined {
    if (!existsSync(file)) return undefined;
    const parsed = JSON.parse(readFileSync(file, 'utf8')) as unknown;
    return isObject(parsed) && isObject(parsed.suites) ? (parsed as unknown as ResultFile) : undefined;
}

/** Write the suites that ran. With `keepOthers`, suites already in the file and not run this time are kept. */
export function writeResults(
    file: string,
    target: string,
    suites: Record<string, Result[]>,
    keepOthers: boolean
): void {
    const previous = keepOthers ? readResults(file) : undefined;
    const merged = previous?.target === target ? { ...previous.suites, ...suites } : suites;
    mkdirSync(dirname(file), { recursive: true });
    writeFileSync(file, `${JSON.stringify({ target, suites: merged } satisfies ResultFile, null, 2)}\n`);
}
