/** Where the probe sends its requests: a real Auth0 tenant, an in-process mock, or a mock that is already running. */
import { existsSync } from 'node:fs';
import { fileURLToPath } from 'node:url';

export interface Reply {
    status: number;
    body: unknown;
    headers: Headers;
}

export interface SendOptions {
    body?: unknown;
    /** Sent as-is instead of `body`, to probe malformed payloads. */
    raw?: string;
    /** Bearer token; `null` or omitted sends none. */
    token?: string | null;
    headers?: Record<string, string>;
}

export interface Target {
    /** Label written to the result file. */
    name: 'auth0' | 'mock';
    /** Origin without a trailing slash. */
    base: string;
    managementAudience: string;
    /** Management API token with every scope. */
    token: string;
    /** The machine-to-machine application the token was issued to, when there is one. */
    clientId?: string;
    /** Pause before each request (the free tier allows about two Management API requests per second). */
    delayMs: number;
    close(): Promise<void>;
}

export const sleep = (ms: number) => new Promise((resolve) => setTimeout(resolve, ms));

export async function send(
    target: Pick<Target, 'base' | 'delayMs'>,
    method: string,
    path: string,
    options: SendOptions = {}
): Promise<Reply> {
    const headers: Record<string, string> = { accept: 'application/json', ...options.headers };
    const payload = options.raw ?? (options.body !== undefined ? JSON.stringify(options.body) : undefined);
    if (payload !== undefined) headers['content-type'] ??= 'application/json';
    if (options.token) headers.authorization = `Bearer ${options.token}`;
    for (let attempt = 0; ; attempt++) {
        if (target.delayMs) await sleep(target.delayMs);
        const res = await fetch(`${target.base}${path}`, {
            method,
            headers,
            redirect: 'manual',
            ...(payload !== undefined ? { body: payload } : {}),
        });
        if (res.status === 429 && attempt < 5) {
            await sleep(2000 * (attempt + 1));
            continue;
        }
        const text = await res.text();
        let body: unknown = text;
        try {
            body = text ? JSON.parse(text) : undefined;
        } catch {
            // keep the raw text
        }
        return { status: res.status, body, headers: res.headers };
    }
}

/** Boot the mock from this repository on a free port. */
async function openInProcessMock(): Promise<Target> {
    const { createAuth0Mock } = await import('../../src/index.ts');
    const token = 'probe-admin-token';
    const mock = await createAuth0Mock({ tls: 'off', port: 0, adminToken: token, logLevel: 'silent' });
    const server = await mock.listen();
    return {
        name: 'mock',
        base: server.url,
        managementAudience: `${server.issuer}api/v2/`,
        token,
        delayMs: 0,
        close: () => server.close(),
    };
}

/**
 * A target described by environment variables, read from the shell or from `.env.probe` at the repository
 * root (the shell wins):
 *  - `AUTH0_DOMAIN`, `AUTH0_CLIENT_ID`, `AUTH0_CLIENT_SECRET`: a tenant and a machine-to-machine application
 *    authorized for every Management API scope.
 *  - `AUTH0_BASE_URL`, `AUTH0_API_TOKEN`: any other server, such as a mock running in Docker.
 */
async function openConfiguredTarget(): Promise<Target> {
    const envFile = fileURLToPath(new URL('../../.env.probe', import.meta.url));
    if (existsSync(envFile)) process.loadEnvFile(envFile);
    const env = process.env;
    const base = (env.AUTH0_BASE_URL || (env.AUTH0_DOMAIN ? `https://${env.AUTH0_DOMAIN}` : '')).replace(/\/$/, '');
    if (!base) throw new Error('Set AUTH0_DOMAIN (in the shell or .env.probe), or pass --mock.');
    const local = /^(localhost|127\.0\.0\.1|\[::1\])(:\d+)?$/.test(new URL(base).host);
    const target: Target = {
        name: local ? 'mock' : 'auth0',
        base,
        managementAudience: env.AUTH0_AUDIENCE || `${base}/api/v2/`,
        token: env.AUTH0_API_TOKEN ?? '',
        delayMs: Number(env.PROBE_DELAY_MS ?? (local ? 0 : 600)),
        close: async () => {},
    };
    if (!target.token) {
        if (!env.AUTH0_CLIENT_ID || !env.AUTH0_CLIENT_SECRET) {
            throw new Error('Set AUTH0_CLIENT_ID and AUTH0_CLIENT_SECRET, or AUTH0_API_TOKEN.');
        }
        const reply = await send(target, 'POST', '/oauth/token', {
            body: {
                grant_type: 'client_credentials',
                client_id: env.AUTH0_CLIENT_ID,
                client_secret: env.AUTH0_CLIENT_SECRET,
                audience: target.managementAudience,
            },
        });
        const token = (reply.body as { access_token?: unknown } | undefined)?.access_token;
        if (reply.status !== 200 || typeof token !== 'string') {
            throw new Error(`Could not get a Management API token (${reply.status}): ${JSON.stringify(reply.body)}`);
        }
        target.token = token;
        target.clientId = env.AUTH0_CLIENT_ID;
    }
    return target;
}

export const openTarget = (useMock: boolean): Promise<Target> =>
    useMock ? openInProcessMock() : openConfiguredTarget();
