/** The object every suite works with: sends requests, records answers, and remembers shared fixtures. */
import { describePage, type Browser, type Page } from './page.ts';
import { Normalizer, type Json, type Result, type View } from './record.ts';
import { send, sleep, type Reply, type SendOptions, type Target } from './target.ts';

export interface Suite {
    /** Used with `--only` / `--skip` and as the key in the result file. */
    name: string;
    about: string;
    run(p: Probe): Promise<void>;
}

export interface CheckOptions {
    /** What to record of a successful body. Defaults to the whole body. */
    view?: View;
    /** Bearer token to send instead of the default one for that API; `null` sends none. */
    token?: string | null;
    headers?: Record<string, string>;
    /** Raw request body, to probe malformed payloads. */
    raw?: string;
    /** Recorded as the request body instead of the real one, when that is too large to be useful. */
    label?: unknown;
    /** State to read after the request and record next to the answer. */
    extra?: () => Promise<unknown>;
}

export class Probe {
    readonly target: Target;
    readonly results: Record<string, Result[]> = {};
    /** Trigger bindings that existed before the run; kept in place while probe actions are bound. */
    originalBindings: Json[] = [];
    private readonly normalizer: Normalizer;
    private readonly fixtures = new Map<string, Promise<unknown>>();
    private suite = '';

    constructor(target: Target) {
        this.target = target;
        this.normalizer = new Normalizer(target.base);
    }

    begin(suite: string): void {
        this.suite = suite;
        this.results[suite] = [];
    }

    /** Unrecorded Management API request, for setup and cleanup. */
    mgmt(method: string, path: string, body?: unknown, options: SendOptions = {}): Promise<Reply> {
        return send(this.target, method, `/api/v2${path}`, { token: this.target.token, body, ...options });
    }

    /** Unrecorded Authentication API request (`/oauth/token`, `/userinfo`, ...). */
    auth(method: string, path: string, body?: unknown, options: SendOptions = {}): Promise<Reply> {
        return send(this.target, method, path, { body, ...options });
    }

    /** Recorded Management API request. */
    async check(
        name: string,
        method: string,
        path: string,
        body?: unknown,
        options: CheckOptions = {}
    ): Promise<Reply> {
        const reply = await this.mgmt(method, path, body, sendOptions(options));
        await this.record(
            name,
            { method, path: `/api/v2${path}`, body: options.label ?? options.raw ?? body },
            reply,
            options
        );
        return reply;
    }

    /** Recorded Authentication API request. */
    async checkAuth(
        name: string,
        method: string,
        path: string,
        body?: unknown,
        options: CheckOptions = {}
    ): Promise<Reply> {
        const reply = await this.auth(method, path, body, sendOptions(options));
        await this.record(name, { method, path, body: options.label ?? options.raw ?? body }, reply, options);
        return reply;
    }

    /**
     * Recorded page request: follows redirects with the browser's cookies and records what the page shows
     * (see `describePage`), whatever its status. `form` is posted as a form body.
     */
    async checkPage(
        name: string,
        browser: Browser,
        method: 'GET' | 'POST',
        url: string,
        form?: Record<string, string>,
        options: Pick<CheckOptions, 'extra'> = {}
    ): Promise<Page> {
        const page = await browser.open(method, url, form);
        const path = url.startsWith(this.target.base) ? url.slice(this.target.base.length) : url;
        const body = describePage(page, await this.tenantName());
        // The `state` a page hands to its form differs on every visit.
        const sent = form && 'state' in form ? { ...form, state: '<volatile>' } : form;
        await this.record(name, { method, path, body: sent }, { status: page.status, body }, options);
        return page;
    }

    /** The name pages show for the tenant: its friendly name, or the first label of its host when it has none. */
    tenantName(): Promise<string> {
        return this.memo('tenant-name', async () => {
            const settings = await this.mgmt('GET', '/tenants/settings?fields=friendly_name&include_fields=true');
            const name = (settings.body as { friendly_name?: unknown } | undefined)?.friendly_name;
            return typeof name === 'string' && name ? name : new URL(this.target.base).hostname.split('.')[0]!;
        });
    }

    /** Record an answer obtained some other way, such as one case made of several requests. */
    async record(
        name: string,
        request: Result['request'],
        reply: Pick<Reply, 'status' | 'body'>,
        options: Pick<CheckOptions, 'view' | 'extra'> = {}
    ): Promise<void> {
        const results = this.results[this.suite]!;
        if (results.some((r) => r.case === name)) throw new Error(`Duplicate case name '${name}' in ${this.suite}`);
        const body = reply.status < 400 && options.view ? options.view(reply.body) : reply.body;
        const extra = options.extra ? await options.extra() : undefined;
        results.push({
            case: name,
            request: this.normalizer.apply(request) as Result['request'],
            status: reply.status,
            body: this.normalizer.apply(body),
            ...(extra !== undefined ? { extra: this.normalizer.apply(extra) } : {}),
        });
        console.log(`  ${String(reply.status).padEnd(4)} ${name}`);
    }

    /** Record that a suite could not finish, so the gap is visible in the result file. */
    abort(error: unknown): void {
        const message = error instanceof Error ? error.message : String(error);
        this.results[this.suite]!.push({
            case: 'suite aborted',
            request: { method: '-', path: '-' },
            status: 0,
            body: this.normalizer.apply(message),
        });
        console.error(`  !!   ${this.suite} aborted: ${message}`);
    }

    /** For setup steps: the body when the status is one of `statuses`, an error that aborts the suite otherwise. */
    async must(what: string, reply: Promise<Reply>, ...statuses: number[]): Promise<any> {
        const r = await reply;
        if (!statuses.includes(r.status)) throw new Error(`${what} failed with ${r.status}: ${JSON.stringify(r.body)}`);
        return r.body;
    }

    /** Give a generated identifier a stable label in the recorded output. */
    alias(value: unknown, label: string): void {
        this.normalizer.alias(value, label);
    }

    /** Create a fixture once and share it between suites. */
    memo<T>(key: string, create: () => Promise<T>): Promise<T> {
        if (!this.fixtures.has(key)) this.fixtures.set(key, create());
        return this.fixtures.get(key) as Promise<T>;
    }

    forget(key: string): void {
        this.fixtures.delete(key);
    }

    /** Repeat a read until it satisfies `done`, for state that Auth0 updates asynchronously. */
    async waitFor(
        what: string,
        read: () => Promise<Reply>,
        done: (reply: Reply) => boolean,
        attempts = 30
    ): Promise<Reply> {
        for (let i = 0; i < attempts; i++) {
            const reply = await read();
            if (done(reply)) return reply;
            await sleep(1000);
        }
        throw new Error(`Timed out waiting for ${what}`);
    }
}

function sendOptions(options: CheckOptions): SendOptions {
    return {
        ...(options.token !== undefined ? { token: options.token } : {}),
        ...(options.headers ? { headers: options.headers } : {}),
        ...(options.raw !== undefined ? { raw: options.raw } : {}),
    };
}
