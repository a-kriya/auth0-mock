/** Browser-like requests for the pages a tenant serves as HTML, and the facts worth comparing about a page. */
import { sleep, type Target } from './target.ts';

export interface Page {
    status: number;
    /** Path and query of the page that answered, after redirects inside the target. */
    url: string;
    /** Where the last answer redirects to when that is outside the target, such as a `result_url`. */
    leavesTo?: string;
    html: string;
}

/** Keeps cookies between requests and follows redirects, as the pages rely on both. */
export class Browser {
    private readonly cookies = new Map<string, string>();
    private readonly target: Target;

    constructor(target: Target) {
        this.target = target;
    }

    async open(method: 'GET' | 'POST', url: string, form?: Record<string, string>): Promise<Page> {
        const origin = new URL(this.target.base).origin;
        let next = new URL(url, `${this.target.base}/`);
        let verb: string = method;
        let body = form ? new URLSearchParams(form).toString() : undefined;
        for (let hop = 0; hop < 10; hop++) {
            const res = await this.request(verb, next, body);
            for (const cookie of res.headers.getSetCookie()) this.store(cookie);
            const location = res.headers.get('location');
            if (res.status < 300 || res.status >= 400 || !location) {
                return { status: res.status, url: next.pathname + next.search, html: await res.text() };
            }
            await res.arrayBuffer();
            const to = new URL(location, next);
            if (to.origin !== origin) {
                return { status: res.status, url: next.pathname + next.search, leavesTo: to.toString(), html: '' };
            }
            next = to;
            if (res.status !== 307 && res.status !== 308) {
                verb = 'GET';
                body = undefined;
            }
        }
        // Without the query, which may carry a ticket.
        throw new Error(`Too many redirects from ${new URL(url, `${this.target.base}/`).pathname}`);
    }

    /** Keep a cookie, or drop it when the answer expires it. Paths are not tracked: the pages of one flow share theirs. */
    private store(cookie: string): void {
        const [pair = '', ...settings] = cookie.split(';');
        const at = pair.indexOf('=');
        if (at <= 0) return;
        const name = pair.slice(0, at).trim();
        const expired = settings.some((setting) => {
            const [key = '', value = ''] = setting.split('=');
            if (key.trim().toLowerCase() === 'max-age') return Number(value) <= 0;
            return key.trim().toLowerCase() === 'expires' && Date.parse(value) <= Date.now();
        });
        if (expired) this.cookies.delete(name);
        else this.cookies.set(name, pair.slice(at + 1).trim());
    }

    private async request(method: string, url: URL, body: string | undefined): Promise<Response> {
        const headers: Record<string, string> = { accept: 'text/html' };
        if (this.cookies.size > 0) headers.cookie = [...this.cookies].map(([k, v]) => `${k}=${v}`).join('; ');
        if (body !== undefined) headers['content-type'] = 'application/x-www-form-urlencoded';
        for (let attempt = 0; ; attempt++) {
            if (this.target.delayMs) await sleep(this.target.delayMs);
            const res = await fetch(url, {
                method,
                headers,
                redirect: 'manual',
                ...(body !== undefined ? { body } : {}),
            });
            if (res.status !== 429 || attempt >= 5) return res;
            await res.arrayBuffer();
            await sleep(2000 * (attempt + 1));
        }
    }
}

const ENTITIES: Record<string, string> = {
    amp: '&',
    lt: '<',
    gt: '>',
    quot: '"',
    apos: "'",
    nbsp: ' ',
    lsquo: '\u2018',
    rsquo: '\u2019',
    ldquo: '\u201c',
    rdquo: '\u201d',
    ndash: '\u2013',
    mdash: '\u2014',
    hellip: '\u2026',
};

/** The character of a numeric reference; the reference itself when it names no character. */
function fromCode(code: number, whole: string): string {
    return Number.isInteger(code) && code >= 0 && code <= 0x10ffff ? String.fromCodePoint(code) : whole;
}

function decode(text: string): string {
    return text.replace(/&(#x[0-9a-f]+|#\d+|\w+);/gi, (whole, code: string) => {
        if (code.startsWith('#x') || code.startsWith('#X')) return fromCode(parseInt(code.slice(2), 16), whole);
        if (code.startsWith('#')) return fromCode(Number(code.slice(1)), whole);
        return ENTITIES[code.toLowerCase()] ?? whole;
    });
}

/** The text of a fragment, without its tags. */
const textOf = (html: string) =>
    decode(html.replace(/<[^>]*>/g, ' '))
        .replace(/\s+/g, ' ')
        .trim();

function attributes(tag: string): Record<string, string> {
    const out: Record<string, string> = {};
    for (const match of tag.matchAll(/([\w:-]+)\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'>]+))/g)) {
        out[match[1]!.toLowerCase()] = decode(match[2] ?? match[3] ?? match[4] ?? '');
    }
    return out;
}

/** The page without what a reader never sees. */
const visible = (html: string) =>
    html.replace(/<!--[\s\S]*?-->/g, '').replace(/<(script|style|noscript|svg|head|template)\b[\s\S]*?<\/\1>/gi, '');

/** The content of the element whose opening tag ends at `from`, up to its own closing tag. */
function innerOf(html: string, tag: string, from: number): string {
    const tags = new RegExp(`<(/?)${tag}\\b[^>]*>`, 'gi');
    tags.lastIndex = from;
    let depth = 1;
    for (let match = tags.exec(html); match; match = tags.exec(html)) {
        depth += match[1] ? -1 : 1;
        if (depth === 0) return html.slice(from, match.index);
    }
    return html.slice(from);
}

/** The first form of a page: its opening tag's attributes and what is inside it. */
function firstForm(body: string): { attributes: Record<string, string>; inner: string } | undefined {
    const form = /<form\b([^>]*)>([\s\S]*?)<\/form>/i.exec(body);
    return form ? { attributes: attributes(form[1]!), inner: form[2]! } : undefined;
}

export interface PageForm {
    action: string | undefined;
    /** Hidden inputs, to send back unchanged. */
    hidden: Record<string, string>;
    /** Names of the inputs a user types text into (text, email, ...), in page order. */
    texts: string[];
    /** Names of the password inputs, in page order. */
    passwords: string[];
    /** The submit button's name and value, when it has a name. */
    submit: Record<string, string>;
}

/** What is needed to post the first form of a page; `undefined` when the page has none. */
export function formOf(html: string): PageForm | undefined {
    const form = firstForm(visible(html));
    if (!form) return undefined;
    const hidden: Record<string, string> = {};
    const texts: string[] = [];
    const passwords: string[] = [];
    for (const match of form.inner.matchAll(/<input\b([^>]*)>/gi)) {
        const { name, type = 'text', value = '' } = attributes(match[1]!);
        if (!name) continue;
        if (type === 'hidden') hidden[name] = value;
        else if (type === 'password') passwords.push(name);
        else if (!['checkbox', 'radio', 'submit', 'button', 'file'].includes(type)) texts.push(name);
    }
    const submit: Record<string, string> = {};
    for (const match of form.inner.matchAll(/<button\b([^>]*)>/gi)) {
        const { name, value = '', type = 'submit' } = attributes(match[1]!);
        if (name && type === 'submit' && Object.keys(submit).length === 0) submit[name] = value;
    }
    return { action: form.attributes.action, hidden, texts, passwords, submit };
}

/**
 * A page reduced to what a user and a test can find in it: its title, the text in reading order, the fields
 * and buttons of its first form (all of the page's when it has no form), the links that have text, and the
 * messages in `error-…` elements. Hidden fields are recorded with their values, as they carry what the page
 * tells its script; `state` differs on every visit and is recorded as `<volatile>`. Markup, styling and
 * scripts are left out, so a target that renders the same page differently still compares equal. Text that
 * styling hides is included, such as text for screen readers and messages shown only after a failed check.
 * The tenant's name is recorded as `<tenant>`: at the end of a title (pages that belong to no application)
 * and in the text.
 */
export function describePage(page: Page, tenant: string): Record<string, unknown> {
    const title = /<title[^>]*>([\s\S]*?)<\/title>/i.exec(page.html);
    const body = visible(page.html);
    // The tenant's name on its own, not as the start of another name such as an application's.
    const tenantName = new RegExp(`(?<![\\w-])${tenant.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}(?![\\w-])`, 'g');
    const text = body
        .split(/<[^>]*>/)
        .map((part) => decode(part).replace(/\s+/g, ' ').trim().replace(tenantName, '<tenant>'))
        .filter((part) => part.length > 0);
    const form = firstForm(body);
    const fields = form?.inner ?? body;
    const inputs = [...fields.matchAll(/<input\b([^>]*)>/gi)]
        .map((match) => attributes(match[1]!))
        .filter((input) => input.name)
        .map(({ name, type = 'text', value = '' }) => ({
            name,
            type,
            ...(type === 'hidden' ? { value: name === 'state' ? '<volatile>' : value } : {}),
        }));
    const buttons = [...fields.matchAll(/<button\b([^>]*)>([\s\S]*?)<\/button>/gi)].map((match) => {
        const { name, value, type = 'submit' } = attributes(match[1]!);
        return { text: textOf(match[2]!), type, ...(name ? { name, value: value ?? '' } : {}) };
    });
    // Links without text are decoration, such as Auth0's badge.
    const links = [...body.matchAll(/<a\b([^>]*)>([\s\S]*?)<\/a>/gi)]
        .map((match) => ({ text: textOf(match[2]!), href: attributes(match[1]!).href ?? null }))
        .filter((link) => link.text.length > 0);
    const errors = [...body.matchAll(/<(\w+)\b([^>]*\sid\s*=\s*["']error-[^"']*["'][^>]*)>/gi)].map((match) => {
        const { id, 'data-error-code': code } = attributes(match[2]!);
        const inner = innerOf(body, match[1]!, match.index + match[0].length);
        return { id, ...(code ? { code } : {}), text: textOf(inner) };
    });
    const titleText = title ? textOf(title[1]!) : null;
    return {
        url: page.url,
        ...(page.leavesTo !== undefined ? { leaves_to: page.leavesTo } : {}),
        title: titleText?.endsWith(` | ${tenant}`) ? `${titleText.slice(0, -tenant.length)}<tenant>` : titleText,
        text,
        form:
            form || inputs.length > 0 || buttons.length > 0
                ? { method: form ? (form.attributes.method ?? 'get').toLowerCase() : null, inputs, buttons }
                : null,
        links,
        errors,
    };
}
