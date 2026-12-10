import {
    CONNECTION,
    createUser,
    PASSWORD,
    PASSWORD_REALM,
    passwordClient,
    plainConnection,
    policyConnection,
    PREFIX,
    resetClient,
    rulesConnection,
    userEmail,
    userId,
    userPath,
} from '../fixtures.ts';
import { Browser, formOf, type Page } from '../page.ts';
import type { Suite } from '../probe.ts';
import { obj, view, type Json } from '../record.ts';
import { sleep } from '../target.ts';

export const passwordReset: Suite = {
    name: 'password-reset',
    about: 'Password-change ticket pages: the form and its errors, the result, and links that no longer work',
    async run(p) {
        const policy = await policyConnection(p);
        const client = await resetClient(p);
        const ticket = async (body: Json): Promise<string> => {
            const created = await p.must('create ticket', p.mgmt('POST', '/tickets/password-change', body), 201);
            return String(created.ticket);
        };
        const stored = (key: 'reset' | 'reset-blocked') => async () =>
            view.fields('email_verified', 'blocked')((await p.mgmt('GET', userPath(key))).body);
        /**
         * Post the form of `page` with the two password fields filled in. A page without that form is a
         * finding too: it is recorded as such, and the cases after it go on.
         */
        const submit = async (
            name: string,
            browser: Browser,
            page: Page,
            password: string,
            repeated = password,
            extra?: () => Promise<unknown>
        ): Promise<Page> => {
            const form = formOf(page.html);
            const [first, second] = form?.passwords ?? [];
            if (!form || !first || !second) {
                const body = { not_submitted: 'the page has no password form', page: page.url };
                await p.record(name, { method: 'POST', path: page.url }, { status: 0, body });
                return page;
            }
            const action = new URL(form.action ?? page.url, `${p.target.base}${page.url}`).toString();
            const fields = { ...form.hidden, [first]: password, [second]: repeated, ...form.submit };
            return p.checkPage(name, browser, 'POST', action, fields, extra ? { extra } : {});
        };
        /** The page to submit next: the one just shown when it still has the form, the ticket opened again otherwise. */
        const formPage = async (browser: Browser, page: Page, url: string): Promise<Page> =>
            formOf(page.html)?.passwords.length === 2 ? page : browser.open('GET', url);

        // --- An invitation: a ticket for a user who has not verified their email, naming the application ---
        await createUser(p, 'reset', { connection: policy.name, email_verified: false, verify_email: false });
        const invite = {
            user_id: userId('reset'),
            client_id: client.client_id,
            mark_email_as_verified: true,
            includeEmailInRedirect: true,
        };
        const first = await ticket(invite);
        const second = await ticket(invite);
        await p.checkPage('open a ticket after a newer one was issued', new Browser(p.target), 'GET', first);

        const browser = new Browser(p.target);
        let page = await p.checkPage('open a ticket', browser, 'GET', second);
        page = await submit('submit a password of two character types', browser, page, 'aaaaaaa1');
        page = await formPage(browser, page, second);
        page = await submit('submit passwords that differ', browser, page, `${PASSWORD}-1`, `${PASSWORD}-2`);
        page = await formPage(browser, page, second);
        await submit('submit a new password', browser, page, `${PASSWORD}-1`, undefined, stored('reset'));
        await p.checkPage('open a used ticket', new Browser(p.target), 'GET', second);
        const unknown = new URL(second);
        unknown.searchParams.set('ticket', `${PREFIX.replaceAll('-', '')}unknown`);
        await p.checkPage('open an unknown ticket', new Browser(p.target), 'GET', unknown.toString());

        // --- Where the user ends up, depending on what the ticket names ---
        const resultUrl = `https://${PREFIX}.example.com/done`;
        const withUrl = await ticket({ user_id: userId('reset'), result_url: resultUrl, includeEmailInRedirect: true });
        await p.checkPage('open a used ticket after a newer one was issued', new Browser(p.target), 'GET', second);
        const urlBrowser = new Browser(p.target);
        await submit('submit with a result_url', urlBrowser, await urlBrowser.open('GET', withUrl), `${PASSWORD}-2`);
        const bare = await ticket({ user_id: userId('reset') });
        const bareBrowser = new Browser(p.target);
        await submit(
            'submit without a client or result_url',
            bareBrowser,
            await bareBrowser.open('GET', bare),
            `${PASSWORD}-3`
        );

        // --- A blocked user: an application may block a user it removes instead of deleting it ---
        const web = await passwordClient(p);
        await createUser(p, 'reset-blocked', { blocked: true });
        const blocked = await ticket({ user_id: userId('reset-blocked') });
        const blockedBrowser = new Browser(p.target);
        const blockedPage = await p.checkPage('open the ticket of a blocked user', blockedBrowser, 'GET', blocked);
        if (formOf(blockedPage.html)?.passwords.length === 2) {
            await submit(
                'a blocked user submits a new password',
                blockedBrowser,
                blockedPage,
                `${PASSWORD}-1`,
                undefined,
                stored('reset-blocked')
            );
            await p.checkAuth(
                'password-realm login of a blocked user with the new password',
                'POST',
                '/oauth/token',
                {
                    grant_type: PASSWORD_REALM,
                    realm: CONNECTION,
                    ...web,
                    username: userEmail('reset-blocked'),
                    password: `${PASSWORD}-1`,
                },
                { view: view.tokens() }
            );
        }

        // --- The form for other policies: what it tells its script, and a password over the length limit ---
        const rules = await rulesConnection(p);
        await createUser(p, 'reset-rules', { connection: rules.name, password: 'kq7zm4wv' });
        const rulesBrowser = new Browser(p.target);
        const rulesTicket = await ticket({ user_id: userId('reset-rules') });
        const rulesPage = await p.checkPage(
            'open a ticket under a policy with every rule',
            rulesBrowser,
            'GET',
            rulesTicket
        );
        await submit('submit three letters in sequence under that policy', rulesBrowser, rulesPage, 'kq7zm4abc');
        const plain = await plainConnection(p);
        await createUser(p, 'reset-plain', { connection: plain.name });
        const plainBrowser = new Browser(p.target);
        const plainTicket = await ticket({ user_id: userId('reset-plain') });
        const plainPage = await p.checkPage('open a ticket under the default policy', plainBrowser, 'GET', plainTicket);
        await submit('submit 73 characters under the default policy', plainBrowser, plainPage, 'a'.repeat(73));

        // --- A ticket past its lifetime ---
        const shortLived = await p.check('create a ticket that lives one second', 'POST', '/tickets/password-change', {
            user_id: userId('reset'),
            client_id: client.client_id,
            ttl_sec: 1,
        });
        const expired = obj(shortLived.body).ticket;
        if (shortLived.status === 201 && typeof expired === 'string') {
            await sleep(3000);
            await p.checkPage('open an expired ticket', new Browser(p.target), 'GET', expired);
        }
    },
};
