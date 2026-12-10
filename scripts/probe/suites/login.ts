import {
    CONNECTION,
    LOGIN_CALLBACK,
    loginClient,
    PASSWORD,
    PASSWORD_REALM,
    passwordClient,
    user,
    userEmail,
    type UserKey,
} from '../fixtures.ts';
import { Browser, formOf } from '../page.ts';
import type { Suite } from '../probe.ts';
import { view } from '../record.ts';

export const login: Suite = {
    name: 'login',
    about: 'Logins that are refused: what the login page does, and which reason a blocked user is given',
    async run(p) {
        const client = await loginClient(p);
        await user(p, 'oauth');
        await user(p, 'blocked', { blocked: true });
        const authorize = `/authorize?${new URLSearchParams({
            response_type: 'code',
            client_id: client.client_id,
            redirect_uri: LOGIN_CALLBACK,
            scope: 'openid',
            state: 'probe',
        }).toString()}`;

        /** Start a login as an application does and submit the login page's form. */
        const logIn = async (name: string, key: UserKey, password: string) => {
            const browser = new Browser(p.target);
            const page = await browser.open('GET', authorize);
            const form = formOf(page.html);
            const [username] = form?.texts ?? [];
            const [secret] = form?.passwords ?? [];
            if (!form || !username || !secret) {
                const body = { not_submitted: 'the page has no login form', page: page.url };
                await p.record(name, { method: 'POST', path: page.url }, { status: page.status, body });
                return;
            }
            const action = new URL(form.action ?? page.url, `${p.target.base}${page.url}`).toString();
            const fields = { ...form.hidden, [username]: userEmail(key), [secret]: password, ...form.submit };
            await p.checkPage(name, browser, 'POST', action, fields);
        };

        await logIn('log in with a wrong password', 'oauth', `${PASSWORD}-wrong`);
        await logIn('log in as a blocked user', 'blocked', PASSWORD);
        await logIn('log in as a blocked user with a wrong password', 'blocked', `${PASSWORD}-wrong`);

        // The password-realm grant, to see that it gives a blocked user the same reasons.
        const web = await passwordClient(p);
        await p.checkAuth(
            'password-realm for a blocked user with a wrong password',
            'POST',
            '/oauth/token',
            {
                grant_type: PASSWORD_REALM,
                realm: CONNECTION,
                ...web,
                username: userEmail('blocked'),
                password: `${PASSWORD}-wrong`,
            },
            { view: view.tokens() }
        );
    },
};
