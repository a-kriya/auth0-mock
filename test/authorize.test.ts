import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import {
    PASSWORD_REALM,
    REALM,
    REDIRECT_URI,
    authorize,
    browserLogin,
    cookieHeader,
    loginState,
    pkce,
    postForm,
    sessionCookies,
    submitLogin,
    type AuthorizeParams,
} from './auth-flows.ts';
import { API_AUDIENCE, PASSWORD, decodeJwt, provisionTenant, startMock, type Harness, type Tenant } from './helpers.ts';

describe('GET /authorize and the login page', () => {
    let h: Harness;
    let t: Tenant;
    beforeAll(async () => {
        h = await startMock();
        t = await provisionTenant(h);
    });
    afterAll(() => h.close());

    const params = (extra: AuthorizeParams = {}): AuthorizeParams => ({
        client_id: t.clients.spa.client_id,
        redirect_uri: REDIRECT_URI,
        response_type: 'code',
        scope: 'openid profile email',
        audience: API_AUDIENCE,
        state: 'client-state',
        ...extra,
    });
    const exchange = (code: string | null, extra: Record<string, unknown> = {}) =>
        h.token({
            grant_type: 'authorization_code',
            client_id: t.clients.spa.client_id,
            code,
            redirect_uri: REDIRECT_URI,
            ...extra,
        });

    it('rejects an unknown client with an HTML error page', async () => {
        const res = await authorize(h, params({ client_id: 'nope' }));
        expect(res.status).toBe(400);
        expect(res.headers.get('content-type')).toContain('text/html');
        const html = await res.text();
        expect(html).toContain('Oops!, something went wrong');
        expect(html).toContain('Unknown client: nope');
    });

    it('rejects a redirect_uri that is not a registered callback', async () => {
        const res = await authorize(h, params({ redirect_uri: 'http://evil.example/cb' }));
        expect(res.status).toBe(400);
        expect(res.headers.get('content-type')).toContain('text/html');
        const html = await res.text();
        expect(html).toContain('Callback URL mismatch');
        expect(html).toContain('http://evil.example/cb is not in the list of allowed callback URLs');
    });

    it('redirects a valid request to the login page', async () => {
        const res = await authorize(h, params());
        expect(res.status).toBe(302);
        expect(res.headers.get('location')).toMatch(/^\/u\/login\?state=[A-Za-z0-9_-]{32}$/);
        expect(sessionCookies(res)).toEqual([]);
    });

    it('renders the login form, prefilled and read-only with a login_hint', async () => {
        const state = loginState(await authorize(h, params({ login_hint: 'alice@example.com' })));
        const res = await h.fetch(`/u/login?state=${encodeURIComponent(state)}`);
        expect(res.status).toBe(200);
        expect(res.headers.get('content-type')).toContain('text/html');
        const html = await res.text();
        expect(html).toContain(
            '<input id="username" name="username" type="text" value="alice@example.com" readonly autocomplete="username">'
        );
        expect(html).toContain('<input id="password" name="password" type="password"');
        expect(html).toContain('<button type="submit" name="action" value="default">');
        expect(html).toContain(`<form method="post" action="/u/login?state=${state}"`);
        expect(html).toContain(`<input type="hidden" name="state" value="${state}">`);
        expect(html).toContain('Example SPA');
        expect(html).not.toContain('error-element-password');

        const plain = await h.fetch(`/u/login?state=${loginState(await authorize(h, params()))}`);
        const plainHtml = await plain.text();
        expect(plainHtml).toContain('<input id="username" name="username" type="text" value="" required');
        expect(plainHtml).not.toContain('readonly');
    });

    it('re-renders the form with an error on a wrong password', async () => {
        const state = loginState(await authorize(h, params()));
        const res = await submitLogin(h, state, 'alice@example.com', 'nope');
        expect(res.status).toBe(400);
        expect(res.headers.get('content-type')).toContain('text/html');
        const html = await res.text();
        expect(html).toContain(
            '<span id="error-element-password" class="error-message" data-error-code="wrong-email-credentials">Wrong email or password</span>'
        );
        expect(html).toContain('value="alice@example.com"');
        expect(html).toContain('class="error"');
        expect(res.headers.get('location')).toBeNull();
        expect(sessionCookies(res)).toEqual([]);

        const unknown = await submitLogin(h, state, 'nobody@example.com', PASSWORD);
        expect(unknown.status).toBe(400);
        expect(await unknown.text()).toContain('Wrong email or password');
    });

    it('sends a blocked user with the right password back to the application', async () => {
        const blocked = await h.mgmt('POST', '/users', {
            connection: REALM,
            email: 'blocked@example.com',
            password: PASSWORD,
            blocked: true,
        });
        expect(blocked.status).toBe(201);

        // With a wrong password the user is only told that it is wrong.
        const wrong = await submitLogin(h, loginState(await authorize(h, params())), 'blocked@example.com', 'nope');
        expect(wrong.status).toBe(400);
        const html = await wrong.text();
        expect(html).toContain(
            '<span id="error-element-username" class="error-message" data-error-code="wrong-email-credentials"></span>'
        );
        expect(html).toContain('Wrong email or password');

        const state = loginState(await authorize(h, params({ state: 'blocked-state' })));
        const res = await submitLogin(h, state, 'blocked@example.com', PASSWORD);
        expect(res.status).toBe(302);
        expect(res.headers.get('location')).toBe(
            `http://localhost:3000/?error=unauthorized&error_description=user%20is%20blocked&state=blocked-state&iss=${encodeURIComponent(h.issuer)}`
        );
        expect(sessionCookies(res)).toEqual([]);
        // The login cannot be tried again with the same form.
        expect((await submitLogin(h, state, 'blocked@example.com', PASSWORD)).status).toBe(400);
    });

    it('redirects with a code, sets a session cookie and exchanges the code with PKCE', async () => {
        const { verifier, challenge } = pkce();
        const login = await browserLogin(
            h,
            params({
                scope: 'openid profile email read:things write:things',
                nonce: 'nonce-1',
                state: 'client-state-42',
                code_challenge: challenge,
                code_challenge_method: 'S256',
            }),
            'alice@example.com',
            PASSWORD
        );
        expect(login.response.status).toBe(302);
        expect(`${login.location.origin}${login.location.pathname}`).toBe('http://localhost:3000/');
        expect([...login.params.keys()].sort()).toEqual(['code', 'state']);
        expect(login.params.get('state')).toBe('client-state-42');
        expect(login.code).toMatch(/^[A-Za-z0-9_-]{43}$/);
        expect(login.sid).toMatch(/^[A-Za-z0-9_-]{32}$/);
        expect(login.response.headers.getSetCookie()).toEqual([
            `auth0-mock.sid=${login.sid}; Path=/; HttpOnly; SameSite=Lax; Max-Age=604800`,
        ]);

        const before = Math.floor(Date.now() / 1000);
        const exchanged = await exchange(login.code, { code_verifier: verifier });
        expect(exchanged.status).toBe(200);
        expect(Object.keys(exchanged.body).sort()).toEqual([
            'access_token',
            'expires_in',
            'id_token',
            'scope',
            'token_type',
        ]);
        expect(exchanged.body).toMatchObject({
            token_type: 'Bearer',
            expires_in: 900,
            scope: 'openid profile email read:things write:things',
        });

        const id = decodeJwt(exchanged.body.id_token);
        expect(id).toMatchObject({
            iss: h.issuer,
            sub: 'auth0|alice',
            aud: t.clients.spa.client_id,
            nonce: 'nonce-1',
            sid: login.sid,
            email: 'alice@example.com',
            name: 'Alice Example',
        });
        expect(id.auth_time).toBeGreaterThan(before - 10);
        expect(id.auth_time).toBeLessThanOrEqual(before + 1);

        const access = decodeJwt(exchanged.body.access_token);
        expect(access).toMatchObject({
            sub: 'auth0|alice',
            sid: login.sid,
            azp: t.clients.spa.client_id,
            aud: [API_AUDIENCE, `${h.issuer}userinfo`],
            scope: 'openid profile email read:things write:things',
        });
        expect([...access.permissions].sort()).toEqual(['admin:things', 'read:things', 'write:things']);
        expect(access.gty).toBeUndefined();
    });

    it('rejects a wrong code_verifier', async () => {
        const { challenge } = pkce();
        const login = await browserLogin(
            h,
            params({ code_challenge: challenge, code_challenge_method: 'S256' }),
            'alice@example.com',
            PASSWORD
        );
        expect(login.code).not.toBeNull();
        const res = await exchange(login.code, { code_verifier: 'not-the-verifier' });
        expect(res.status).toBe(403);
        expect(res.body).toEqual({ error: 'invalid_grant', error_description: 'Failed to verify code verifier' });

        const missing = await browserLogin(
            h,
            params({ code_challenge: challenge, code_challenge_method: 'S256' }),
            'alice@example.com',
            PASSWORD
        );
        const noVerifier = await exchange(missing.code);
        expect(noVerifier.status).toBe(403);
        expect(noVerifier.body).toEqual({
            error: 'invalid_grant',
            error_description: 'Failed to verify code verifier',
        });
    });

    it('rejects a reused code', async () => {
        const login = await browserLogin(h, params(), 'alice@example.com', PASSWORD);
        expect((await exchange(login.code)).status).toBe(200);
        const res = await exchange(login.code);
        expect(res.status).toBe(403);
        expect(res.body).toEqual({ error: 'invalid_grant', error_description: 'Invalid authorization code' });
    });

    it('rejects a mismatched redirect_uri and codes of another client', async () => {
        const login = await browserLogin(h, params(), 'alice@example.com', PASSWORD);
        const res = await exchange(login.code, { redirect_uri: 'http://localhost:3000/callback' });
        expect(res.status).toBe(403);
        expect(res.body).toEqual({ error: 'invalid_grant', error_description: 'Invalid authorization code' });

        const other = await h.mgmt('POST', '/clients', {
            name: 'Other SPA',
            app_type: 'spa',
            grant_types: ['authorization_code'],
        });
        const again = await browserLogin(h, params(), 'alice@example.com', PASSWORD);
        const foreign = await exchange(again.code, { client_id: other.body.client_id });
        expect(foreign.status).toBe(403);
        expect(foreign.body).toEqual({ error: 'invalid_grant', error_description: 'Invalid authorization code' });
    });

    it('answers prompt=none over web_message when a session exists', async () => {
        const login = await browserLogin(h, params(), 'alice@example.com', PASSWORD);
        const res = await authorize(
            h,
            params({ prompt: 'none', response_mode: 'web_message', state: 'silent-1', nonce: 'silent-nonce' }),
            login.sid
        );
        expect(res.status).toBe(200);
        expect(res.headers.get('content-type')).toContain('text/html');
        const html = await res.text();
        expect(html).toContain('"type":"authorization_response"');
        expect(html).toContain('"state":"silent-1"');
        expect(html).toContain('var targetOrigin = "http://localhost:3000"');
        const code = html.match(/"code":"([A-Za-z0-9_-]{43})"/)?.[1];
        expect(code).toBeDefined();

        const exchanged = await exchange(code ?? null);
        expect(exchanged.status).toBe(200);
        expect(decodeJwt(exchanged.body.id_token)).toMatchObject({
            sub: 'auth0|alice',
            sid: login.sid,
            nonce: 'silent-nonce',
        });
    });

    it('redirects prompt=none without a session with login_required', async () => {
        const res = await authorize(h, params({ prompt: 'none', state: 'silent-2' }));
        expect(res.status).toBe(302);
        expect(res.headers.get('location')).toBe(
            'http://localhost:3000/?error=login_required&error_description=Login%20required&state=silent-2'
        );

        const webMessage = await authorize(h, params({ prompt: 'none', response_mode: 'web_message' }));
        expect(webMessage.status).toBe(200);
        expect(await webMessage.text()).toContain('"error":"login_required"');
    });

    it('shows the login page for prompt=login despite a session', async () => {
        const login = await browserLogin(h, params(), 'alice@example.com', PASSWORD);
        const res = await authorize(h, params({ prompt: 'login' }), login.sid);
        expect(res.status).toBe(302);
        expect(res.headers.get('location')).toMatch(/^\/u\/login\?state=/);

        const silent = await authorize(h, params({ state: 'sso' }), login.sid);
        expect(silent.status).toBe(302);
        expect(silent.headers.get('location')).toMatch(/^http:\/\/localhost:3000\/\?code=[A-Za-z0-9_-]{43}&state=sso$/);
    });

    it('delivers the response in the fragment for response_mode=fragment', async () => {
        const login = await browserLogin(
            h,
            params({ response_mode: 'fragment', state: 'frag' }),
            'alice@example.com',
            PASSWORD
        );
        expect(login.response.status).toBe(302);
        expect(login.location.search).toBe('');
        expect(login.location.hash).toMatch(/^#code=[A-Za-z0-9_-]{43}&state=frag$/);
        expect((await exchange(login.code)).status).toBe(200);
    });

    it('returns an auto-submitting form for response_mode=form_post', async () => {
        const login = await browserLogin(
            h,
            params({ response_mode: 'form_post', state: 'form' }),
            'alice@example.com',
            PASSWORD
        );
        expect(login.response.status).toBe(200);
        expect(login.response.headers.get('content-type')).toContain('text/html');
        const html = await login.response.text();
        expect(html).toContain('<body onload="document.forms[0].submit()">');
        expect(html).toContain('<form method="post" action="http://localhost:3000">');
        expect(html).toContain('<input type="hidden" name="state" value="form">');
        const code = html.match(/<input type="hidden" name="code" value="([A-Za-z0-9_-]{43})">/)?.[1];
        expect(code).toBeDefined();
        expect((await exchange(code ?? null)).status).toBe(200);
    });

    it('returns tokens in the fragment for response_type=token id_token', async () => {
        const login = await browserLogin(
            h,
            params({ response_type: 'token id_token', nonce: 'implicit-nonce', scope: 'openid email read:things' }),
            'alice@example.com',
            PASSWORD
        );
        expect(login.response.status).toBe(302);
        expect(login.location.search).toBe('');
        expect([...login.params.keys()].sort()).toEqual([
            'access_token',
            'expires_in',
            'id_token',
            'scope',
            'state',
            'token_type',
        ]);
        expect(login.params.get('token_type')).toBe('Bearer');
        expect(login.params.get('expires_in')).toBe('900');
        expect(login.params.get('scope')).toBe('openid email read:things');
        expect(login.params.get('state')).toBe('client-state');
        const access = decodeJwt(login.params.get('access_token') ?? '');
        expect(access).toMatchObject({
            sub: 'auth0|alice',
            gty: 'implicit',
            sid: login.sid,
            scope: 'openid email read:things',
        });
        const id = decodeJwt(login.params.get('id_token') ?? '');
        expect(id).toMatchObject({
            sub: 'auth0|alice',
            nonce: 'implicit-nonce',
            email: 'alice@example.com',
            sid: login.sid,
        });
        expect(id.name).toBeUndefined();
    });

    it('GET /v2/logout clears the session and honours returnTo', async () => {
        const login = await browserLogin(h, params(), 'alice@example.com', PASSWORD);
        const query = `client_id=${t.clients.spa.client_id}&returnTo=${encodeURIComponent(REDIRECT_URI)}`;
        const res = await h.fetch(`/v2/logout?${query}`, { headers: cookieHeader(login.sid) });
        expect(res.status).toBe(302);
        expect(res.headers.get('location')).toBe(REDIRECT_URI);
        expect(res.headers.getSetCookie()).toEqual(['auth0-mock.sid=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0']);

        const silent = await authorize(h, params({ prompt: 'none', state: 'after-logout' }), login.sid);
        expect(silent.status).toBe(302);
        expect(silent.headers.get('location')).toBe(
            'http://localhost:3000/?error=login_required&error_description=Login%20required&state=after-logout'
        );

        const noReturn = await h.fetch('/v2/logout');
        expect(noReturn.status).toBe(200);
        expect(await noReturn.text()).toContain('You have been logged out.');
    });

    it('rejects a returnTo outside the Allowed Logout URLs', async () => {
        const res = await h.fetch(
            `/v2/logout?client_id=${t.clients.spa.client_id}&returnTo=${encodeURIComponent('http://evil.example/')}`
        );
        expect(res.status).toBe(400);
        expect(res.headers.get('content-type')).toContain('text/plain');
        expect(await res.text()).toBe(
            'The "returnTo" querystring parameter "http://evil.example/" is not defined as a valid URL in "Allowed Logout URLs".'
        );
    });

    it('serves the same logout at /oidc/logout', async () => {
        const login = await browserLogin(h, params(), 'alice@example.com', PASSWORD);
        const ok = await h.fetch(
            `/oidc/logout?client_id=${t.clients.spa.client_id}&post_logout_redirect_uri=${encodeURIComponent(REDIRECT_URI)}`,
            { headers: cookieHeader(login.sid) }
        );
        expect(ok.status).toBe(302);
        expect(ok.headers.get('location')).toBe(REDIRECT_URI);
        expect(sessionCookies(ok)).toEqual(['']);
        const silent = await authorize(h, params({ prompt: 'none' }), login.sid);
        expect(silent.headers.get('location')).toContain('error=login_required');

        const bad = await h.fetch(
            `/oidc/logout?client_id=${t.clients.spa.client_id}&returnTo=${encodeURIComponent('http://evil.example/')}`
        );
        expect(bad.status).toBe(400);
        expect(await bad.text()).toContain('Allowed Logout URLs');
    });

    it('rejects an invalid or expired state on /u/login', async () => {
        const get = await h.fetch('/u/login?state=does-not-exist');
        expect(get.status).toBe(400);
        expect(get.headers.get('content-type')).toContain('text/html');
        expect(await get.text()).toContain('Invalid or expired login transaction (state).');

        const post = await submitLogin(h, 'does-not-exist', 'alice@example.com', PASSWORD);
        expect(post.status).toBe(400);
        expect(await post.text()).toContain('Invalid or expired login transaction (state).');

        const noState = await h.fetch('/u/login');
        expect(noState.status).toBe(400);
    });
});

describe('password-change and email-verification tickets', () => {
    let h: Harness;
    let t: Tenant;
    beforeAll(async () => {
        h = await startMock();
        t = await provisionTenant(h);
    });
    afterAll(() => h.close());

    const login = (username: string, password: string) =>
        h.token({
            grant_type: PASSWORD_REALM,
            client_id: t.clients.spa.client_id,
            realm: REALM,
            username,
            password,
            audience: API_AUDIENCE,
            scope: 'read:things',
        });
    const ticketOf = (url: string) => new URL(url).searchParams.get('ticket') ?? '';

    /** Open a ticket link the way a browser does: the link redirects to the form, which is addressed by `state`. */
    const open = async (ticketUrl: string) => {
        const verify = await h.fetch(`/u/reset-verify?ticket=${ticketOf(ticketUrl)}`);
        const location = verify.headers.get('location') ?? '';
        return { verify, form: location, page: location ? await h.fetch(location) : undefined };
    };
    const submit = (form: string, password: string, repeated = password) =>
        postForm(h, form, { 'password-reset': password, 're-enter-password': repeated, action: 'default' });
    const title = (html: string) => /<title>(.*?)<\/title>/.exec(html)?.[1];

    it('changes the password through a single-use ticket page', async () => {
        const spa = t.clients.spa.client_id;
        await h.mgmt('PATCH', `/clients/${spa}`, { initiate_login_uri: 'https://app.example.com/login' });
        await h.mgmt('PATCH', `/users/${encodeURIComponent(t.users.bob)}`, { email_verified: false });
        const created = await h.mgmt('POST', '/tickets/password-change', {
            user_id: t.users.bob,
            client_id: spa,
            mark_email_as_verified: true,
            includeEmailInRedirect: true,
        });
        expect(created.status).toBe(201);
        expect(created.body.ticket).toMatch(new RegExp(`^${h.issuer}u/reset-verify\\?ticket=[A-Za-z0-9_-]{43}#$`));

        const { verify, form, page } = await open(created.body.ticket);
        expect(verify.status).toBe(302);
        expect(form).toMatch(/^\/u\/reset-password\/change\?state=[A-Za-z0-9_-]{32}$/);
        expect(page?.status).toBe(200);
        expect(page?.headers.get('content-type')).toContain('text/html');
        const html = (await page?.text()) ?? '';
        expect(title(html)).toBe('Reset your password | Example SPA');
        expect(html).toContain('<form method="POST" data-form-primary="true">');
        expect(html).toMatch(/<input [^>]*id="password-reset" type="password"[^>]* name="password-reset">/);
        expect(html).toMatch(/<input [^>]*id="re-enter-password" type="password"[^>]* name="re-enter-password">/);
        expect(html).toContain('<input type="hidden" name="passwordPolicy.isFlexible" value="false">');
        expect(html).toContain('<input type="hidden" name="strengthPolicy" value="good">');
        expect(html).toContain('<input type="hidden" name="complexityOptions.minLength" value="8">');
        expect(html).toContain('<span aria-hidden="true">At least 8 characters</span>');
        expect(html).toContain('<span aria-hidden="true">At least 3 of the following:</span>');
        expect(html).toContain(
            '<button type="submit" value="default" data-action-button-primary="true" name="action">'
        );
        expect(html).not.toContain('bob@example.com');

        const mismatch = await submit(form, 'NewPassw0rd!', 'Different0!');
        expect(mismatch.status).toBe(400);
        const mismatchHtml = await mismatch.text();
        expect(mismatchHtml).toContain(
            '<span id="error-element-password-reset" class="ulp-input-error-message screen-reader-only" data-error-code="password-mismatch">Passwords don&#39;t match</span>'
        );
        expect(mismatchHtml).toContain(
            '<span id="error-element-re-enter-password" class="ulp-input-error-message" data-error-code="password-mismatch">Passwords don&#39;t match</span>'
        );

        // Eight characters of two types: the `good` policy asks for three of the four.
        const weak = await submit(form, 'aaaaaaa1');
        expect(weak.status).toBe(400);
        expect(await weak.text()).toContain(
            '<span id="error-element-re-enter-password" class="ulp-input-error-message" data-error-code="password-policy-not-conformant">The password is too weak</span>'
        );

        const done = await submit(form, 'NewPassw0rd');
        expect(done.status).toBe(200);
        const doneHtml = await done.text();
        expect(title(doneHtml)).toBe('Password reset successful | Example SPA');
        expect(doneHtml).toContain('<h1>Password Changed!</h1>');
        expect(doneHtml).toContain('Your password has been changed successfully.');
        expect(doneHtml).toContain(
            `<a class="button" href="https://app.example.com/login?iss=${encodeURIComponent(h.issuer)}">Back to Example SPA</a>`
        );

        expect((await login('bob@example.com', 'NewPassw0rd')).status).toBe(200);
        const old = await login('bob@example.com', PASSWORD);
        expect(old.status).toBe(403);
        expect(old.body).toEqual({ error: 'invalid_grant', error_description: 'Wrong email or password.' });

        const user = await h.mgmt('GET', `/users/${encodeURIComponent(t.users.bob)}`);
        expect(user.body.email_verified).toBe(true);
        expect(user.body.last_password_reset).toEqual(expect.any(String));

        const reused = await open(created.body.ticket);
        expect(reused.verify.status).toBe(200);
        const reusedHtml = await reused.verify.text();
        expect(title(reusedHtml)).toBe('Password reset error | Example SPA');
        expect(reusedHtml).toContain('<h1>Invalid Link</h1>');
        expect(reusedHtml).toContain('This link has already been used.');
        expect(reusedHtml).toContain('>Back to Example SPA</a>');
        const reusedPost = await submit(form, 'Another0ne!');
        expect(reusedPost.status).toBe(200);
        expect(await reusedPost.text()).toContain('<h1>Invalid Link</h1>');
        expect((await login('bob@example.com', 'Another0ne!')).status).toBe(403);
    });

    it('forgets the earlier tickets of a user when a new one is issued', async () => {
        const body = { user_id: t.users.alice, client_id: t.clients.spa.client_id };
        const first = await h.mgmt('POST', '/tickets/password-change', body);
        const second = await h.mgmt('POST', '/tickets/password-change', body);

        // The older link answers like one that never existed: no application is named and none is linked.
        const stale = await open(first.body.ticket);
        expect(stale.verify.status).toBe(200);
        const html = await stale.verify.text();
        expect(title(html)).toBe('Password reset error | auth0-mock');
        expect(html).toContain('<h1>Link Expired</h1>');
        expect(html).toContain(
            'To reset your password, return to the login page and select &quot;Forgot Your Password&quot; to send a new email.'
        );
        expect(html).not.toContain('Back to');

        const current = await open(second.body.ticket);
        expect(current.verify.status).toBe(302);
        expect(current.page?.status).toBe(200);
    });

    it('answers Link Expired for unknown tickets, tickets for another purpose and tickets past their lifetime', async () => {
        const unknown = await h.fetch('/u/reset-verify?ticket=nope');
        expect(unknown.status).toBe(200);
        const unknownHtml = await unknown.text();
        expect(title(unknownHtml)).toBe('Password reset error | auth0-mock');
        expect(unknownHtml).toContain('<h1>Link Expired</h1>');

        const verification = await h.mgmt('POST', '/tickets/email-verification', { user_id: t.users.alice });
        expect(verification.status).toBe(201);
        const wrongPurpose = await h.fetch(`/u/reset-verify?ticket=${ticketOf(verification.body.ticket)}`);
        expect(wrongPurpose.status).toBe(200);
        expect(await wrongPurpose.text()).toContain('<h1>Link Expired</h1>');

        const unknownState = await h.fetch('/u/reset-password/change?state=nope');
        expect(unknownState.status).toBe(200);
        expect(await unknownState.text()).toContain('<h1>Link Expired</h1>');

        const shortLived = await h.mgmt('POST', '/tickets/password-change', {
            user_id: t.users.alice,
            client_id: t.clients.spa.client_id,
            ttl_sec: 1,
        });
        await new Promise((resolve) => setTimeout(resolve, 1100));
        const expired = await open(shortLived.body.ticket);
        expect(expired.verify.status).toBe(200);
        const expiredHtml = await expired.verify.text();
        // The ticket still exists, so the page names its application.
        expect(title(expiredHtml)).toBe('Password reset error | Example SPA');
        expect(expiredHtml).toContain('<h1>Link Expired</h1>');
    });

    it('does not use result_url, and names All Applications for a ticket without a client', async () => {
        const created = await h.mgmt('POST', '/tickets/password-change', {
            user_id: t.users.alice,
            result_url: 'http://localhost:3000/done',
            includeEmailInRedirect: true,
        });
        const { form, page } = await open(created.body.ticket);
        expect(title((await page?.text()) ?? '')).toBe('Reset your password | All Applications');
        const done = await submit(form, 'Alice!Passw0rd');
        expect(done.status).toBe(200);
        expect(done.headers.get('location')).toBeNull();
        const html = await done.text();
        expect(title(html)).toBe('Password reset successful | All Applications');
        expect(html).toContain('<h1>Password Changed!</h1>');
        expect(html).not.toContain('<a ');
    });

    it('lets a blocked user set a password without unblocking them', async () => {
        const dave = await h.mgmt('POST', '/users', {
            connection: REALM,
            email: 'dave@example.com',
            password: PASSWORD,
            blocked: true,
        });
        const created = await h.mgmt('POST', '/tickets/password-change', { user_id: dave.body.user_id });
        const { form, page } = await open(created.body.ticket);
        expect(page?.status).toBe(200);
        expect((await submit(form, 'Dave!Passw0rd')).status).toBe(200);

        const user = await h.mgmt('GET', `/users/${encodeURIComponent(dave.body.user_id)}`);
        expect(user.body.blocked).toBe(true);
        expect(user.body.last_password_reset).toEqual(expect.any(String));
        const denied = await login('dave@example.com', 'Dave!Passw0rd');
        expect(denied.status).toBe(403);
        expect(denied.body).toEqual({ error: 'invalid_grant', error_description: 'user is blocked' });
        // Only the right password is told about the block, so this shows the old one no longer is.
        expect((await login('dave@example.com', PASSWORD)).body).toEqual({
            error: 'invalid_grant',
            error_description: 'Wrong email or password.',
        });
    });

    /** A user of their own for a test, so its tickets and password do not depend on other tests. */
    const newUser = async (name: string, extra: Record<string, unknown> = {}) => {
        const created = await h.mgmt('POST', '/users', {
            connection: REALM,
            email: `${name}@example.com`,
            password: PASSWORD,
            ...extra,
        });
        expect(created.status).toBe(201);
        return { id: String(created.body.user_id), email: `${name}@example.com` };
    };
    const ticketFor = async (userId: string, extra: Record<string, unknown> = {}) => {
        const created = await h.mgmt('POST', '/tickets/password-change', { user_id: userId, ...extra });
        expect(created.status).toBe(201);
        return String(created.body.ticket);
    };

    it('keeps the tickets of other users and tickets for another purpose when a new one is issued', async () => {
        const erin = await newUser('erin', { email_verified: false });
        const frank = await newUser('frank');
        const franks = await ticketFor(frank.id);
        const verification = await h.mgmt('POST', '/tickets/email-verification', { user_id: erin.id });
        await ticketFor(erin.id);
        await ticketFor(erin.id);

        expect((await open(franks)).verify.status).toBe(302);
        const verified = await h.fetch(`/u/email-verification?ticket=${ticketOf(verification.body.ticket)}`);
        expect(verified.status).toBe(200);
        expect((await h.mgmt('GET', `/users/${encodeURIComponent(erin.id)}`)).body.email_verified).toBe(true);
    });

    it('forgets a used ticket too when a new one is issued', async () => {
        const gina = await newUser('gina');
        const used = await ticketFor(gina.id, { client_id: t.clients.spa.client_id });
        expect((await submit((await open(used)).form, 'Gina!Passw0rd')).status).toBe(200);
        expect(await (await open(used)).verify.text()).toContain('<h1>Invalid Link</h1>');

        await ticketFor(gina.id);
        const html = await (await open(used)).verify.text();
        expect(title(html)).toBe('Password reset error | auth0-mock');
        expect(html).toContain('<h1>Link Expired</h1>');
    });

    it('keeps the earlier ticket when a request for a new one is refused', async () => {
        const hana = await newUser('hana');
        const earlier = await ticketFor(hana.id);
        const refused = await h.mgmt('POST', '/tickets/password-change', { user_id: hana.id, result_url: 123 });
        expect(refused.status).toBe(400);
        const both = await h.mgmt('POST', '/tickets/password-change', {
            user_id: hana.id,
            client_id: t.clients.spa.client_id,
            result_url: 'http://localhost:3000/done',
        });
        expect(both.status).toBe(400);

        expect((await open(earlier)).verify.status).toBe(302);
    });

    it('stops a form that is already open once its ticket is replaced or past its lifetime', async () => {
        const ivan = await newUser('ivan');
        const replaced = await open(await ticketFor(ivan.id));
        expect(replaced.page?.status).toBe(200);
        await ticketFor(ivan.id);
        expect(await (await h.fetch(replaced.form)).text()).toContain('<h1>Link Expired</h1>');
        const late = await submit(replaced.form, 'Ivan!Passw0rd');
        expect(late.status).toBe(200);
        expect(await late.text()).toContain('<h1>Link Expired</h1>');

        const shortLived = await open(await ticketFor(ivan.id, { ttl_sec: 1 }));
        expect(shortLived.page?.status).toBe(200);
        await new Promise((resolve) => setTimeout(resolve, 1100));
        expect(await (await h.fetch(shortLived.form)).text()).toContain('<h1>Link Expired</h1>');
        expect(await (await submit(shortLived.form, 'Ivan!Passw0rd')).text()).toContain('<h1>Link Expired</h1>');

        expect((await login(ivan.email, 'Ivan!Passw0rd')).status).toBe(403);
        expect((await login(ivan.email, PASSWORD)).status).toBe(200);
    });

    it('removes the tickets of a user with the user', async () => {
        const first = await h.mgmt('POST', '/users', {
            connection: REALM,
            user_id: 'reused-id',
            email: 'judy@example.com',
            password: PASSWORD,
        });
        const { form } = await open(await ticketFor(first.body.user_id, { mark_email_as_verified: true }));
        expect((await h.mgmt('DELETE', `/users/${encodeURIComponent(first.body.user_id)}`)).status).toBe(204);
        // Another person who gets the same identifier must not be reachable through the old link.
        const second = await h.mgmt('POST', '/users', {
            connection: REALM,
            user_id: 'reused-id',
            email: 'judy@example.com',
            password: PASSWORD,
            email_verified: false,
        });
        expect(second.body.user_id).toBe(first.body.user_id);

        const late = await submit(form, 'Judy!Passw0rd');
        expect(late.status).toBe(200);
        expect(await late.text()).toContain('<h1>Link Expired</h1>');
        expect((await h.mgmt('GET', `/users/${encodeURIComponent(second.body.user_id)}`)).body.email_verified).toBe(
            false
        );
        expect((await login('judy@example.com', PASSWORD)).status).toBe(200);
        expect(h.mock.store.passwordResets.has(new URL(form, h.base).searchParams.get('state') ?? '')).toBe(false);
    });

    it('marks the email as verified only when the ticket asks for it', async () => {
        const kim = await newUser('kim', { email_verified: false });
        expect((await submit((await open(await ticketFor(kim.id))).form, 'Kim!Passw0rd1')).status).toBe(200);
        expect((await h.mgmt('GET', `/users/${encodeURIComponent(kim.id)}`)).body.email_verified).toBe(false);

        const asking = await ticketFor(kim.id, { mark_email_as_verified: true });
        expect((await submit((await open(asking)).form, 'Kim!Passw0rd2')).status).toBe(200);
        expect((await h.mgmt('GET', `/users/${encodeURIComponent(kim.id)}`)).body.email_verified).toBe(true);
    });

    it('ends the lockout after too many failed logins', async () => {
        const liam = await newUser('liam');
        let last = await login(liam.email, 'wrong');
        for (let attempt = 1; attempt < 10 && last.status !== 429; attempt++) last = await login(liam.email, 'wrong');
        expect(last.status).toBe(429);
        expect((await login(liam.email, PASSWORD)).status).toBe(429);

        expect((await submit((await open(await ticketFor(liam.id))).form, 'Liam!Passw0rd')).status).toBe(200);
        expect((await login(liam.email, 'Liam!Passw0rd')).status).toBe(200);
    });

    it('offers a way back only to a login URI that is a web address', async () => {
        const mona = await newUser('mona');
        const app = await h.mgmt('POST', '/clients', {
            name: 'Scripted',
            app_type: 'spa',
            initiate_login_uri: 'javascript:alert(document.domain)//',
        });
        expect(app.status).toBe(201);
        const done = await submit(
            (await open(await ticketFor(mona.id, { client_id: app.body.client_id }))).form,
            'Mona!Passw0rd'
        );
        const html = await done.text();
        expect(title(html)).toBe('Password reset successful | Scripted');
        expect(html).not.toContain('<a ');
        expect(html).not.toContain('javascript:');
    });

    it('marks the email verified through the verification ticket', async () => {
        const carol = await h.mgmt('POST', '/users', {
            connection: REALM,
            email: 'carol@example.com',
            password: PASSWORD,
            email_verified: false,
        });
        expect(carol.status).toBe(201);
        expect(carol.body.email_verified).toBe(false);

        const created = await h.mgmt('POST', '/tickets/email-verification', {
            user_id: carol.body.user_id,
            result_url: 'http://localhost:3000/verified',
        });
        expect(created.status).toBe(201);
        expect(created.body.ticket).toMatch(
            new RegExp(`^${h.issuer}u/email-verification\\?ticket=[A-Za-z0-9_-]{43}#$`)
        );
        const path = `/u/email-verification?ticket=${ticketOf(created.body.ticket)}`;

        const res = await h.fetch(path);
        expect(res.status).toBe(302);
        const location = new URL(res.headers.get('location') ?? 'about:blank');
        expect(`${location.origin}${location.pathname}`).toBe('http://localhost:3000/verified');
        expect(location.searchParams.get('success')).toBe('true');

        const user = await h.mgmt('GET', `/users/${encodeURIComponent(carol.body.user_id)}`);
        expect(user.body.email_verified).toBe(true);

        const reused = await h.fetch(path);
        expect(reused.status).toBe(400);

        const withoutResult = await h.mgmt('POST', '/tickets/email-verification', { user_id: carol.body.user_id });
        const plain = await h.fetch(`/u/email-verification?ticket=${ticketOf(withoutResult.body.ticket)}`);
        expect(plain.status).toBe(200);
        expect(await plain.text()).toContain('Your email was verified.');
    });
});
