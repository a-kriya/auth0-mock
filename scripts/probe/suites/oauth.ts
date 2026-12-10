import {
    api,
    CONNECTION,
    grant,
    m2mClient,
    PASSWORD,
    PASSWORD_REALM,
    passwordClient,
    PREFIX,
    role,
    user,
    userEmail,
    userPath,
} from '../fixtures.ts';
import type { Suite } from '../probe.ts';
import { obj, view, type Json } from '../record.ts';

export const oauth: Suite = {
    name: 'oauth',
    about: 'Token endpoint (client_credentials, password-realm, refresh_token), revocation and /userinfo',
    async run(p) {
        const { identifier } = await api(p);
        const web = await passwordClient(p);
        const m2m = await m2mClient(p, 'oauth');
        await grant(p, m2m.client_id, identifier, ['read:things', 'write:things']);
        await user(p, 'oauth');
        await user(p, 'blocked', { blocked: true });
        const reader = await role(p, 'reader', ['read:things']);
        await p.must('assign role', p.mgmt('POST', `${userPath('oauth')}/roles`, { roles: [reader] }), 204);

        const tokens = view.tokens();
        const token = (name: string, body: Json, headers?: Record<string, string>) =>
            p.checkAuth(name, 'POST', '/oauth/token', body, { view: tokens, ...(headers ? { headers } : {}) });
        const missing = `https://${PREFIX}/missing`;

        // --- client_credentials ---
        const cc = { grant_type: 'client_credentials', ...m2m, audience: identifier };
        const { client_secret: _secret, ...ccWithoutSecret } = cc;
        const { audience: _audience, ...ccWithoutAudience } = cc;
        await token('client_credentials', cc);
        await token('client_credentials with a subset of the granted scopes', { ...cc, scope: 'read:things' });
        await token('client_credentials with a scope outside the grant', { ...cc, scope: 'read:things admin:things' });
        await token('client_credentials without audience', ccWithoutAudience);
        await token('client_credentials for an API without a grant', { ...cc, audience: p.target.managementAudience });
        await token('client_credentials for an unknown API', { ...cc, audience: missing });
        await token('client_credentials with a wrong secret', { ...cc, client_secret: 'wrong' });
        await token('client_credentials without a secret', ccWithoutSecret);
        await token('client_credentials for an unknown client', {
            ...cc,
            client_id: `${PREFIX}missing`.replaceAll('-', ''),
        });
        await token('client_credentials without client_id', { grant_type: 'client_credentials', audience: identifier });
        await token('client_credentials by a client without that grant type', { ...cc, ...web });
        await token(
            'client_credentials with HTTP Basic authentication',
            { grant_type: 'client_credentials', audience: identifier },
            {
                authorization: `Basic ${Buffer.from(`${m2m.client_id}:${m2m.client_secret}`).toString('base64')}`,
            }
        );
        await token('token request without grant_type', { ...m2m, audience: identifier });
        await token('token request with an unknown grant_type', { ...cc, grant_type: 'nope' });

        // --- password-realm ---
        const pw = {
            grant_type: PASSWORD_REALM,
            realm: CONNECTION,
            ...web,
            username: userEmail('oauth'),
            password: PASSWORD,
        };
        const { username: _username, ...pwWithoutUsername } = pw;
        const { password: _password, ...pwWithoutPassword } = pw;
        const { realm: _realm, ...pwWithoutRealm } = pw;
        await token('password-realm without scope or audience', pw);
        const openid = await token('password-realm with openid profile email', {
            ...pw,
            scope: 'openid profile email',
        });
        const rbac = await token('password-realm for an API with RBAC', {
            ...pw,
            audience: identifier,
            scope: 'openid offline_access read:things write:things',
        });
        await token('password-realm for an unknown API', { ...pw, audience: missing });
        await token('password-realm with a wrong password', { ...pw, password: 'wrong' });
        await token('password-realm for an unknown user', { ...pw, username: userEmail('nobody') });
        await token('password-realm for a blocked user', { ...pw, username: userEmail('blocked') });
        await token('password-realm with an unknown realm', { ...pw, realm: `${PREFIX}-missing` });
        await token('password-realm without realm', pwWithoutRealm);
        await token('password-realm without username', pwWithoutUsername);
        await token('password-realm without password', pwWithoutPassword);
        await token('password-realm by a client without that grant type', { ...pw, ...m2m });
        await p.check('login bookkeeping on the user', 'GET', userPath('oauth'), undefined, {
            view: view.fields('logins_count', 'last_login', 'last_ip'),
        });

        // --- refresh_token ---
        const refresh = { grant_type: 'refresh_token', ...web };
        let current = obj(rbac.body).refresh_token;
        if (typeof current === 'string') {
            const first = current;
            const refreshed = await p.checkAuth(
                'refresh_token',
                'POST',
                '/oauth/token',
                { ...refresh, refresh_token: current },
                {
                    view: (body) => ({
                        ...(tokens(body) as Json),
                        refresh_token_rotated:
                            obj(body).refresh_token !== undefined && obj(body).refresh_token !== first,
                    }),
                }
            );
            current = obj(refreshed.body).refresh_token ?? current;
            const narrowed = await token('refresh_token with a narrower scope', {
                ...refresh,
                refresh_token: current,
                scope: 'openid read:things',
            });
            current = obj(narrowed.body).refresh_token ?? current;
            const widened = await token('refresh_token with a wider scope', {
                ...refresh,
                refresh_token: current,
                scope: 'openid read:things admin:things',
            });
            current = obj(widened.body).refresh_token ?? current;
            await p.checkAuth('revoke a refresh token', 'POST', '/oauth/revoke', { ...web, token: current });
            await token('refresh_token after revocation', { ...refresh, refresh_token: current });
        }
        await token('refresh_token that does not exist', { ...refresh, refresh_token: 'nope' });
        await token('refresh_token without the token', refresh);
        await p.checkAuth('revoke an unknown token', 'POST', '/oauth/revoke', { ...web, token: 'nope' });

        // --- /userinfo ---
        const accessToken = (reply: { body: unknown }) => String(obj(reply.body).access_token);
        await p.checkAuth('userinfo with openid profile email', 'GET', '/userinfo', undefined, {
            token: accessToken(openid),
        });
        await p.checkAuth('userinfo with an API access token', 'GET', '/userinfo', undefined, {
            token: accessToken(rbac),
        });
        await p.checkAuth('userinfo without a token', 'GET', '/userinfo');
        await p.checkAuth('userinfo with a garbage token', 'GET', '/userinfo', undefined, { token: 'not-a-token' });
    },
};
