import { api, clientToken, grant, m2mClient, PREFIX } from '../fixtures.ts';
import type { Suite } from '../probe.ts';
import { view } from '../record.ts';

export const managementAuth: Suite = {
    name: 'management-auth',
    about: 'Management API authentication, scope enforcement and error envelopes',
    async run(p) {
        const users = '/users?per_page=1';
        await p.check('no token', 'GET', users, undefined, { token: null });
        await p.check('basic authorization scheme', 'GET', users, undefined, {
            token: null,
            headers: { authorization: 'Basic dXNlcjpwYXNz' },
        });
        await p.check('garbage bearer token', 'GET', users, undefined, { token: 'not-a-token' });

        const { identifier } = await api(p);
        const client = await m2mClient(p, 'auth');
        await grant(p, client.client_id, identifier, ['read:things']);
        const otherAudience = await clientToken(p, client, identifier);
        await p.check('token for another audience', 'GET', users, undefined, { token: otherAudience });

        await grant(p, client.client_id, p.target.managementAudience, ['read:users']);
        const limited = await clientToken(p, client, p.target.managementAudience);
        await p.check('token within its granted scopes', 'GET', users, undefined, { token: limited, view: view.ok() });
        await p.check(
            'token outside its granted scopes',
            'POST',
            '/roles',
            { name: `${PREFIX}-forbidden` },
            { token: limited }
        );

        await p.check('unknown route', 'GET', `/${PREFIX}-unknown`);
        await p.check('malformed JSON body', 'POST', '/roles', undefined, { raw: '{"name":' });
        await p.check('JSON body that is not an object', 'POST', '/roles', undefined, { raw: '[]' });
    },
};
