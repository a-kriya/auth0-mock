import { enc, PREFIX } from '../fixtures.ts';
import type { Suite } from '../probe.ts';
import { obj, view } from '../record.ts';

export const resourceServers: Suite = {
    name: 'resource-servers',
    about: 'APIs: defaults, validation, scopes, lookup by identifier, and the Management API as a system API',
    async run(p) {
        const identifier = `https://${PREFIX}/rs`;
        const created = await p.mgmt('POST', '/resource-servers', { identifier });
        const id = String(obj(created.body).id);
        p.alias(id, 'rs');
        await p.record(
            'create with only an identifier',
            { method: 'POST', path: '/api/v2/resource-servers', body: { identifier } },
            created
        );
        if (created.status >= 300) throw new Error('The API could not be created; the remaining cases depend on it.');
        const path = `/resource-servers/${id}`;

        const full = {
            name: `${PREFIX}-rs-full`,
            identifier: `${identifier}-full`,
            scopes: [{ value: 'a:b', description: 'A' }, { value: 'c:d' }],
            token_lifetime: 600,
            enforce_policies: true,
            token_dialect: 'access_token_authz',
            allow_offline_access: true,
        };
        const second = await p.mgmt('POST', '/resource-servers', full);
        p.alias(obj(second.body).id, 'rs:full');
        await p.record(
            'create with scopes and options',
            { method: 'POST', path: '/api/v2/resource-servers', body: full },
            second
        );

        await p.check('create with a taken identifier', 'POST', '/resource-servers', { identifier });
        await p.check('create without identifier', 'POST', '/resource-servers', { name: `${PREFIX}-rs-none` });
        await p.check('create with an invalid signing_alg', 'POST', '/resource-servers', {
            identifier: `${identifier}-bad`,
            signing_alg: 'nope',
        });
        await p.check('get by id', 'GET', path);
        await p.check('get by encoded identifier', 'GET', `/resource-servers/${enc(identifier)}`);
        await p.check('get an unknown API', 'GET', `/resource-servers/${enc(`https://${PREFIX}/missing`)}`);
        await p.check('list by identifiers', 'GET', `/resource-servers?identifiers=${enc(identifier)}`, undefined, {
            view: view.each(view.fields('identifier', 'name')),
        });

        await p.check(
            'patch replaces the scope list',
            'PATCH',
            path,
            { scopes: [{ value: 'x:y', description: 'X' }] },
            {
                view: view.fields('scopes'),
            }
        );
        await p.check(
            'patch token lifetimes',
            'PATCH',
            path,
            { token_lifetime: 300 },
            {
                view: view.fields('token_lifetime', 'token_lifetime_for_web'),
            }
        );
        await p.check('patch identifier', 'PATCH', path, { identifier: `${identifier}-moved` });
        await p.check('patch an unknown API', 'PATCH', `/resource-servers/${enc(`https://${PREFIX}/missing`)}`, {
            name: 'x',
        });

        // Read only: the probe never changes or deletes the system API.
        await p.check(
            'get the Management API',
            'GET',
            `/resource-servers/${enc(p.target.managementAudience)}`,
            undefined,
            {
                view: view.fields(
                    'identifier',
                    'name',
                    'is_system',
                    'signing_alg',
                    'token_lifetime',
                    'token_lifetime_for_web',
                    'allow_offline_access',
                    'skip_consent_for_verifiable_first_party_clients'
                ),
            }
        );

        await p.check('delete', 'DELETE', path);
        await p.check('delete again', 'DELETE', path);
        await p.check('get after delete', 'GET', path);
        await p.mgmt('DELETE', `/resource-servers/${obj(second.body).id}`);
    },
};
