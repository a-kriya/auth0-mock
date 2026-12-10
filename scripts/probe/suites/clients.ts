import { api, PREFIX } from '../fixtures.ts';
import type { Suite } from '../probe.ts';
import { obj, view } from '../record.ts';

export const clients: Suite = {
    name: 'clients',
    about: 'Applications: defaults per app_type, validation, client_metadata, secrets, and client grants',
    async run(p) {
        const { identifier } = await api(p);
        const missingClient = `${PREFIX}missingclient`.replaceAll('-', '');

        // --- Defaults per application type ---
        const ids: Record<string, string> = {};
        const secrets: Record<string, string> = {};
        for (const type of ['generic', 'spa', 'native', 'regular_web', 'non_interactive']) {
            const body = { name: `${PREFIX}-client-${type}`, ...(type === 'generic' ? {} : { app_type: type }) };
            const reply = await p.mgmt('POST', '/clients', body);
            ids[type] = String(obj(reply.body).client_id);
            secrets[type] = String(obj(reply.body).client_secret);
            p.alias(ids[type], `client:${type}`);
            await p.record(`create ${type}`, { method: 'POST', path: '/api/v2/clients', body }, reply);
        }
        const spa = `/clients/${ids.spa}`;
        const web = `/clients/${ids.regular_web}`;

        // --- Validation and reads ---
        await p.check('create without name', 'POST', '/clients', { app_type: 'spa' });
        await p.check('create with an unknown app_type', 'POST', '/clients', {
            name: `${PREFIX}-client-bad`,
            app_type: 'nope',
        });
        await p.check('create with an unknown field', 'POST', '/clients', {
            name: `${PREFIX}-client-bad`,
            [`${PREFIX}_bogus`]: 1,
        });
        await p.check('get with included fields', 'GET', `${spa}?fields=name,app_type&include_fields=true`);
        await p.check('get an unknown client', 'GET', `/clients/${missingClient}`);

        // --- Updates ---
        const metadata = view.fields('client_metadata');
        await p.check(
            'patch name and callbacks',
            'PATCH',
            spa,
            { name: `${PREFIX}-client-spa-renamed`, callbacks: ['http://localhost:3000/callback'] },
            {
                view: view.fields('name', 'callbacks'),
            }
        );
        await p.check('patch client_id', 'PATCH', spa, { client_id: 'other' }, { view: view.fields('client_id') });
        await p.check('set client_metadata', 'PATCH', spa, { client_metadata: { a: '1', b: '2' } }, { view: metadata });
        await p.check(
            'client_metadata merges and null deletes a key',
            'PATCH',
            spa,
            { client_metadata: { a: null, c: '3' } },
            { view: metadata }
        );
        await p.check('client_metadata as an empty object', 'PATCH', spa, { client_metadata: {} }, { view: metadata });
        await p.check(
            'client_metadata with a non-string value',
            'PATCH',
            spa,
            { client_metadata: { n: 1 } },
            { view: metadata }
        );
        await p.check(
            'client_metadata with a dotted key',
            'PATCH',
            spa,
            { client_metadata: { 'a.b': 'x' } },
            { view: metadata }
        );
        await p.check('rotate the secret', 'POST', `${web}/rotate-secret`, undefined, {
            view: (body) => ({ secret_changed: obj(body).client_secret !== secrets.regular_web }),
        });

        // --- Client grants ---
        const m2m = ids.non_interactive;
        const grantBody = { client_id: m2m, audience: identifier, scope: ['read:things'] };
        const granted = await p.mgmt('POST', '/client-grants', grantBody);
        const grantId = String(obj(granted.body).id);
        p.alias(grantId, 'grant');
        await p.record('create a grant', { method: 'POST', path: '/api/v2/client-grants', body: grantBody }, granted);
        await p.check('create the same grant again', 'POST', '/client-grants', grantBody);
        await p.check('create a grant for an unknown client', 'POST', '/client-grants', {
            ...grantBody,
            client_id: missingClient,
        });
        await p.check('create a grant for an unknown audience', 'POST', '/client-grants', {
            ...grantBody,
            audience: `https://${PREFIX}/missing`,
        });
        await p.check('create a grant with a scope the API does not define', 'POST', '/client-grants', {
            client_id: ids.regular_web,
            audience: identifier,
            scope: ['nope:things'],
        });
        await p.check('create a grant without scope', 'POST', '/client-grants', {
            client_id: ids.spa,
            audience: identifier,
        });
        await p.check('list grants of a client', 'GET', `/client-grants?client_id=${m2m}`);
        await p.check(
            'list grants of a client with totals',
            'GET',
            `/client-grants?client_id=${m2m}&include_totals=true`
        );
        if (granted.status < 300) {
            await p.check('patch the grant scope', 'PATCH', `/client-grants/${grantId}`, {
                scope: ['read:things', 'write:things'],
            });
            await p.check('patch the grant audience', 'PATCH', `/client-grants/${grantId}`, {
                audience: `https://${PREFIX}/other`,
            });
        }

        // --- Deletion ---
        await p.check('delete a client', 'DELETE', `/clients/${m2m}`);
        await p.check('grants of a deleted client', 'GET', `/client-grants?client_id=${m2m}`);
        await p.check('delete a client again', 'DELETE', `/clients/${m2m}`);
        await p.check('get a deleted client', 'GET', `/clients/${m2m}`);
        for (const id of Object.values(ids)) if (id !== m2m) await p.mgmt('DELETE', `/clients/${id}`);
    },
};
