import { passwordClient, PREFIX } from '../fixtures.ts';
import type { Suite } from '../probe.ts';
import { obj, view } from '../record.ts';

export const connections: Suite = {
    name: 'connections',
    about: 'Database connections: defaults, validation, immutable fields, options, and enabled clients',
    async run(p) {
        const name = `${PREFIX}-conn`;
        const body = { name, strategy: 'auth0' };
        const created = await p.mgmt('POST', '/connections', body);
        const id = String(obj(created.body).id);
        p.alias(id, 'connection');
        await p.record('create a database connection', { method: 'POST', path: '/api/v2/connections', body }, created);
        if (created.status >= 300)
            throw new Error('The connection could not be created; the remaining cases depend on it.');
        const path = `/connections/${id}`;

        await p.check('create with a taken name', 'POST', '/connections', body);
        await p.check('create without strategy', 'POST', '/connections', { name: `${name}-2` });
        await p.check('create with an invalid name', 'POST', '/connections', {
            name: `${PREFIX} bad_name`,
            strategy: 'auth0',
        });
        await p.check('create with an unknown strategy', 'POST', '/connections', {
            name: `${name}-2`,
            strategy: 'nope',
        });
        await p.check('get with included fields', 'GET', `${path}?fields=name,strategy&include_fields=true`);
        await p.check('get an unknown connection', 'GET', '/connections/con_0000000000000000');
        await p.check('list by name', 'GET', `/connections?name=${name}`, undefined, {
            view: view.each(view.fields('name', 'strategy')),
        });

        const options = view.fields('options');
        await p.check('patch name', 'PATCH', path, { name: `${name}-renamed` });
        await p.check('patch strategy', 'PATCH', path, { strategy: 'google-oauth2' });
        await p.check('patch options', 'PATCH', path, { options: { disable_signup: true } }, { view: options });
        await p.check(
            'patch options again replaces them',
            'PATCH',
            path,
            { options: { brute_force_protection: false } },
            { view: options }
        );

        const client = await passwordClient(p);
        const enabled = `${path}/clients`;
        await p.check('enable a client', 'PATCH', enabled, [{ client_id: client.client_id, status: true }]);
        await p.check('list enabled clients', 'GET', enabled);
        await p.check('enable an unknown client', 'PATCH', enabled, [
            { client_id: `${PREFIX}missing`.replaceAll('-', ''), status: true },
        ]);
        await p.check('disable a client', 'PATCH', enabled, [{ client_id: client.client_id, status: false }]);
        await p.check('list enabled clients after disabling', 'GET', enabled);

        await p.check('delete', 'DELETE', path);
    },
};
