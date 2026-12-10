import { api, PREFIX, user, userPath } from '../fixtures.ts';
import type { Suite } from '../probe.ts';
import { obj, view } from '../record.ts';

export const roles: Suite = {
    name: 'roles',
    about: 'Roles, role permissions, and role and permission assignment to users',
    async run(p) {
        const { identifier } = await api(p);
        const permission = (name: string, server = identifier) => ({
            permissions: [{ permission_name: name, resource_server_identifier: server }],
        });
        const missingRole = 'rol_0000000000000000';

        // --- Roles ---
        const name = `${PREFIX}-role`;
        const created = await p.mgmt('POST', '/roles', { name, description: 'Probe role' });
        const id = String(obj(created.body).id);
        p.alias(id, 'role');
        await p.record(
            'create',
            { method: 'POST', path: '/api/v2/roles', body: { name, description: 'Probe role' } },
            created
        );
        if (created.status >= 300) throw new Error('The role could not be created; the remaining cases depend on it.');
        const role = `/roles/${id}`;

        const plain = await p.check(
            'create without description',
            'POST',
            '/roles',
            { name: `${name}-plain` },
            {
                view: view.fields('name', 'description'),
            }
        );
        await p.mgmt('DELETE', `/roles/${obj(plain.body).id}`);
        await p.check('create with a taken name', 'POST', '/roles', { name });
        await p.check('create without name', 'POST', '/roles', { description: 'No name' });
        await p.check('get', 'GET', role);
        await p.check('get an unknown role', 'GET', `/roles/${missingRole}`);
        await p.check('patch description', 'PATCH', role, { description: 'Changed' });
        await p.check('list by name_filter', 'GET', `/roles?name_filter=${name}`);
        await p.check('list by name_filter with totals', 'GET', `/roles?name_filter=${name}&include_totals=true`);

        // --- Role permissions ---
        const permissions = `${role}/permissions`;
        await p.check('add a permission', 'POST', permissions, permission('read:things'));
        await p.check('add the same permission again', 'POST', permissions, permission('read:things'));
        await p.check('add a permission the API does not define', 'POST', permissions, permission('nope:things'));
        await p.check(
            'add a permission of an unknown API',
            'POST',
            permissions,
            permission('read:things', `https://${PREFIX}/missing`)
        );
        await p.check('list permissions', 'GET', permissions);

        // --- Assignment to users ---
        await user(p, 'roles');
        const userRoles = `${userPath('roles')}/roles`;
        const userPermissions = `${userPath('roles')}/permissions`;
        await p.check('assign to a user', 'POST', userRoles, { roles: [id] });
        await p.check('assign an unknown role', 'POST', userRoles, { roles: [missingRole] });
        await p.check(
            'assign to an unknown user',
            'POST',
            `/users/${encodeURIComponent(`auth0|${PREFIX}-missing`)}/roles`,
            { roles: [id] }
        );
        await p.check('list roles of a user', 'GET', userRoles);
        await p.check('list users of a role', 'GET', `${role}/users`, undefined, {
            view: view.each(view.fields('user_id', 'email')),
        });
        await p.check('list permissions a user has through roles', 'GET', userPermissions);
        await p.check('add a direct permission to a user', 'POST', userPermissions, permission('write:things'));
        await p.check('list role and direct permissions of a user', 'GET', userPermissions);
        await p.check('remove a direct permission from a user', 'DELETE', userPermissions, permission('write:things'));
        await p.check('remove a role from a user', 'DELETE', userRoles, { roles: [id] });
        await p.check('list roles of a user after removal', 'GET', userRoles);

        // --- Removal ---
        await p.check('remove a permission', 'DELETE', permissions, permission('read:things'));
        await p.check('list permissions after removal', 'GET', permissions);
        await p.check('delete', 'DELETE', role);
        await p.check('delete again', 'DELETE', role);
        await p.check('get after delete', 'GET', role);
    },
};
