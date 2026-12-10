import { CONNECTION, connection, enc, PASSWORD, PREFIX, user, userEmail, userId, userPath } from '../fixtures.ts';
import type { CheckOptions, Suite } from '../probe.ts';
import { obj, view, type Json } from '../record.ts';

export const users: Suite = {
    name: 'users',
    about: 'User create, read, update, delete, lookup and search (metadata has its own suite)',
    async run(p) {
        await connection(p);
        const base = { connection: CONNECTION, password: PASSWORD };
        /** A create that should fail; the user is removed again if the target accepts it. */
        const create = async (name: string, body: Json, options: CheckOptions = {}) => {
            const reply = await p.check(name, 'POST', '/users', body, options);
            const id = obj(reply.body).user_id;
            if (reply.status < 300 && typeof id === 'string') await p.mgmt('DELETE', `/users/${enc(id)}`);
        };

        // --- Create with a generated id, read, delete ---
        const email = userEmail('generated');
        const created = await p.mgmt('POST', '/users', { ...base, email });
        const generatedId = String(obj(created.body).user_id);
        p.alias(generatedId.split('|')[1], 'generated-id');
        await p.record(
            'create with defaults',
            { method: 'POST', path: '/api/v2/users', body: { ...base, email } },
            created,
            {
                extra: async () => ({ id_is_24_hex_digits: /^auth0\|[0-9a-f]{24}$/.test(generatedId) }),
            }
        );
        const generated = `/users/${enc(generatedId)}`;
        if (created.status === 201) {
            await p.check('create with a taken email', 'POST', '/users', { ...base, email });
            await p.check('create with a taken email in another case', 'POST', '/users', {
                ...base,
                email: email.toUpperCase(),
            });
            await p.check('get by id', 'GET', generated);
            await p.check('get with included fields', 'GET', `${generated}?fields=email,name&include_fields=true`);
            await p.check(
                'get with excluded fields',
                'GET',
                `${generated}?fields=identities,picture&include_fields=false`
            );
            await p.check('delete', 'DELETE', generated);
            await p.check('delete again', 'DELETE', generated);
            await p.check('get after delete', 'GET', generated);
        }

        // --- Create: profile fields and validation ---
        await create('create with profile fields and a bare user_id', {
            ...base,
            user_id: `${PREFIX}-profile`,
            email: userEmail('profile').toUpperCase(),
            email_verified: true,
            name: 'Probe Profile',
            given_name: 'Probe',
            family_name: 'Profile',
            nickname: 'prober',
            picture: 'https://example.com/probe.png',
            blocked: false,
        });
        await user(p, 'users');
        await user(p, 'other');
        await create('create with a taken user_id', { ...base, user_id: `${PREFIX}-users`, email: userEmail('fresh') });
        await create('create without connection', { email: userEmail('fresh'), password: PASSWORD });
        await create('create without email', base);
        await create('create without password', { connection: CONNECTION, email: userEmail('fresh') });
        await create('create with an invalid email', { ...base, email: 'not-an-email' });
        await create('create with a weak password', {
            connection: CONNECTION,
            email: userEmail('fresh'),
            password: 'abc',
        });
        await create('create with an unknown connection', {
            ...base,
            connection: `${PREFIX}-missing`,
            email: userEmail('fresh'),
        });
        await create('create with an unknown field', { ...base, email: userEmail('fresh'), [`${PREFIX}_bogus`]: 1 });
        await create('create with a non-boolean email_verified', {
            ...base,
            email: userEmail('fresh'),
            email_verified: 'yes',
        });

        // --- Update ---
        const path = userPath('users');
        const changed = view.fields('email', 'email_verified', 'name', 'nickname', 'blocked');
        await p.check(
            'patch name and nickname',
            'PATCH',
            path,
            { name: 'Renamed', nickname: 'renamed' },
            { view: changed }
        );
        await p.check(
            'patch email resets email_verified',
            'PATCH',
            path,
            { email: userEmail('users-2').toUpperCase() },
            { view: changed }
        );
        await p.check(
            'patch email together with email_verified',
            'PATCH',
            path,
            { email: userEmail('users'), email_verified: true },
            { view: changed }
        );
        await p.check('patch a taken email', 'PATCH', path, { email: userEmail('other') });
        await p.check('patch email and password together', 'PATCH', path, {
            email: userEmail('users-3'),
            password: PASSWORD,
        });
        await p.check('patch password', 'PATCH', path, { password: `${PASSWORD}2` });
        await p.check('patch a weak password', 'PATCH', path, { password: 'abc' });
        await p.check('patch blocked', 'PATCH', path, { blocked: true }, { view: changed });
        await p.check(
            'patch user_id',
            'PATCH',
            path,
            { user_id: 'auth0|someone-else' },
            { view: view.fields('user_id') }
        );
        await p.check('patch an unknown field', 'PATCH', path, { [`${PREFIX}_bogus`]: 1 }, { view: view.ok() });
        await p.check('patch with an empty body', 'PATCH', path, {}, { view: view.ok() });
        await p.check('patch an unknown user', 'PATCH', `/users/${enc(`auth0|${PREFIX}-missing`)}`, { name: 'x' });
        await p.check('get an unknown user', 'GET', `/users/${enc(`auth0|${PREFIX}-missing`)}`);

        // --- Lookup and search ---
        const summary = view.each(view.fields('user_id', 'email'));
        await p.check(
            'users-by-email ignores case',
            'GET',
            `/users-by-email?email=${enc(userEmail('other').toUpperCase())}`,
            undefined,
            { view: summary }
        );
        await p.check('users-by-email without a match', 'GET', `/users-by-email?email=${enc(userEmail('nobody'))}`);
        await p.check('users-by-email without email', 'GET', '/users-by-email');
        await p.check('search with a malformed query', 'GET', `/users?q=${enc('email:(')}&search_engine=v3`);

        // The search index trails writes on Auth0, so wait until the user can be found.
        const query = `q=${enc(`user_id:"${userId('other')}"`)}&search_engine=v3`;
        await p.waitFor(
            'the search index',
            () => p.mgmt('GET', `/users?${query}`),
            (reply) => Array.isArray(reply.body) && reply.body.length > 0
        );
        await p.check('search returns a bare array', 'GET', `/users?${query}`, undefined, { view: summary });
        await p.check(
            'search with totals returns an envelope',
            'GET',
            `/users?${query}&include_totals=true&per_page=5`,
            undefined,
            {
                view: (body) => ({ ...obj(body), users: summary(obj(body).users) }),
            }
        );
    },
};
