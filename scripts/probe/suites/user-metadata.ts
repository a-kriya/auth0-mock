import { CONNECTION, PASSWORD, PREFIX, resetUser, user, userEmail, userPath } from '../fixtures.ts';
import type { Suite } from '../probe.ts';
import { obj, view, type Json } from '../record.ts';

/** Names Auth0 documents as not allowed at the top level of `app_metadata`. */
const RESERVED_APP_METADATA = [
    '__tenant',
    '_id',
    'blocked',
    'clientID',
    'created_at',
    'email_verified',
    'email',
    'globalClientID',
    'global_client_id',
    'identities',
    'lastIP',
    'lastLogin',
    'loginsCount',
    'metadata',
    'multifactor_last_modified',
    'multifactor',
    'updated_at',
    'user_id',
];

function nested(depth: number): Json {
    let value: Json = { leaf: 1 };
    for (let i = 0; i < depth; i++) value = { n: value };
    return value;
}

export const userMetadata: Suite = {
    name: 'user-metadata',
    about: 'user_metadata / app_metadata validation, error precedence and PATCH merge semantics',
    async run(p) {
        const path = userPath('metadata');
        const stored = view.fields('user_metadata', 'app_metadata');
        const taken = userEmail('other');
        const bogus = `${PREFIX}_bogus`;
        await user(p, 'other');
        await resetUser(p, 'metadata');

        /** PATCH the user; it is recreated first when an earlier case changed it. */
        let dirty = false;
        const patch = async (name: string, body: Json, label?: string) => {
            if (dirty) await resetUser(p, 'metadata');
            const reply = await p.check(name, 'PATCH', path, body, {
                view: label ? view.ok() : stored,
                ...(label ? { label } : {}),
            });
            dirty = reply.status < 300;
            return reply;
        };
        /** PATCH a fresh user, optionally holding `before`, and also record what a later GET returns. */
        const patchAndRead = async (name: string, before: Json | undefined, body: Json) => {
            await resetUser(p, 'metadata');
            if (before) await p.must('seed metadata', p.mgmt('PATCH', path, before), 200);
            await p.check(name, 'PATCH', path, body, {
                view: stored,
                extra: async () => ({ read_back: stored((await p.mgmt('GET', path)).body) }),
            });
            dirty = true;
        };

        // --- Key names: one request per rule, each exercising as many path forms as it can ---
        await patch('dotted key nested in objects and arrays', {
            user_metadata: { prefs: { list: [{ ok: 1 }, [{ 'a.b': 1 }]] } },
        });
        await patch('dotted key with a null value at the top of app_metadata', { app_metadata: { 'a.b': null } });
        await patch('dollar key nested in an array', { user_metadata: { list: [{ a$b: 1 }] } });
        await patch('empty key', { user_metadata: { '': 1 } });
        await patch('key with a dot before a dollar', { user_metadata: { 'a.$b': 1 } });
        await patch('key with a dollar before a dot', { user_metadata: { '$a.b': 1 } });

        // --- Which problem is reported when a request has several ---
        await patch('first invalid key wins: dot, dollar, dot', { user_metadata: { 'z.z': 1, $a: 1, 'a.b': 1 } });
        await patch('first invalid key wins: dollar, dot', { user_metadata: { $a: 1, 'a.b': 1 } });
        await patch('nested invalid key before a later top-level one', {
            user_metadata: { prefs: { 'a.b': 1 }, 'c.d': 1 },
        });
        await patch('app_metadata is checked before user_metadata', {
            user_metadata: { 'u.u': 1 },
            app_metadata: { 'a.a': 1 },
        });
        await patch('invalid key beats wrong type, reserved name, unknown field and taken email', {
            user_metadata: 'oops',
            app_metadata: { email: 'x', 'a.b': 1 },
            [bogus]: 1,
            email: taken,
        });
        await patch('wrong type and reserved name', { user_metadata: 'oops', app_metadata: { email: 'x' } });
        await patch('reserved name and unknown field', { app_metadata: { email: 'x' }, [bogus]: 1 });
        await patch('reserved name and taken email', { app_metadata: { email: 'x' }, email: taken });

        // --- Types ---
        for (const value of ['oops', 5, 1.5, true, [1, 2]]) {
            await patch(`user_metadata as ${JSON.stringify(value)}`, { user_metadata: value });
        }
        await patch('app_metadata as "oops"', { app_metadata: 'oops' });
        await patchAndRead('null metadata on a user without any', undefined, {
            user_metadata: null,
            app_metadata: null,
        });

        // --- Reserved app_metadata names: one request per name, recorded together ---
        const reserved: Array<{ name: string; status: number; message: unknown }> = [];
        for (const name of RESERVED_APP_METADATA) {
            if (dirty) await resetUser(p, 'metadata');
            const reply = await p.mgmt('PATCH', path, { app_metadata: { [name]: 'x' } });
            dirty = reply.status < 300;
            reserved.push({ name, status: reply.status, message: obj(reply.body).message ?? 'stored' });
        }
        const statuses = new Set(reserved.map((r) => r.status));
        await p.record(
            'reserved app_metadata names',
            { method: 'PATCH', path: `/api/v2${path}`, body: '{ app_metadata: { <name>: "x" } } for each name' },
            { status: statuses.size === 1 ? reserved[0]!.status : 0, body: reserved }
        );
        await patch('reserved names are fine when nested or in user_metadata', {
            app_metadata: { nested: { email: 'x' } },
            user_metadata: { email: 'x', user_id: 'y' },
        });

        // --- What is accepted ---
        await patch(
            'dots in values and 100 levels of nesting',
            { user_metadata: { url: 'https://example.com/a.b', deep: nested(100) } },
            '{ user_metadata: { url, deep: <100 levels> } }'
        );
        await patch('1000 levels of nesting', { user_metadata: nested(1000) }, '{ user_metadata: <1000 levels> }');

        // --- Merge semantics ---
        const before = { user_metadata: { keep: 1, drop: 2, nested: { a: 1 } } };
        await patchAndRead('merges one level deep, null deletes a key, nested objects are replaced', before, {
            user_metadata: { drop: null, added: 3, nested: { b: 2 } },
        });
        await patchAndRead('empty object over existing metadata', before, { user_metadata: {} });
        await patchAndRead('null over existing metadata', before, { user_metadata: null });
        await patchAndRead('empty object on a user without metadata', undefined, { user_metadata: {} });

        // --- Create ---
        const fresh = { connection: CONNECTION, email: userEmail('metadata-created'), password: PASSWORD };
        const post = async (name: string, body: Json) => {
            const reply = await p.check(name, 'POST', '/users', body, { view: stored });
            const id = obj(reply.body).user_id;
            if (reply.status < 300 && typeof id === 'string')
                await p.mgmt('DELETE', `/users/${encodeURIComponent(id)}`);
        };
        await post('create with both kinds of metadata', {
            ...fresh,
            user_metadata: { theme: 'dark' },
            app_metadata: { plan: 'free', list: [1, { a: 1 }] },
        });
        await post('create: dollar key nested in an array', { ...fresh, user_metadata: { list: [{ $a: 1 }] } });
        await post('create: invalid key beats unknown connection, taken email and missing password', {
            connection: `${PREFIX}-missing`,
            email: taken,
            app_metadata: { 'a.b': 1 },
        });
        await post('create: user_metadata as a string', { ...fresh, user_metadata: 'oops' });
        await post('create: user_metadata as null', { ...fresh, user_metadata: null });
        await post('create: app_metadata as an array', { ...fresh, app_metadata: [1, 2] });
        await post('create: reserved app_metadata name', { ...fresh, app_metadata: { email: 'x' } });
    },
};
