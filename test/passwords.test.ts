import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { defaultPasswordOptions, isStrongEnough, passwordPolicyOf } from '../src/model/passwords.ts';
import { PASSWORD_REALM, postForm } from './auth-flows.ts';
import { PASSWORD, provisionTenant, startMock, type Harness, type Tenant } from './helpers.ts';

const CONNECTION = 'Username-Password-Authentication';
const enc = encodeURIComponent;
const TOO_WEAK = { statusCode: 400, error: 'Bad Request', message: 'PasswordStrengthError: Password is too weak' };
const TOO_LONG = { statusCode: 400, error: 'Bad Request', message: 'PasswordStrengthError: Password is too long' };
const USED_BEFORE = {
    statusCode: 400,
    error: 'Bad Request',
    message: 'PasswordHistoryError: Password has previously been used',
};

describe('password policy of a connection', () => {
    const accepts = (options: Record<string, unknown>, password: string) =>
        isStrongEnough(passwordPolicyOf({ options }), password);

    it('applies the passwordPolicy levels', () => {
        expect(accepts({ passwordPolicy: 'none' }, 'a')).toBe(true);
        expect(accepts({ passwordPolicy: 'none' }, '')).toBe(false);
        expect(accepts({ passwordPolicy: 'low' }, 'aaaaa')).toBe(false);
        expect(accepts({ passwordPolicy: 'low' }, 'aaaaaa')).toBe(true);
        expect(accepts({ passwordPolicy: 'fair' }, 'aaaaaaa1')).toBe(false);
        expect(accepts({ passwordPolicy: 'fair' }, 'Aaaaaaa1')).toBe(true);
        expect(accepts({ passwordPolicy: 'fair' }, 'Aaaaaa1')).toBe(false);
        // Recorded from a real tenant: three of the four character types, and at least 8 characters.
        expect(accepts({ passwordPolicy: 'good' }, 'Aa1!aaa')).toBe(false);
        expect(accepts({ passwordPolicy: 'good' }, 'aaaaaaa1')).toBe(false);
        expect(accepts({ passwordPolicy: 'good' }, 'Aaaaaaa1')).toBe(true);
        expect(accepts({ passwordPolicy: 'good' }, 'AAAAAA1!')).toBe(true);
        expect(accepts({ passwordPolicy: 'excellent' }, 'Abcdefgh1')).toBe(false);
        expect(accepts({ passwordPolicy: 'excellent' }, 'Abcdefghi1')).toBe(true);
        expect(accepts({ passwordPolicy: 'excellent' }, 'Abcccdefg1')).toBe(false);
    });

    it('takes the minimum length from password_complexity_options', () => {
        const options = { passwordPolicy: 'good', password_complexity_options: { min_length: 12 } };
        expect(accepts(options, 'Aaaaaaaaaa1')).toBe(false);
        expect(accepts(options, 'Aaaaaaaaaaa1')).toBe(true);
    });

    it('asks for 15 characters of any type with the default password_options', () => {
        const options = { password_options: defaultPasswordOptions() };
        expect(accepts(options, 'Aa1!Aa1!Aa1!Aa')).toBe(false);
        expect(accepts(options, 'abcdefghijklmno')).toBe(true);
        expect(accepts(options, 'a'.repeat(72))).toBe(true);
        expect(accepts(options, 'a'.repeat(73))).toBe(false);
        expect(passwordPolicyOf({ options })).toMatchObject({ flexible: true, minLength: 15, history: 0 });
    });

    it('has no policy without password settings, which a PATCH of the options can leave behind', () => {
        expect(accepts({}, 'a')).toBe(true);
        expect(accepts({ disable_signup: true }, 'a')).toBe(true);
        expect(accepts({ passwordPolicy: null }, 'a')).toBe(true);
        expect(passwordPolicyOf(undefined)).toMatchObject({ flexible: false, level: 'none', minLength: 1 });
    });

    it('asks only for the minimum length when older settings come without a level', () => {
        // Recorded from a real tenant, where a PATCH can store a minimum length without a level.
        const lengthOnly = { password_complexity_options: { min_length: 10 } };
        expect(accepts(lengthOnly, 'aaaaaaaaa')).toBe(false);
        expect(accepts(lengthOnly, 'aaaaaaaaaa')).toBe(true);
        expect(passwordPolicyOf({ options: { password_history: { enable: true, size: 3 } } })).toMatchObject({
            level: 'none',
            history: 3,
        });
        // Names of what every object inherits are not levels.
        for (const passwordPolicy of ['constructor', 'toString', '__proto__', 'strong']) {
            expect(passwordPolicyOf({ options: { passwordPolicy } })).toMatchObject({ level: 'none', minLength: 1 });
        }
    });

    it('reads password_options, which wins over passwordPolicy', () => {
        const complexity = (extra: Record<string, unknown>) => ({
            passwordPolicy: 'none',
            password_options: { complexity: { min_length: 8, ...extra } },
        });
        const threeOfFour = complexity({ character_type_rule: 'three_of_four' });
        expect(accepts(threeOfFour, 'aaaaaaa1')).toBe(false);
        expect(accepts(threeOfFour, 'Aaaaaaa1')).toBe(true);
        const all = complexity({ character_type_rule: 'all', character_types: ['uppercase', 'special'] });
        expect(accepts(all, 'AAAAAAAA')).toBe(false);
        expect(accepts(all, 'AAAAAAA!')).toBe(true);
        expect(accepts(complexity({ identical_characters: 'block' }), 'abcccdef')).toBe(false);
        expect(accepts(complexity({ identical_characters: 'block' }), 'abccdefg')).toBe(true);
        expect(accepts(complexity({ max_length_exceeded: 'truncate' }), 'a'.repeat(73))).toBe(true);
    });

    it('blocks three letters or digits in sequence, in either direction', () => {
        const blocking = {
            password_options: { complexity: { min_length: 8, sequential_characters: 'block' } },
        };
        // Recorded from a real tenant.
        expect(accepts(blocking, 'kqzmwvab')).toBe(true);
        expect(accepts(blocking, 'kqzmwvabc')).toBe(false);
        expect(accepts(blocking, 'kqzmwvabcd')).toBe(false);
        expect(accepts(blocking, 'kqzmwv123')).toBe(false);
        expect(accepts(blocking, 'kqzmwvcba')).toBe(false);
        // A run does not continue from letters into digits, nor around a change of direction.
        expect(accepts(blocking, 'kqzmwvz12')).toBe(true);
        expect(accepts(blocking, 'kqzmwvaba')).toBe(true);
        expect(accepts({ password_options: { complexity: { min_length: 8 } } }, 'kqzmwvabc')).toBe(true);
    });

    it('reads the history size in both forms and keeps at most 24 passwords', () => {
        const legacy = (password_history: unknown) =>
            passwordPolicyOf({ options: { passwordPolicy: 'good', password_history } });
        expect(legacy({ enable: true, size: 3 }).history).toBe(3);
        expect(legacy({ enable: false, size: 3 }).history).toBe(0);
        expect(legacy({ enable: true, size: 99 }).history).toBe(24);
        expect(legacy({ enable: true }).history).toBe(5);
        expect(
            passwordPolicyOf({ options: { password_options: { history: { active: true, size: 4 } } } }).history
        ).toBe(4);
        expect(
            passwordPolicyOf({ options: { password_options: { history: { active: false, size: 4 } } } }).history
        ).toBe(0);
    });
});

describe('password strength through the Management API', () => {
    let h: Harness;
    let tenant: Tenant;
    beforeAll(async () => {
        h = await startMock();
        tenant = await provisionTenant(h);
    });
    afterAll(() => h.close());

    const login = (username: string, password: string, realm = CONNECTION) =>
        h.token({
            grant_type: PASSWORD_REALM,
            client_id: tenant.clients.spa.client_id,
            realm,
            username,
            password,
        });
    const connectionWith = (name: string, options?: Record<string, unknown>) =>
        h.mgmt('POST', '/connections', {
            name,
            strategy: 'auth0',
            enabled_clients: [tenant.clients.spa.client_id],
            ...(options ? { options } : {}),
        });
    const passwordSettings = ({
        passwordPolicy,
        password_complexity_options,
        password_history,
        password_options,
    }: any) => ({
        passwordPolicy,
        password_complexity_options,
        password_history,
        password_options,
    });

    it('POST /users rejects a password the connection policy does not accept', async () => {
        const user = (password: string) =>
            h.mgmt('POST', '/users', { connection: CONNECTION, email: 'weak@example.com', password });
        const twoTypes = await user('aaaaaaa1');
        expect(twoTypes.status).toBe(400);
        expect(twoTypes.body).toEqual(TOO_WEAK);
        expect((await user('Aa1!aaa')).body).toEqual(TOO_WEAK);
        expect((await h.mgmt('GET', '/users-by-email?email=weak@example.com')).body).toEqual([]);
        expect((await user('Aaaaaaa1')).status).toBe(201);
    });

    it('PATCH /users/:id rejects a weak password and keeps the old one', async () => {
        const id = enc(tenant.users.bob);
        const before = await h.mgmt('GET', `/users/${id}`);
        const res = await h.mgmt('PATCH', `/users/${id}`, { password: 'aaaaaaa1' });
        expect(res.status).toBe(400);
        expect(res.body).toEqual(TOO_WEAK);
        expect((await h.mgmt('GET', `/users/${id}`)).body).toEqual(before.body);
        expect((await login('bob@example.com', PASSWORD)).status).toBe(200);
        expect((await login('bob@example.com', 'aaaaaaa1')).status).toBe(403);
        // Without a history the current password can be set again.
        expect((await h.mgmt('PATCH', `/users/${id}`, { password: PASSWORD })).status).toBe(200);
    });

    it('gives a connection created without a policy the default password_options', async () => {
        const plain = await h.mgmt('POST', '/connections', { name: 'plain', strategy: 'auth0' });
        expect(plain.status).toBe(201);
        expect(plain.body.options.password_options).toEqual(defaultPasswordOptions());
        expect(plain.body.options).not.toHaveProperty('passwordPolicy');
        const user = (password: string) =>
            h.mgmt('POST', '/users', { connection: 'plain', email: 'plain@example.com', password });
        expect((await user('Aa1!Aa1!Aa1!Aa')).body).toEqual(TOO_WEAK);
        const long = await user('a'.repeat(73));
        expect(long.status).toBe(400);
        expect(long.body).toEqual(TOO_LONG);

        const other = await h.mgmt('POST', '/connections', {
            name: 'other-options',
            strategy: 'auth0',
            options: { disable_signup: true },
        });
        expect(other.body.options.password_options).toEqual(defaultPasswordOptions());

        const legacy = await h.mgmt('POST', '/connections', {
            name: 'legacy',
            strategy: 'auth0',
            options: { passwordPolicy: 'good', password_complexity_options: { min_length: 8 } },
        });
        expect(legacy.body.options).toMatchObject({
            passwordPolicy: 'good',
            password_complexity_options: { min_length: 8 },
        });
        expect(legacy.body.options).not.toHaveProperty('password_options');
    });

    it('stores the password settings of a connection as Auth0 does', async () => {
        const none = await connectionWith('level-none', { passwordPolicy: 'none' });
        expect(passwordSettings(none.body.options)).toEqual({ passwordPolicy: null });
        expect(
            (await h.mgmt('POST', '/users', { connection: 'level-none', email: 'none@example.com', password: 'a' }))
                .status
        ).toBe(201);

        const complexityOnly = await connectionWith('complexity-only', {
            password_complexity_options: { min_length: 10 },
        });
        expect(passwordSettings(complexityOnly.body.options)).toEqual({
            passwordPolicy: 'good',
            password_complexity_options: { min_length: 10 },
        });
        const tenLetters = { connection: 'complexity-only', email: 'ten@example.com', password: 'aaaaaaaaaa' };
        expect((await h.mgmt('POST', '/users', tenLetters)).body).toEqual(TOO_WEAK);

        const historyOnly = await connectionWith('history-only', { password_history: { enable: true, size: 3 } });
        expect(passwordSettings(historyOnly.body.options)).toEqual({
            passwordPolicy: 'good',
            password_history: { enable: true, size: 3 },
        });

        const partial = await connectionWith('partial', { password_options: { complexity: { min_length: 8 } } });
        expect(passwordSettings(partial.body.options)).toEqual({
            password_options: {
                ...defaultPasswordOptions(),
                complexity: { ...(defaultPasswordOptions().complexity as object), min_length: 8 },
            },
        });
    });

    it('refuses an unknown level and a mix of the two kinds of password settings', async () => {
        for (const level of ['strong', 'constructor', 7]) {
            const unknown = await connectionWith('unknown-level', { passwordPolicy: level });
            expect(unknown.status).toBe(400);
            expect(unknown.body).toEqual({
                statusCode: 400,
                error: 'Bad Request',
                message: `Payload validation error: 'Invalid value ${JSON.stringify(level)}' on property options.passwordPolicy (Password strength level).`,
                errorCode: 'invalid_body',
            });
        }
        const both = await connectionWith('both-kinds', {
            passwordPolicy: 'low',
            password_options: { complexity: { min_length: 12 } },
        });
        expect(both.status).toBe(400);
        expect(both.body).toEqual({
            statusCode: 400,
            error: 'Bad Request',
            message:
                'Cannot set both password_options and legacy password settings (passwordPolicy, password_complexity_options, password_history, password_no_personal_info, password_dictionary)',
            errorCode: 'invalid_body',
        });
        expect((await h.mgmt('GET', '/connections?name=both-kinds')).body).toEqual([]);

        const patched = await h.mgmt('PATCH', `/connections/${tenant.connection.id}`, {
            options: { passwordPolicy: 'strong' },
        });
        expect(patched.status).toBe(400);
        expect((await h.mgmt('GET', `/connections/${tenant.connection.id}`)).body.options.passwordPolicy).toBe('good');
    });

    it('leaves a connection without a policy when its options are patched without password settings', async () => {
        for (const [name, options] of [
            ['patched-plain', undefined],
            ['patched-good', { passwordPolicy: 'good', password_complexity_options: { min_length: 8 } }],
        ] as const) {
            const created = await connectionWith(name, options);
            const patched = await h.mgmt('PATCH', `/connections/${created.body.id}`, {
                options: { disable_signup: true },
            });
            expect(patched.status).toBe(200);
            expect(passwordSettings(patched.body.options)).toEqual({});
            const user = await h.mgmt('POST', '/users', {
                connection: name,
                email: `${name}@example.com`,
                password: 'a',
            });
            expect(user.status).toBe(201);
        }

        // A PATCH stores what it is given: a minimum length stays without a level, so only the length is asked.
        const lengthOnly = await h.mgmt('PATCH', `/connections/${(await connectionWith('patched-length')).body.id}`, {
            options: { password_complexity_options: { min_length: 10 } },
        });
        expect(passwordSettings(lengthOnly.body.options)).toEqual({ password_complexity_options: { min_length: 10 } });
        const user = (email: string, password: string) =>
            h.mgmt('POST', '/users', { connection: 'patched-length', email, password });
        expect((await user('nine@example.com', 'Aaaaaaaa1')).body).toEqual(TOO_WEAK);
        expect((await user('ten@example.org', 'aaaaaaaaaa')).status).toBe(201);
        // The other settings are completed or refused as on a create.
        const none = await h.mgmt('PATCH', `/connections/${lengthOnly.body.id}`, {
            options: { passwordPolicy: 'none' },
        });
        expect(passwordSettings(none.body.options)).toEqual({ passwordPolicy: null });
        const partial = await h.mgmt('PATCH', `/connections/${lengthOnly.body.id}`, {
            options: { password_options: { complexity: { min_length: 8 } } },
        });
        expect(partial.body.options.password_options.history).toEqual({ active: false, size: 3 });
    });

    it('cuts a long password to 72 characters on a connection that truncates', async () => {
        const created = await connectionWith('truncating', {
            password_options: { complexity: { min_length: 8, max_length_exceeded: 'truncate' } },
        });
        expect(created.status).toBe(201);
        const long = PASSWORD.repeat(5).slice(0, 80);
        const user = await h.mgmt('POST', '/users', {
            connection: 'truncating',
            email: 'long@example.com',
            password: long,
        });
        expect(user.status).toBe(201);
        // Recorded from a real tenant: the first 72 characters are the password.
        expect((await login('long@example.com', long.slice(0, 72), 'truncating')).status).toBe(200);
        expect((await login('long@example.com', long, 'truncating')).status).toBe(200);
        expect((await login('long@example.com', long.slice(0, 71), 'truncating')).status).toBe(403);

        const changed = `${'Another1!'.repeat(9)}`;
        const id = encodeURIComponent(user.body.user_id);
        expect((await h.mgmt('PATCH', `/users/${id}`, { password: changed })).status).toBe(200);
        expect((await login('long@example.com', changed.slice(0, 72), 'truncating')).status).toBe(200);
        expect((await login('long@example.com', long.slice(0, 72), 'truncating')).status).toBe(403);
    });

    it('checks the plain password of a complete user record in a seed, and keeps one for another kind of connection', async () => {
        const record = (password: string, connection = CONNECTION) => ({
            version: 1 as const,
            users: [
                {
                    user_id: 'auth0|complete-record',
                    email: 'complete@example.com',
                    identities: [{ connection, user_id: 'complete-record', provider: 'auth0', isSocial: false }],
                    password,
                },
            ],
        });
        expect(() => h.mock.importSeed(record('aaaaaaa1'))).toThrow('PasswordStrengthError: Password is too weak');
        expect((await h.mgmt('GET', '/users/auth0%7Ccomplete-record')).status).toBe(404);
        h.mock.importSeed(record('Aaaaaaa1'));
        expect((await login('complete@example.com', 'Aaaaaaa1')).status).toBe(200);
        // Only database connections have a policy.
        expect(() => h.mock.importSeed(record('a', 'some-enterprise-connection'))).not.toThrow();
    });

    it('checks plain passwords in seeds the same way', async () => {
        const seedUser = (password: string) => () =>
            h.mock.importSeed({
                version: 1,
                users: [{ connection: CONNECTION, email: 'seeded@example.com', password }],
            });
        expect(seedUser('aaaaaaa1')).toThrow('PasswordStrengthError: Password is too weak');
        expect((await h.mgmt('GET', '/users-by-email?email=seeded@example.com')).body).toEqual([]);
        expect(seedUser('Aaaaaaa1')).not.toThrow();
    });
});

describe('password history', () => {
    let h: Harness;
    let tenant: Tenant;
    let alice: string;
    beforeAll(async () => {
        h = await startMock();
        tenant = await provisionTenant(h);
        alice = `/users/${enc(tenant.users.alice)}`;
        // What the Terraform provider sends for `password_history { enable = true, size = 3 }`.
        const patched = await h.mgmt('PATCH', `/connections/${tenant.connection.id}`, {
            options: {
                passwordPolicy: 'good',
                password_complexity_options: { min_length: 8 },
                password_history: { enable: true, size: 3 },
            },
        });
        expect(patched.status).toBe(200);
    });
    afterAll(() => h.close());

    const change = (password: string) => h.mgmt('PATCH', alice, { password });

    it('rejects the current password', async () => {
        const res = await change(PASSWORD);
        expect(res.status).toBe(400);
        expect(res.body).toEqual(USED_BEFORE);
    });

    it('remembers the three most recent passwords, the current one included', async () => {
        expect((await change('First!Passw0rd')).status).toBe(200);
        expect((await change('Second!Passw0rd')).status).toBe(200);
        // Two changes back: still one of the last three.
        expect((await change(PASSWORD)).body).toEqual(USED_BEFORE);
        expect((await change('First!Passw0rd')).body).toEqual(USED_BEFORE);
        expect((await change('Third!Passw0rd')).status).toBe(200);
        // Three changes back: no longer remembered.
        expect((await change(PASSWORD)).status).toBe(200);
    });

    it('applies a smaller history at once, and a larger one only to passwords set from then on', async () => {
        const dana = await h.mgmt('POST', '/users', {
            connection: CONNECTION,
            email: 'dana@example.com',
            password: PASSWORD,
        });
        const path = `/users/${encodeURIComponent(dana.body.user_id)}`;
        const set = (password: string) => h.mgmt('PATCH', path, { password });
        const history = (size: number) =>
            h.mgmt('PATCH', `/connections/${tenant.connection.id}`, {
                options: {
                    passwordPolicy: 'good',
                    password_complexity_options: { min_length: 8 },
                    password_history: { enable: size > 0, size: Math.max(size, 1) },
                },
            });
        try {
            expect((await set('Dana!Passw0rd1')).status).toBe(200);
            expect((await set('Dana!Passw0rd2')).status).toBe(200);
            expect((await set(PASSWORD)).body).toEqual(USED_BEFORE);

            // A history of two covers the current password and the one before it.
            await history(2);
            expect((await set('Dana!Passw0rd1')).body).toEqual(USED_BEFORE);
            expect((await set(PASSWORD)).status).toBe(200);

            // Growing again does not bring back what the smaller history let go.
            await history(3);
            expect((await set('Dana!Passw0rd1')).status).toBe(200);
            expect((await set('Dana!Passw0rd2')).body).toEqual(USED_BEFORE);

            // Without a history nothing is remembered, also after it is switched on again.
            await history(0);
            expect((await set(PASSWORD)).status).toBe(200);
            expect((await set('Dana!Passw0rd3')).status).toBe(200);
            await history(3);
            expect((await set('Dana!Passw0rd1')).status).toBe(200);
            expect((await set('Dana!Passw0rd3')).body).toEqual(USED_BEFORE);
        } finally {
            await history(3);
        }
    });

    it('never returns the history and ignores one sent by a client', async () => {
        const res = await h.mgmt('PATCH', alice, { password_history: [], nickname: 'al' });
        expect(res.status).toBe(200);
        expect(res.body).not.toHaveProperty('password_history');
        expect((await h.mgmt('GET', alice)).body).not.toHaveProperty('password_history');
        expect((await change('Third!Passw0rd')).body).toEqual(USED_BEFORE);
    });

    it('rejects a used password on the ticket page, and remembers the one it replaces', async () => {
        const eve = await h.mgmt('POST', '/users', {
            connection: CONNECTION,
            email: 'eve@example.com',
            password: PASSWORD,
        });
        const path = `/users/${encodeURIComponent(eve.body.user_id)}`;
        expect((await h.mgmt('PATCH', path, { password: 'Eve!Passw0rd1' })).status).toBe(200);
        const created = await h.mgmt('POST', '/tickets/password-change', { user_id: eve.body.user_id });
        const ticket = new URL(created.body.ticket).searchParams.get('ticket');
        const verify = await h.fetch(`/u/reset-verify?ticket=${ticket}`);
        const form = verify.headers.get('location') ?? '';
        const submit = (password: string) =>
            postForm(h, form, { 'password-reset': password, 're-enter-password': password, action: 'default' });

        for (const usedPassword of [PASSWORD, 'Eve!Passw0rd1']) {
            const used = await submit(usedPassword);
            expect(used.status).toBe(400);
            expect(await used.text()).toContain(
                '<span id="error-element-re-enter-password" class="ulp-input-error-message" data-error-code="password-previously-used">Password has previously been used</span>'
            );
        }
        expect((await submit('Eve!Passw0rd2')).status).toBe(200);
        // The page keeps the history as the Management API does: all three are still remembered.
        for (const remembered of ['Eve!Passw0rd2', 'Eve!Passw0rd1', PASSWORD]) {
            expect((await h.mgmt('PATCH', path, { password: remembered })).body).toEqual(USED_BEFORE);
        }
    });
});
