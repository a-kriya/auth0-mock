import {
    createUser,
    enableClient,
    enc,
    PASSWORD,
    PASSWORD_REALM,
    passwordClient,
    plainConnection,
    policyConnection,
    PREFIX,
    userEmail,
    userPath,
} from '../fixtures.ts';
import type { Suite } from '../probe.ts';
import { obj, view, type Json } from '../record.ts';

interface OwnConnection {
    id: string;
    name: string;
}

/** Letters with no run of neighbours in the alphabet and no repeats, to pad the passwords that test such runs. */
const FILLER = 'kqzmwv';

export const passwords: Suite = {
    name: 'passwords',
    about: 'Password policy of a database connection: the stored options and the strength each policy asks for',
    async run(p) {
        const policy = await policyConnection(p);
        const plain = await plainConnection(p);
        const ok = view.ok();
        /** The password settings among a connection's options. */
        const stored = (body: unknown) =>
            view.fields(
                'passwordPolicy',
                'password_complexity_options',
                'password_history',
                'password_options'
            )(obj(body).options);

        /**
         * A recorded create of a connection the probe owns. Returns it when the target accepts the options;
         * the probe's own application is then enabled on it, which Auth0 needs before it creates users there.
         */
        const connectionWith = async (
            name: string,
            key: string,
            options?: Json
        ): Promise<OwnConnection | undefined> => {
            const body = { name: `${PREFIX}-pw-${key}`, strategy: 'auth0', ...(options ? { options } : {}) };
            // Auth0 deletes connections asynchronously, so a name used by an earlier run may still be taken.
            const reply = await p.waitFor(
                `connection ${body.name}`,
                () => p.mgmt('POST', '/connections', body),
                (answer) => answer.status !== 409
            );
            await p.record(name, { method: 'POST', path: '/api/v2/connections', body }, reply, { view: stored });
            const id = obj(reply.body).id;
            if (reply.status !== 201 || typeof id !== 'string') return undefined;
            p.alias(id, `connection:pw-${key}`);
            if (p.target.clientId) await enableClient(p, p.target.clientId, id);
            return { id, name: body.name };
        };
        const drop = async (connection: OwnConnection | undefined) => {
            if (connection) await p.mgmt('DELETE', `/connections/${connection.id}`);
        };
        /** A create that may fail; the user is removed again when the target accepts it. */
        const create = async (name: string, connection: string, password: string) => {
            const body = { connection, email: userEmail('pw-fresh'), email_verified: true, password };
            const reply = await p.check(name, 'POST', '/users', body, { view: ok });
            const id = obj(reply.body).user_id;
            if (reply.status < 300 && typeof id === 'string') await p.mgmt('DELETE', `/users/${enc(id)}`);
        };
        /** Create a connection, try each password on it, and remove it again. */
        const tryPasswords = async (
            name: string,
            key: string,
            options: Json | undefined,
            attempts: Record<string, string>
        ) => {
            const connection = await connectionWith(`create a connection ${name}`, key, options);
            if (!connection) return;
            for (const [what, password] of Object.entries(attempts)) {
                await create(`${name}: ${what}`, connection.name, password);
            }
            await drop(connection);
        };

        // --- The options a connection keeps when it is created with the fields Terraform sends ---
        await p.check('legacy password options as stored', 'GET', `/connections/${policy.id}`, undefined, {
            view: stored,
        });

        // --- Strength: `good` with a minimum of 8 characters ---
        await create('good policy: 7 characters of four types', policy.name, 'Aa1!aaa');
        await create('good policy: 8 characters of two types', policy.name, 'aaaaaaa1');
        await create('good policy: 8 characters of three types', policy.name, 'Aaaaaaa1');
        await create('good policy: 8 characters of three types without lower case', policy.name, 'AAAAAA1!');

        // --- Strength: a connection created without options ---
        await create('default policy: 14 characters of four types', plain.name, 'Aa1!Aa1!Aa1!Aa');
        await create('default policy: 15 lower-case letters', plain.name, 'abcdefghijklmno');
        await create('default policy: 72 characters', plain.name, 'a'.repeat(72));
        await create('default policy: 73 characters', plain.name, 'a'.repeat(73));

        // --- The `passwordPolicy` levels on their own, so with each level's own minimum length ---
        await tryPasswords('with passwordPolicy none', 'none', { passwordPolicy: 'none' }, { '1 character': 'a' });
        await tryPasswords(
            'with passwordPolicy low',
            'low',
            { passwordPolicy: 'low' },
            { '5 characters': 'aaaaa', '6 characters': 'aaaaaa' }
        );
        await tryPasswords(
            'with passwordPolicy fair',
            'fair',
            { passwordPolicy: 'fair' },
            {
                '7 characters of three types': 'Aaaaaa1',
                '8 characters of two types': 'aaaaaaa1',
                '8 characters of three types': 'Aaaaaaa1',
            }
        );
        await tryPasswords(
            'with passwordPolicy good',
            'good',
            { passwordPolicy: 'good' },
            { '7 characters of four types': 'Aa1!aaa', '8 characters of three types': 'Aaaaaaa1' }
        );
        await tryPasswords(
            'with passwordPolicy excellent',
            'excellent',
            { passwordPolicy: 'excellent' },
            {
                '9 characters of three types': 'Abcdefgh1',
                '10 characters of three types': 'Abcdefghi1',
                '10 characters with two identical in a row': 'Abccdefgh1',
                '10 characters with three identical in a row': 'Abcccdefg1',
            }
        );
        await tryPasswords('with an unknown passwordPolicy', 'unknown', { passwordPolicy: 'strong' }, {});

        // --- Which policy applies when the options name it only in part, or not at all ---
        const shortAndLong = {
            '1 character': 'a',
            '8 lower-case letters': 'aaaaaaaa',
            '15 lower-case letters': 'abcdefghijklmno',
        };
        await tryPasswords('with other options only', 'other', { disable_signup: true }, shortAndLong);
        await tryPasswords(
            'with password_complexity_options only',
            'complexity',
            { password_complexity_options: { min_length: 10 } },
            { '9 lower-case letters': 'aaaaaaaaa', '10 lower-case letters': 'aaaaaaaaaa' }
        );
        await tryPasswords(
            'with a partial password_options',
            'partial',
            { password_options: { complexity: { min_length: 8 } } },
            { '7 lower-case letters': 'aaaaaaa', '8 lower-case letters': 'aaaaaaaa' }
        );
        await tryPasswords(
            'with passwordPolicy and password_options',
            'both',
            { passwordPolicy: 'low', password_options: { complexity: { min_length: 12 } } },
            { '6 lower-case letters': 'aaaaaa', '12 lower-case letters': 'aaaaaaaaaaaa' }
        );
        // A PATCH replaces the options as a whole, so one that names no password setting removes them.
        for (const [name, key, options, attempts] of [
            ['of a connection without password settings', 'patched-plain', undefined, shortAndLong],
            [
                'of a connection with passwordPolicy good',
                'patched-good',
                { passwordPolicy: 'good', password_complexity_options: { min_length: 8 } },
                {
                    '1 character': 'a',
                    '8 characters of two types': 'aaaaaaa1',
                    '8 characters of three types': 'Aaaaaaa1',
                },
            ],
        ] as const) {
            const connection = await connectionWith(`create a connection to patch the options ${name}`, key, options);
            if (!connection) continue;
            const patched = await p.check(
                `patch the options ${name} with other options only`,
                'PATCH',
                `/connections/${connection.id}`,
                { options: { disable_signup: true } },
                { view: stored }
            );
            if (patched.status === 200) {
                for (const [what, password] of Object.entries(attempts)) {
                    await create(`after patching the options ${name}: ${what}`, connection.name, password);
                }
            }
            await drop(connection);
        }
        // The same settings as on a create, to see whether a PATCH completes them the same way.
        const patchable = await connectionWith(
            'create a connection to patch its password settings',
            'patched-settings'
        );
        if (patchable) {
            for (const [name, options] of [
                ['a partial password_options', { password_options: { complexity: { min_length: 8 } } }],
                ['passwordPolicy none', { passwordPolicy: 'none' }],
                ['an unknown passwordPolicy', { passwordPolicy: 'strong' }],
                [
                    'passwordPolicy and password_options',
                    { passwordPolicy: 'low', password_options: { complexity: { min_length: 12 } } },
                ],
                ['password_complexity_options only', { password_complexity_options: { min_length: 10 } }],
            ] as const) {
                await p.check(
                    `patch the options with ${name}`,
                    'PATCH',
                    `/connections/${patchable.id}`,
                    { options },
                    { view: stored }
                );
            }
            // The last PATCH leaves a minimum length without a level, which a create never does.
            for (const [what, password] of Object.entries({
                '1 character': 'a',
                '10 lower-case letters': 'aaaaaaaaaa',
                '9 characters of three types': 'Aaaaaaaa1',
                '10 characters of three types': 'Aaaaaaaaa1',
            })) {
                await create(
                    `after patching the options with password_complexity_options only: ${what}`,
                    patchable.name,
                    password
                );
            }
            await drop(patchable);
        }

        // --- The rules of `password_options.complexity` ---
        const complexity = (rules: Json) => ({ password_options: { complexity: { min_length: 8, ...rules } } });
        await tryPasswords(
            'that asks for three of the four character types',
            'three-of-four',
            complexity({
                character_type_rule: 'three_of_four',
                character_types: ['lowercase', 'uppercase', 'number', 'special'],
            }),
            { '8 characters of two types': 'aaaaaaa1', '8 characters of three types': 'Aaaaaaa1' }
        );
        await tryPasswords(
            'that asks for upper case and special characters',
            'all-types',
            complexity({ character_type_rule: 'all', character_types: ['uppercase', 'special'] }),
            { '8 upper-case letters': 'AAAAAAAA', '7 upper-case letters and a special character': 'AAAAAAA!' }
        );
        await tryPasswords(
            'that blocks identical characters',
            'identical',
            complexity({ identical_characters: 'block' }),
            { 'two identical in a row': `${FILLER}aa`, 'three identical in a row': `${FILLER}aaa` }
        );
        await tryPasswords(
            'that blocks sequential characters',
            'sequential',
            complexity({ sequential_characters: 'block' }),
            {
                'two letters in sequence': `${FILLER}ab`,
                'three letters in sequence': `${FILLER}abc`,
                'four letters in sequence': `${FILLER}abcd`,
                'three digits in sequence': `${FILLER}123`,
                'three letters in reverse sequence': `${FILLER}cba`,
            }
        );

        // --- A longer password than the limit, on a connection told to truncate it ---
        const truncating = await connectionWith(
            'create a connection that truncates long passwords',
            'truncate',
            complexity({ max_length_exceeded: 'truncate' })
        );
        if (truncating) {
            const web = await passwordClient(p);
            await enableClient(p, web.client_id, truncating.id);
            const long = PASSWORD.repeat(4);
            const email = userEmail('pw-long');
            const created = await p.check(
                'truncating policy: 80 characters',
                'POST',
                '/users',
                { connection: truncating.name, email, email_verified: true, password: long },
                { view: ok }
            );
            if (created.status === 201) {
                const login = (name: string, password: string) =>
                    p.checkAuth(
                        name,
                        'POST',
                        '/oauth/token',
                        { grant_type: PASSWORD_REALM, realm: truncating.name, ...web, username: email, password },
                        { view: ok }
                    );
                await login('truncating policy: log in with the first 72 of the 80 characters', long.slice(0, 72));
                await login('truncating policy: log in with all 80 characters', long);
                await login('truncating policy: log in with the first 71 of the 80 characters', long.slice(0, 71));
                await p.mgmt('DELETE', `/users/${enc(String(obj(created.body).user_id))}`);
            }
            await drop(truncating);
        }

        // --- History: a free tenant has no entitlement for it, so its rules cannot be measured here ---
        const withHistory = await connectionWith('create a connection with a password history', 'history', {
            password_history: { enable: true, size: 3 },
        });
        await drop(withHistory);
        const withHistoryOptions = await connectionWith(
            'create a connection with a password history in password_options',
            'history-options',
            { password_options: { history: { active: true, size: 3 } } }
        );
        await drop(withHistoryOptions);

        await createUser(p, 'pw', { connection: policy.name });
        await p.check('patch 8 characters of two types', 'PATCH', userPath('pw'), { password: 'aaaaaaa1' });
        // Set first, so the case does not depend on whether the target took the password above.
        const current = `${PASSWORD}-2`;
        await p.must('set a password', p.mgmt('PATCH', userPath('pw'), { password: current }), 200);
        await p.check(
            'patch the current password without a history',
            'PATCH',
            userPath('pw'),
            { password: current },
            { view: ok }
        );
    },
};
