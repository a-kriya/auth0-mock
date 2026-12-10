/**
 * Resources the suites share, and the cleanup that removes them. Everything the probe creates carries
 * `PREFIX` in its name, identifier or email, so a later run can find and remove what a crashed run left.
 */
import type { Probe } from './probe.ts';
import { obj, type Json } from './record.ts';

export const PREFIX = 'auth0-mock-probe';
/** Present in every new tenant; created on targets that lack it and never deleted. */
export const CONNECTION = 'Username-Password-Authentication';
export const PASSWORD = 'Pr0be!Passw0rd!Pr0be';
export const PASSWORD_REALM = 'http://auth0.com/oauth/grant-type/password-realm';
export const API_IDENTIFIER = `https://${PREFIX}/api`;
export const POST_LOGIN_BINDINGS = '/actions/triggers/post-login/bindings';

/** Users with a fixed id (`auth0|auth0-mock-probe-<key>`). Add a key here before using it in a suite. */
export const USER_KEYS = [
    'users',
    'profile',
    'other',
    'metadata',
    'roles',
    'actions',
    'witness',
    'oauth',
    'blocked',
    'tickets',
    'pw',
    'reset',
    'reset-blocked',
    'reset-rules',
    'reset-plain',
] as const;
export type UserKey = (typeof USER_KEYS)[number];

export const enc = encodeURIComponent;
export const userId = (key: UserKey) => `auth0|${PREFIX}-${key}`;
export const userEmail = (key: string) => `${PREFIX}-${key}@example.com`;
export const userPath = (key: UserKey) => `/users/${enc(userId(key))}`;

export function connection(p: Probe): Promise<{ id: string; name: string }> {
    return p.memo('connection', async () => {
        const found = await p.must('list connections', p.mgmt('GET', `/connections?name=${enc(CONNECTION)}`), 200);
        const existing =
            (found as Json[]).find((c) => c.name === CONNECTION) ??
            (await p.must(
                'create connection',
                p.mgmt('POST', '/connections', { name: CONNECTION, strategy: 'auth0' }),
                201
            ));
        p.alias(existing.id, 'connection:default');
        return { id: String(existing.id), name: CONNECTION };
    });
}

/**
 * The password policy the way the `auth0/auth0` Terraform provider sends it: the fields Auth0 had before
 * `password_options`. A password history is left out because a free tenant refuses it (`passwords` suite).
 */
export const LEGACY_PASSWORD_OPTIONS = {
    passwordPolicy: 'good',
    password_complexity_options: { min_length: 8 },
};

/**
 * A database connection the probe owns, so its password policy can be set without touching the tenant's own
 * connection. The reset client and the probe's own application are enabled on it. Auth0 deletes connections asynchronously, so the name of one removed by the cleanup just before
 * may still be taken for a while.
 */
function ownConnection(p: Probe, key: string, options?: Json): Promise<{ id: string; name: string }> {
    return p.memo(`connection:${key}`, async () => {
        const name = `${PREFIX}-${key}`;
        const body = { name, strategy: 'auth0', ...(options ? { options } : {}) };
        const created = await p.waitFor(
            `connection ${name}`,
            () => p.mgmt('POST', '/connections', body),
            (reply) => reply.status !== 409
        );
        const connection = await p.must(`create connection ${name}`, Promise.resolve(created), 201);
        p.alias(connection.id, `connection:${key}`);
        // Auth0 only creates users in a connection that is enabled for the application calling the Management API.
        if (p.target.clientId) await enableClient(p, p.target.clientId, String(connection.id));
        await enableClient(p, (await resetClient(p)).client_id, String(connection.id));
        return { id: String(connection.id), name };
    });
}

/** A connection with the `good` policy and a minimum of 8 characters. */
export const policyConnection = (p: Probe) => ownConnection(p, 'policy', LEGACY_PASSWORD_OPTIONS);

/** A connection created without options, so with the target's default password policy. */
export const plainConnection = (p: Probe) => ownConnection(p, 'plain');

/** A connection whose `password_options` use every complexity rule a free tenant allows. */
export const rulesConnection = (p: Probe) =>
    ownConnection(p, 'rules', {
        password_options: {
            complexity: {
                min_length: 8,
                character_type_rule: 'all',
                character_types: ['lowercase', 'number'],
                identical_characters: 'block',
                sequential_characters: 'block',
            },
        },
    });

/** Create a user with a fixed id. Fails when it already exists; use `resetUser` for a clean one. */
export async function createUser(p: Probe, key: UserKey, extra: Json = {}): Promise<string> {
    if (extra.connection === undefined) await connection(p);
    const user = await p.must(
        `create user ${key}`,
        p.mgmt('POST', '/users', {
            connection: CONNECTION,
            user_id: `${PREFIX}-${key}`,
            email: userEmail(key),
            email_verified: true,
            password: PASSWORD,
            ...extra,
        }),
        201
    );
    return String(user.user_id);
}

/** The user for `key`, created on first use and then shared. */
export const user = (p: Probe, key: UserKey, extra: Json = {}): Promise<string> =>
    p.memo(`user:${key}`, () => createUser(p, key, extra));

/** Delete and recreate a user: the only reset that behaves the same on every target. */
export async function resetUser(p: Probe, key: UserKey, extra: Json = {}): Promise<string> {
    await p.mgmt('DELETE', userPath(key));
    p.forget(`user:${key}`);
    return user(p, key, extra);
}

/** An API with RBAC enabled and two scopes, `read:things` and `write:things`. */
export function api(p: Probe): Promise<{ id: string; identifier: string }> {
    return p.memo('api', async () => {
        const created = await p.must(
            'create API',
            p.mgmt('POST', '/resource-servers', {
                name: `${PREFIX}-api`,
                identifier: API_IDENTIFIER,
                signing_alg: 'RS256',
                scopes: [
                    { value: 'read:things', description: 'Read things' },
                    { value: 'write:things', description: 'Write things' },
                ],
                enforce_policies: true,
                token_dialect: 'access_token_authz',
                allow_offline_access: true,
            }),
            201
        );
        p.alias(created.id, 'api');
        return { id: String(created.id), identifier: API_IDENTIFIER };
    });
}

export interface ClientFixture {
    client_id: string;
    client_secret: string;
}

function client(p: Probe, key: string, body: Json): Promise<ClientFixture> {
    return p.memo(`client:${key}`, async () => {
        const created = await p.must(
            `create client ${key}`,
            p.mgmt('POST', '/clients', { name: `${PREFIX}-${key}`, oidc_conformant: true, ...body }),
            201
        );
        p.alias(created.client_id, `client:${key}`);
        return { client_id: String(created.client_id), client_secret: String(created.client_secret) };
    });
}

/** A confidential client allowed to use the password-realm and refresh-token grants on the connection. */
export function passwordClient(p: Probe): Promise<ClientFixture> {
    return p.memo('client:password:enabled', async () => {
        const created = await client(p, 'password-client', {
            app_type: 'regular_web',
            grant_types: [PASSWORD_REALM, 'refresh_token'],
            token_endpoint_auth_method: 'client_secret_post',
        });
        await enableClient(p, created.client_id);
        return created;
    });
}

export const RESET_LOGIN_URI = `https://${PREFIX}.example.com/login`;

/** A single-page application with a login URI, for the link password-change ticket pages offer back to it. */
export const resetClient = (p: Probe): Promise<ClientFixture> =>
    client(p, 'reset-client', { app_type: 'spa', initiate_login_uri: RESET_LOGIN_URI });

export const LOGIN_CALLBACK = `https://${PREFIX}.example.com/callback`;

/** A web application that logs users in through the login page, enabled on the tenant's own connection. */
export function loginClient(p: Probe): Promise<ClientFixture> {
    return p.memo('client:login:enabled', async () => {
        const created = await client(p, 'login-client', {
            app_type: 'regular_web',
            callbacks: [LOGIN_CALLBACK],
            grant_types: ['authorization_code'],
        });
        await enableClient(p, created.client_id);
        return created;
    });
}

/** A machine-to-machine client. Each key is a separate client so suites do not share grants. */
export const m2mClient = (p: Probe, key: string): Promise<ClientFixture> =>
    client(p, `m2m-${key}`, {
        app_type: 'non_interactive',
        grant_types: ['client_credentials'],
        token_endpoint_auth_method: 'client_secret_post',
    });

/** Enable a client on a connection: the tenant's own one unless `connectionId` names another. */
export async function enableClient(p: Probe, clientId: string, connectionId?: string): Promise<void> {
    const id = connectionId ?? (await connection(p)).id;
    const enabled = await p.mgmt('PATCH', `/connections/${id}/clients`, [{ client_id: clientId, status: true }]);
    if (enabled.status < 300) return;
    // Tenants without the enabled-clients endpoint take the list on the connection itself.
    const current = await p.must('read connection', p.mgmt('GET', `/connections/${id}`), 200);
    await p.must(
        'enable client on connection',
        p.mgmt('PATCH', `/connections/${id}`, {
            enabled_clients: [...((current.enabled_clients as string[] | undefined) ?? []), clientId],
        }),
        200
    );
}

export async function grant(p: Probe, clientId: string, audience: string, scope: string[]): Promise<string> {
    const created = await p.must(
        'create client grant',
        p.mgmt('POST', '/client-grants', { client_id: clientId, audience, scope }),
        201
    );
    return String(created.id);
}

/** A client_credentials access token for `audience`. */
export async function clientToken(p: Probe, c: ClientFixture, audience: string): Promise<string> {
    const body = await p.must(
        'client_credentials token',
        p.auth('POST', '/oauth/token', { grant_type: 'client_credentials', ...c, audience }),
        200
    );
    return String(body.access_token);
}

/** A role holding the given scopes of the shared API. */
export function role(p: Probe, key: string, scopes: string[]): Promise<string> {
    return p.memo(`role:${key}`, async () => {
        const { identifier } = await api(p);
        const created = await p.must(
            `create role ${key}`,
            p.mgmt('POST', '/roles', { name: `${PREFIX}-${key}`, description: `Probe role ${key}` }),
            200
        );
        p.alias(created.id, `role:${key}`);
        if (scopes.length > 0) {
            await p.must(
                'add role permissions',
                p.mgmt('POST', `/roles/${created.id}/permissions`, {
                    permissions: scopes.map((permission_name) => ({
                        permission_name,
                        resource_server_identifier: identifier,
                    })),
                }),
                201
            );
        }
        return String(created.id);
    });
}

// --- Post-login Actions ---

const isProbeBinding = (binding: Json) => String(binding.display_name).startsWith(PREFIX);
const bindingRef = (binding: Json): Json => ({
    ref: { type: 'action_id', value: obj(binding.action).id },
    display_name: binding.display_name,
});

/** References to the bindings that do not belong to the probe. */
export async function foreignBindings(p: Probe): Promise<Json[]> {
    const reply = await p.mgmt('GET', POST_LOGIN_BINDINGS);
    const bindings = (obj(reply.body).bindings as Json[] | undefined) ?? [];
    return bindings.filter((b) => !isProbeBinding(b)).map(bindingRef);
}

/**
 * Bind the given probe actions after the tenant's own. Auth0 applies the change to logins some seconds later,
 * and later still for an action that was only just deployed, so callers must check that it took effect.
 */
export async function bind(p: Probe, refs: Json[]): Promise<void> {
    await p.must(
        'bind actions',
        p.mgmt('PATCH', POST_LOGIN_BINDINGS, { bindings: [...p.originalBindings, ...refs] }),
        200
    );
}

/** Create, build and deploy a post-login action; returns the reference used to bind it. */
export function action(p: Probe, key: string, code: string): Promise<Json> {
    return p.memo(`action:${key}`, async () => {
        const name = `${PREFIX}-${key}`;
        const created = await p.must(
            `create action ${key}`,
            p.mgmt('POST', '/actions/actions', {
                name,
                supported_triggers: [{ id: 'post-login', version: 'v3' }],
                code,
                runtime: 'node22',
            }),
            201
        );
        p.alias(created.id, `action:${key}`);
        const path = `/actions/actions/${created.id}`;
        await waitForAction(p, path, (a) => a.status === 'built');
        await p.must(`deploy action ${key}`, p.mgmt('POST', `${path}/deploy`), 200);
        await waitForAction(p, path, (a) => a.all_changes_deployed === true);
        return { ref: { type: 'action_id', value: created.id }, display_name: name };
    });
}

/** Auth0 builds and deploys actions asynchronously. */
export async function waitForAction(p: Probe, path: string, done: (action: Json) => boolean): Promise<void> {
    await p.waitFor(
        `action ${path}`,
        () => p.mgmt('GET', path),
        (reply) => done(obj(reply.body))
    );
}

// --- Cleanup ---

async function list(p: Probe, path: string, key?: string): Promise<Json[]> {
    const reply = await p.mgmt('GET', path);
    const items = key ? obj(reply.body)[key] : reply.body;
    return reply.status === 200 && Array.isArray(items) ? (items as Json[]) : [];
}

/** Remove everything the probe owns and put the tenant's own trigger bindings back. */
export async function cleanup(p: Probe): Promise<void> {
    const bindings = await list(p, POST_LOGIN_BINDINGS, 'bindings');
    if (bindings.some(isProbeBinding)) {
        await p.mgmt('PATCH', POST_LOGIN_BINDINGS, { bindings: p.originalBindings });
    }
    for (const item of await list(p, '/actions/actions?per_page=100', 'actions')) {
        if (String(item.name).startsWith(PREFIX)) await p.mgmt('DELETE', `/actions/actions/${item.id}?force=true`);
    }
    for (const key of USER_KEYS) await p.mgmt('DELETE', userPath(key));
    // Users created without a fixed id are deleted by their suite; this catches the ones a crash left behind.
    for (const item of await list(p, `/users?q=${enc(`email:${PREFIX}*`)}&search_engine=v3&per_page=100`)) {
        await p.mgmt('DELETE', `/users/${enc(String(item.user_id))}`);
    }
    for (const item of await list(p, `/roles?name_filter=${PREFIX}&per_page=100`)) {
        await p.mgmt('DELETE', `/roles/${item.id}`);
    }
    for (const item of await list(p, '/clients?fields=client_id,name&include_fields=true&per_page=100')) {
        if (String(item.name).startsWith(PREFIX)) await p.mgmt('DELETE', `/clients/${item.client_id}`);
    }
    for (const item of await list(p, '/resource-servers?per_page=100')) {
        if (String(item.identifier).startsWith(`https://${PREFIX}`))
            await p.mgmt('DELETE', `/resource-servers/${item.id}`);
    }
    for (const item of await list(p, '/connections?per_page=100')) {
        if (String(item.name).startsWith(PREFIX)) await p.mgmt('DELETE', `/connections/${item.id}`);
    }
}
