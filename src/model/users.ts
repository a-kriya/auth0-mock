import { createHash, randomBytes, scryptSync, timingSafeEqual } from 'node:crypto';
import { badRequest, conflict } from '../errors.ts';
import type { Entity } from '../store/collection.ts';
import { generateId } from '../store/ids.ts';
import type { Store } from '../store/store.ts';
import { isPlainObject } from '../util/merge.ts';
import { jsonTypeName, optionalString, rejectInvalidFieldNames, requireString } from './validate.ts';

const SCRYPT = { N: 1024, r: 8, p: 1 };

export function hashPassword(password: string): string {
    const salt = randomBytes(16);
    const hash = scryptSync(password, salt, 32, SCRYPT);
    return `scrypt$${salt.toString('base64url')}$${hash.toString('base64url')}`;
}

export function verifyPassword(stored: unknown, password: string): boolean {
    if (typeof stored !== 'string') return false;
    const [scheme, salt, hash] = stored.split('$');
    if (scheme !== 'scrypt' || !salt || !hash) return false;
    const expected = Buffer.from(hash, 'base64url');
    const actual = scryptSync(password, Buffer.from(salt, 'base64url'), expected.length, SCRYPT);
    return expected.length === actual.length && timingSafeEqual(expected, actual);
}

export function gravatar(email: string): string {
    const digest = createHash('md5').update(email.trim().toLowerCase()).digest('hex');
    const initials = email.slice(0, 2).toLowerCase();
    return `https://s.gravatar.com/avatar/${digest}?s=480&r=pg&d=https%3A%2F%2Fcdn.auth0.com%2Favatars%2F${initials}.png`;
}

export function identitiesOf(user: Entity): Entity[] {
    return Array.isArray(user.identities) ? (user.identities as Entity[]) : [];
}

export function userConnection(user: Entity): string | undefined {
    const first = identitiesOf(user)[0];
    return typeof first?.connection === 'string' ? first.connection : undefined;
}

export function findUserByEmail(store: Store, email: string, connection?: string): Entity | undefined {
    const wanted = email.toLowerCase();
    return store.users.find(
        (u) =>
            typeof u.email === 'string' &&
            u.email.toLowerCase() === wanted &&
            (connection === undefined || userConnection(u) === connection)
    );
}

/** The view returned by the Management API: internal fields removed, brute-force blocks attached. */
export function publicUser(store: Store, user: Entity): Entity {
    const { password_hash: _p, ...view } = user;
    const blocks = store.userBlocks.get(String(user.user_id));
    if (blocks && blocks.length > 0) view.blocked_for = blocks.map((b) => ({ ...b }));
    return view;
}

/** Auth0 checks `app_metadata` before `user_metadata`, whatever their order in the body. */
const METADATA_KEYS = ['app_metadata', 'user_metadata'] as const;

/** Names Auth0 refuses at the top level of `app_metadata`. */
const RESERVED_APP_METADATA = new Set([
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
]);

/** Property descriptions Auth0 appends to type errors; they differ between POST and PATCH. */
const METADATA_DESCRIPTIONS = {
    create: {
        user_metadata: "Data related to the user that does not affect the application's core functionality",
        app_metadata: "Data related to the user that does affect the application's core functionality",
    },
    update: {
        user_metadata: 'User metadata to which this user has read/write access',
        app_metadata: 'User metadata to which this user has read-only access',
    },
};

/** Reject metadata keys Auth0 cannot store. Used by every path that writes user metadata. */
function rejectInvalidMetadataKeys(entity: Entity): void {
    for (const key of METADATA_KEYS) rejectInvalidFieldNames(entity[key], key);
}

/**
 * Validate `user_metadata` / `app_metadata` the way the Management API does (order and wording recorded from
 * a real tenant): wrong types and reserved `app_metadata` names are reported first and together, then key
 * names. PATCH accepts `null`; POST does not.
 */
export function validateUserMetadata(entity: Entity, mode: 'create' | 'update'): void {
    const problems: string[] = [];
    for (const key of METADATA_KEYS) {
        const value = entity[key];
        if (value === undefined || (value === null && mode === 'update')) continue;
        if (!isPlainObject(value)) {
            const expected = mode === 'update' ? 'object,null' : 'object';
            problems.push(
                `Payload validation error: 'Expected type ${expected} but found type ${jsonTypeName(value)}' on property ${key} (${METADATA_DESCRIPTIONS[mode][key]}).`
            );
        } else if (key === 'app_metadata') {
            const reserved = Object.keys(value).find((name) => RESERVED_APP_METADATA.has(name));
            if (reserved) problems.push(`Payload validation error: 'Invalid property app_metadata.${reserved}'.`);
        }
    }
    if (problems.length > 0) throw badRequest(problems.join(' (also) '));
    rejectInvalidMetadataKeys(entity);
}

export function buildUser(store: Store, input: Entity): Entity {
    validateUserMetadata(input, 'create');
    const connectionName = requireString(input, 'connection');
    const connection = store.connectionByName(connectionName);
    if (!connection) throw badRequest('The connection does not exist.', 'inexistent_connection');
    const strategy = String(connection.strategy);
    const isDatabase = strategy === 'auth0';

    const email = optionalString(input, 'email')?.toLowerCase();
    const username = optionalString(input, 'username');
    if (isDatabase && !email) throw badRequest("Payload validation error: 'Missing required property: email'.");
    if (email && findUserByEmail(store, email, connectionName))
        throw conflict('The user already exists.', 'auth0_idp_error');

    const password = optionalString(input, 'password');
    if (isDatabase && !password) throw badRequest("Payload validation error: 'Missing required property: password'.");

    const provider = isDatabase ? 'auth0' : strategy;
    const providedId = optionalString(input, 'user_id');
    const localId = providedId?.includes('|')
        ? providedId.slice(providedId.indexOf('|') + 1)
        : (providedId ?? generateId.userId());
    const userId = `${provider}|${localId}`;
    if (store.users.has(userId)) throw conflict('The user already exists.', 'auth0_idp_error');

    const now = new Date().toISOString();
    const user: Entity = {
        user_id: userId,
        ...(email ? { email, email_verified: input.email_verified === true } : {}),
        ...(username ? { username } : {}),
        name: optionalString(input, 'name') ?? email ?? username ?? userId,
        nickname: optionalString(input, 'nickname') ?? email?.split('@')[0] ?? username ?? localId,
        picture: optionalString(input, 'picture') ?? gravatar(email ?? userId),
        identities: [{ connection: connectionName, user_id: localId, provider, isSocial: false }],
        created_at: now,
        updated_at: now,
    };
    for (const key of ['given_name', 'family_name', 'phone_number', 'user_metadata', 'app_metadata']) {
        if (input[key] !== undefined && input[key] !== null) user[key] = input[key];
    }
    if (input.phone_number !== undefined) user.phone_verified = input.phone_verified === true;
    if (input.blocked === true) user.blocked = true;
    if (password) user.password_hash = hashPassword(password);
    return user;
}

/** Apply Auth0 PATCH /users/:id semantics and return the changes to store. */
export function userPatchChanges(store: Store, user: Entity, body: Entity): Entity {
    const changes: Entity = {};
    const ignored = new Set([
        'user_id',
        'connection',
        'client_id',
        'verify_email',
        'verify_password',
        'verify_phone_number',
        'identities',
        'created_at',
        'updated_at',
        'last_login',
        'last_ip',
        'logins_count',
        'password_hash',
    ]);
    for (const [key, value] of Object.entries(body)) {
        if (ignored.has(key) || value === undefined) continue;
        changes[key] = value;
    }
    validateUserMetadata(changes, 'update');
    if ('password' in changes) {
        const password = requireString(body, 'password');
        changes.password_hash = hashPassword(password);
        changes.last_password_reset = new Date().toISOString();
        delete changes.password;
    }
    if ('email' in changes) {
        const email = requireString(body, 'email').toLowerCase();
        const other = findUserByEmail(store, email, userConnection(user));
        if (other && other.user_id !== user.user_id) {
            throw badRequest('The specified new email already exists', 'auth0_idp_error');
        }
        changes.email = email;
        if (!('email_verified' in body)) changes.email_verified = false;
    }
    if ('username' in changes && typeof changes.username !== 'string') {
        throw badRequest("Payload validation error: 'username' must be a string");
    }
    return changes;
}

export function deleteUser(store: Store, userId: string): void {
    store.users.delete(userId);
    store.userRoles.delete(userId);
    store.userPermissions.delete(userId);
    store.userBlocks.delete(userId);
    for (const [key, session] of store.sessions) if (session.user_id === userId) store.sessions.delete(key);
    for (const [key, token] of store.refreshTokens) if (token.user_id === userId) store.refreshTokens.delete(key);
}
