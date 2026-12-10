import { randomBytes, scryptSync, timingSafeEqual } from 'node:crypto';
import { badRequest, mgmtError, type HttpError } from '../errors.ts';
import type { Entity } from '../store/collection.ts';
import { isPlainObject } from '../util/merge.ts';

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

export type CharacterType = 'lowercase' | 'uppercase' | 'number' | 'special';

const CHARACTER_TYPES: Record<CharacterType, RegExp> = {
    lowercase: /[a-z]/,
    uppercase: /[A-Z]/,
    number: /[0-9]/,
    special: /[ !"#$%&'()*+,\-./:;<=>?@[\\\]^_`{|}~]/,
};
const ALL_TYPES = Object.keys(CHARACTER_TYPES) as CharacterType[];

/** What a database connection asks of a password. */
export interface PasswordPolicy {
    /**
     * `true` when the connection uses `options.password_options`, `false` when it uses the older
     * `options.passwordPolicy` level. Auth0's reset page reports the same distinction.
     */
    flexible: boolean;
    /** The `passwordPolicy` level; only set when `flexible` is `false`. */
    level?: string;
    minLength: number;
    /** Longest accepted password; only flexible policies have a limit, and not when they truncate. */
    maxLength?: number;
    /** Where a longer password is cut before it is stored or compared. */
    truncateAt?: number;
    /** The character types that count towards `requiredTypes`. */
    characterTypes: CharacterType[];
    /** How many of `characterTypes` a password must contain. */
    requiredTypes: number;
    /** Longest accepted run of one character. */
    maxIdentical?: number;
    /** Longest accepted run of letters or digits that follow each other, forwards or backwards. */
    maxSequential?: number;
    /** How many of the most recent passwords, the current one included, cannot be used again; 0 without a history. */
    history: number;
}

type Level = Pick<PasswordPolicy, 'minLength' | 'characterTypes' | 'requiredTypes' | 'maxIdentical'>;

/** The `passwordPolicy` levels, each recorded from a real tenant at its boundaries. */
const LEVELS = new Map<string, Level>([
    ['none', { minLength: 1, characterTypes: [], requiredTypes: 0 }],
    ['low', { minLength: 6, characterTypes: [], requiredTypes: 0 }],
    ['fair', { minLength: 8, characterTypes: ['lowercase', 'uppercase', 'number'], requiredTypes: 3 }],
    ['good', { minLength: 8, characterTypes: ALL_TYPES, requiredTypes: 3 }],
    ['excellent', { minLength: 10, characterTypes: ALL_TYPES, requiredTypes: 3, maxIdentical: 2 }],
]);
const NO_POLICY = LEVELS.get('none')!;

/** The settings Auth0 had before `password_options`; the two forms cannot be mixed. */
const LEGACY_SETTINGS = [
    'passwordPolicy',
    'password_complexity_options',
    'password_history',
    'password_no_personal_info',
    'password_dictionary',
];

/** Auth0 keeps at most 24 passwords. */
const MAX_HISTORY = 24;
/** The longest password of a flexible policy: longer ones are refused, or cut to this length. */
const FLEXIBLE_MAX_LENGTH = 72;

/**
 * `options.password_options` of a database connection created without any password settings, as a real
 * tenant returns it: 15 characters of any type.
 */
export function defaultPasswordOptions(): Entity {
    return {
        complexity: {
            character_type_rule: 'all',
            identical_characters: 'allow',
            sequential_characters: 'allow',
            max_length_exceeded: 'error',
            min_length: 15,
            character_types: [],
        },
        profile_data: {
            active: false,
            blocked_fields: [
                'name',
                'username',
                'nickname',
                'email',
                'phone_number',
                'user_metadata.name',
                'user_metadata.first',
                'user_metadata.last',
            ],
        },
        history: { active: false, size: 3 },
        dictionary: { active: false, custom: [], default: 'en_100k' },
    };
}

/** `changes` laid over `base`, object by object; anything else in `changes` replaces what `base` has. */
function completed(base: Entity, changes: Entity): Entity {
    const out: Entity = { ...base };
    for (const [key, value] of Object.entries(changes)) {
        out[key] = isPlainObject(value) && isPlainObject(base[key]) ? completed(base[key], value) : value;
    }
    return out;
}

/**
 * The password settings of a database connection's options as Auth0 stores them, recorded from a real tenant:
 *  - `password_options` is completed with the defaults;
 *  - `passwordPolicy: "none"` is stored as `null`;
 *  - when a connection is created, older settings without a `passwordPolicy` get `"good"` (recorded for
 *    `password_complexity_options`), and options that name no password setting get the default
 *    `password_options`. A PATCH adds neither: it stores the settings it is given, or none.
 * An unknown level and a mix of the two forms are refused. Returns `options` with those settings replaced.
 */
export function normalizePasswordSettings(options: Entity, creating: boolean): Entity {
    const legacy = LEGACY_SETTINGS.filter((key) => key in options);
    const level = options.passwordPolicy;
    if ('passwordPolicy' in options && level !== null && !(typeof level === 'string' && LEVELS.has(level))) {
        throw badRequest(
            `Payload validation error: 'Invalid value ${JSON.stringify(level)}' on property options.passwordPolicy (Password strength level).`
        );
    }
    if ('password_options' in options) {
        if (legacy.length > 0) {
            throw badRequest(
                `Cannot set both password_options and legacy password settings (${LEGACY_SETTINGS.join(', ')})`
            );
        }
        const given = isPlainObject(options.password_options) ? options.password_options : {};
        return { ...options, password_options: completed(defaultPasswordOptions(), given) };
    }
    if (level === 'none') return { ...options, passwordPolicy: null };
    if (!creating || 'passwordPolicy' in options) return options;
    return legacy.length > 0
        ? { ...options, passwordPolicy: 'good' }
        : { ...options, password_options: defaultPasswordOptions() };
}

const positiveInt = (value: unknown, fallback: number): number =>
    typeof value === 'number' && Number.isInteger(value) && value > 0 ? value : fallback;
const section = (value: unknown, key: string): Entity => {
    const child = isPlainObject(value) ? value[key] : undefined;
    return isPlainObject(child) ? child : {};
};

/**
 * The policy of a database connection, as recorded from a real tenant: `password_options` when present;
 * otherwise the `passwordPolicy` level with `password_complexity_options` and `password_history` (the fields
 * the `auth0/auth0` Terraform provider sends). Without a level nothing is asked but that minimum length, and
 * without any of them nothing at all: what a PATCH of the options can leave behind.
 */
export function passwordPolicyOf(connection: Entity | undefined): PasswordPolicy {
    const options = isPlainObject(connection?.options) ? connection.options : {};
    if (isPlainObject(options.password_options)) {
        const complexity: Entity = {
            ...section(defaultPasswordOptions(), 'complexity'),
            ...section(options.password_options, 'complexity'),
        };
        const history = section(options.password_options, 'history');
        const threeOfFour = complexity.character_type_rule === 'three_of_four';
        const listed = Array.isArray(complexity.character_types)
            ? ALL_TYPES.filter((type) => (complexity.character_types as unknown[]).includes(type))
            : [];
        const characterTypes = threeOfFour ? ALL_TYPES : listed;
        return {
            flexible: true,
            minLength: positiveInt(complexity.min_length, 15),
            ...(complexity.max_length_exceeded === 'truncate'
                ? { truncateAt: FLEXIBLE_MAX_LENGTH }
                : { maxLength: FLEXIBLE_MAX_LENGTH }),
            characterTypes,
            requiredTypes: threeOfFour ? 3 : characterTypes.length,
            ...(complexity.identical_characters === 'block' ? { maxIdentical: 2 } : {}),
            ...(complexity.sequential_characters === 'block' ? { maxSequential: 2 } : {}),
            history: history.active === true ? Math.min(positiveInt(history.size, 3), MAX_HISTORY) : 0,
        };
    }
    const named = typeof options.passwordPolicy === 'string' ? options.passwordPolicy : '';
    const name = LEVELS.has(named) ? named : 'none';
    const level = LEVELS.get(name) ?? NO_POLICY;
    const history = section(options, 'password_history');
    return {
        flexible: false,
        level: name,
        ...level,
        minLength: positiveInt(section(options, 'password_complexity_options').min_length, level.minLength),
        history: history.enable === true ? Math.min(positiveInt(history.size, 5), MAX_HISTORY) : 0,
    };
}

/** The password as the policy stores and compares it: cut to the limit when the policy truncates. */
export const effectivePassword = (policy: PasswordPolicy, password: string): string =>
    policy.truncateAt !== undefined ? password.slice(0, policy.truncateAt) : password;

/** Whether `count` letters or digits in a row follow each other in the alphabet or in counting order, either way. */
function hasSequence(password: string, count: number): boolean {
    let run = 1;
    let direction = 0;
    for (let i = 1; i < password.length; i++) {
        const step = password.charCodeAt(i) - password.charCodeAt(i - 1);
        const sameKind = /[a-z]{2}|[A-Z]{2}|[0-9]{2}/.test(password.slice(i - 1, i + 1)) && (step === 1 || step === -1);
        run = sameKind ? (step === direction ? run + 1 : 2) : 1;
        direction = sameKind ? step : 0;
        if (run >= count) return true;
    }
    return false;
}

export type PasswordProblem = 'weak' | 'long' | 'reused';

function strengthProblem(policy: PasswordPolicy, password: string): PasswordProblem | undefined {
    if (policy.maxLength !== undefined && password.length > policy.maxLength) return 'long';
    if (password.length < policy.minLength) return 'weak';
    const present = policy.characterTypes.filter((type) => CHARACTER_TYPES[type].test(password)).length;
    if (present < policy.requiredTypes) return 'weak';
    if (policy.maxIdentical !== undefined && new RegExp(`(.)\\1{${policy.maxIdentical}}`).test(password)) {
        return 'weak';
    }
    return policy.maxSequential !== undefined && hasSequence(password, policy.maxSequential + 1) ? 'weak' : undefined;
}

export const isStrongEnough = (policy: PasswordPolicy, password: string): boolean =>
    strengthProblem(policy, password) === undefined;

/**
 * Whether the password is the user's current one or one of those before it that the history still covers.
 * A real tenant with a history could not be measured (a free one refuses the option), so this follows
 * Auth0's documentation: users cannot reuse their most recent passwords.
 */
export function wasUsedBefore(policy: PasswordPolicy, user: Entity, password: string): boolean {
    if (policy.history === 0) return false;
    const previous = Array.isArray(user.password_history) ? user.password_history : [];
    const candidate = effectivePassword(policy, password);
    return [user.password_hash, ...previous].slice(0, policy.history).some((hash) => verifyPassword(hash, candidate));
}

/** Why a user cannot take this password; `user` is left out for a user being created. */
export function passwordProblem(policy: PasswordPolicy, password: string, user?: Entity): PasswordProblem | undefined {
    const problem = strengthProblem(policy, password);
    if (problem) return problem;
    return user && wasUsedBefore(policy, user, password) ? 'reused' : undefined;
}

const PROBLEM_MESSAGES: Record<PasswordProblem, string> = {
    weak: 'PasswordStrengthError: Password is too weak',
    long: 'PasswordStrengthError: Password is too long',
    // Not measured: a free tenant has no password history.
    reused: 'PasswordHistoryError: Password has previously been used',
};

/** The Management API's answers; the strength errors were recorded without an `errorCode`. */
export const passwordError = (problem: PasswordProblem): HttpError => mgmtError(400, PROBLEM_MESSAGES[problem]);

/** The hash to store for a password a user is created with. The password must have passed `passwordProblem`. */
export const newPasswordHash = (policy: PasswordPolicy, password: string): string =>
    hashPassword(effectivePassword(policy, password));

/** The fields to store when a user takes a new password. The password must have passed `passwordProblem`. */
export function passwordChange(policy: PasswordPolicy, user: Entity, password: string): Entity {
    const previous = Array.isArray(user.password_history) ? (user.password_history as unknown[]) : [];
    const remembered =
        policy.history > 1 && typeof user.password_hash === 'string'
            ? [user.password_hash, ...previous].slice(0, policy.history - 1)
            : [];
    return {
        password_hash: newPasswordHash(policy, password),
        last_password_reset: new Date().toISOString(),
        // An assumption, as the history itself: passwords are remembered only while the connection has a
        // history, so one that was switched off and on again starts empty.
        ...(remembered.length > 0 || 'password_history' in user ? { password_history: remembered } : {}),
    };
}
