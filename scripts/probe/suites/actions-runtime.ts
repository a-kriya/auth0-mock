import {
    action,
    api,
    bind,
    CONNECTION,
    PASSWORD,
    PASSWORD_REALM,
    passwordClient,
    PREFIX,
    resetUser,
    userEmail,
    user,
    userPath,
} from '../fixtures.ts';
import type { Suite } from '../probe.ts';
import { decodeJwt, isObject, obj, view, type View } from '../record.ts';
import type { Reply } from '../target.ts';

const CLAIM = `https://${PREFIX}`;
const RAN = `${CLAIM}/ran/`;

/**
 * Auth0 applies a change of trigger bindings to logins some time later, and not everywhere at once, so the
 * suite never changes them between cases. Every action stays bound for the whole suite and:
 *  - first leaves a marker claim, which shows that it is live;
 *  - then does its work only when the user's `family_name` lists its key, which is how a case picks actions.
 */
const handler = (key: string, body: string) =>
    [
        'exports.onExecutePostLogin = async (event, api) => {',
        `api.idToken.setCustomClaim('${RAN}${key}', true);`,
        `if (!String(event.user.family_name || '').split(' ').includes('${key}')) return;`,
        body,
        '};',
    ].join('\n');

/** The keys of the actions that ran during a login, read from the marker claims of its ID token. */
const ran = (reply: Reply): string =>
    Object.keys(decodeJwt(obj(reply.body).id_token) ?? {})
        .filter((claim) => claim.startsWith(RAN))
        .map((claim) => claim.slice(RAN.length))
        .sort()
        .join();

/** The token view without the marker claims, which are the same in every case. */
const tokens: View = (body) => {
    const viewed = obj(view.tokens()(body));
    const claims = viewed.id_token_claims;
    if (!isObject(claims)) return viewed;
    return {
        ...viewed,
        id_token_claims: Object.fromEntries(Object.entries(claims).filter(([k]) => !k.startsWith(RAN))),
    };
};

/** Consecutive logins that must show every action live before the cases start. */
const CONFIRMATIONS = 5;

/**
 * The body of one small action per behavior. They are bound in this order, so the actions of a case run in
 * the order they appear here.
 */
const ACTIONS: Record<string, string> = {
    valid: `api.user.setAppMetadata('probe_valid', 1);`,
    claims: [
        `api.accessToken.setCustomClaim('${CLAIM}/claim', { nested: [1, 'two'] });`,
        `api.idToken.setCustomClaim('${CLAIM}/claim', 'id');`,
        `api.accessToken.setCustomClaim('plain_claim', 'access');`,
        `api.idToken.setCustomClaim('plain_claim', 'id');`,
    ].join('\n'),
    readPending: `api.idToken.setCustomClaim('${CLAIM}/pending', event.user.app_metadata.probe_valid ?? null);`,
    deleteKey: `api.user.setAppMetadata('seeded', null);`,
    event: `api.idToken.setCustomClaim('${CLAIM}/event', {
  keys: Object.keys(event).sort(),
  user_keys: Object.keys(event.user).sort(),
  client_keys: Object.keys(event.client).sort(),
  request_keys: Object.keys(event.request).sort(),
  protocol: event.transaction && event.transaction.protocol,
  requested_scopes: event.transaction && event.transaction.requested_scopes,
  connection: { name: event.connection.name, strategy: event.connection.strategy },
  authorization: event.authorization,
  stats: event.stats,
  methods: ((event.authentication && event.authentication.methods) || []).map((m) => m.name),
  resource_server: event.resource_server,
});`,
    reservedClaims: [
        `api.accessToken.setCustomClaim('aud', 'probe');`,
        `api.idToken.setCustomClaim('sub', 'probe');`,
    ].join('\n'),
    dot: `api.user.setAppMetadata('a.b', 1);`,
    nestedDot: `api.user.setAppMetadata('probe_nested', { list: [{ 'a.b': 1 }] });`,
    dollar: `api.user.setUserMetadata('$a', 1);`,
    reservedName: `api.user.setAppMetadata('email', 'x');`,
    throws: `throw new Error('probe boom');`,
    deny: `api.access.deny('probe denied');`,
};

const CASES: Array<[name: string, actions: string[]]> = [
    ['stores metadata and adds custom claims', ['valid', 'claims']],
    ['event object', ['event']],
    ['pending metadata is visible to a later action', ['valid', 'readPending']],
    ['null deletes a metadata key', ['deleteKey']],
    ['dotted key nested in a value', ['nestedDot']],
    ['dollar key', ['dollar']],
    ['valid key, then a dotted key in a later action', ['valid', 'dot']],
    ['reserved app_metadata name', ['reservedName']],
    ['deny', ['deny']],
    ['valid key, then a later action denies', ['valid', 'deny']],
    ['dotted key, then a later action denies', ['dot', 'deny']],
    ['thrown error', ['throws']],
    ['reserved claim names', ['reservedClaims']],
];

export const actionsRuntime: Suite = {
    name: 'actions-runtime',
    about: 'Post-login Actions during a password login: metadata, claims, the event object, deny and errors',
    async run(p) {
        const { identifier } = await api(p);
        const client = await passwordClient(p);
        const login = {
            grant_type: PASSWORD_REALM,
            realm: CONNECTION,
            ...client,
            username: userEmail('actions'),
            password: PASSWORD,
            audience: identifier,
            scope: 'openid',
        };
        const keys = Object.keys(ACTIONS);
        const refs = [];
        // One at a time: Auth0 builds and deploys actions asynchronously.
        for (const key of keys) refs.push(await action(p, key, handler(key, ACTIONS[key]!)));
        await bind(p, refs);

        // The witness has no `family_name`, so its logins show which actions are live without any effect.
        await user(p, 'witness');
        const everyAction = [...keys].sort().join();
        let streak = 0;
        await p.waitFor(
            'every action to be live',
            () => p.auth('POST', '/oauth/token', { ...login, username: userEmail('witness') }),
            (reply) => {
                streak = ran(reply) === everyAction ? streak + 1 : 0;
                return streak >= CONFIRMATIONS;
            },
            120
        );

        for (const [name, selected] of CASES) {
            const request = { method: 'POST', path: '/oauth/token', body: { actions: selected } };
            let reply: Reply | undefined;
            // A successful login shows its markers; one that somehow missed an action is repeated on a fresh user.
            for (let attempt = 0; attempt < 3; attempt++) {
                await resetUser(p, 'actions', { app_metadata: { seeded: 1 }, family_name: selected.join(' ') });
                reply = await p.auth('POST', '/oauth/token', login);
                if (reply.status >= 400 || ran(reply) === everyAction) break;
            }
            await p.record(name, request, reply!, {
                view: tokens,
                extra: async () => {
                    const stored = await p.mgmt('GET', userPath('actions'));
                    return { stored: view.fields('user_metadata', 'app_metadata')(obj(stored.body)) };
                },
            });
        }
        await bind(p, []);
    },
};
