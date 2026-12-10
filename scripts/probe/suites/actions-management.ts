import { POST_LOGIN_BINDINGS, PREFIX, waitForAction } from '../fixtures.ts';
import type { Suite } from '../probe.ts';
import { isObject, obj, type Json, type View } from '../record.ts';

const CODE = 'exports.onExecutePostLogin = async (event, api) => {};';

/** Auth0 builds asynchronously (`pending`, then `built`); the mock builds at once. Not a difference worth reporting. */
const withoutBuildState: View = (body) => {
    if (Array.isArray(body)) return body.map(withoutBuildState);
    if (!isObject(body)) return body;
    return Object.fromEntries(
        Object.entries(body).map(([key, value]) => [
            key,
            key === 'status' && typeof value === 'string' ? '<build status>' : withoutBuildState(value),
        ])
    );
};

/** Only the probe's own bindings, without the embedded action. */
const probeBindings: View = (body) => ({
    ...obj(body),
    bindings: ((obj(body).bindings as Json[] | undefined) ?? [])
        .filter((b) => String(b.display_name).startsWith(PREFIX))
        .map((b) => ({ display_name: b.display_name, action_name: obj(b.action).name, trigger_id: b.trigger_id })),
});

export const actionsManagement: Suite = {
    name: 'actions-management',
    about: 'Actions: create, build, deploy, versions, trigger bindings and their validation',
    async run(p) {
        const name = `${PREFIX}-managed`;
        const body = {
            name,
            supported_triggers: [{ id: 'post-login', version: 'v3' }],
            code: CODE,
            runtime: 'node22',
            secrets: [{ name: 'PROBE_SECRET', value: 'secret-value' }],
        };
        const created = await p.mgmt('POST', '/actions/actions', body);
        const id = String(obj(created.body).id);
        p.alias(id, 'action');
        await p.record('create', { method: 'POST', path: '/api/v2/actions/actions', body }, created, {
            view: withoutBuildState,
        });
        if (created.status >= 300)
            throw new Error('The action could not be created; the remaining cases depend on it.');
        const path = `/actions/actions/${id}`;
        const ref = { ref: { type: 'action_id', value: id }, display_name: name };
        /** Bind next to the tenant's own actions, and put those back if the target accepted the change. */
        const tryBind = async (caseName: string, bindings: Json[]) => {
            const reply = await p.check(
                caseName,
                'PATCH',
                POST_LOGIN_BINDINGS,
                { bindings: [...p.originalBindings, ...bindings] },
                { view: probeBindings }
            );
            return reply.status < 300;
        };
        const unbind = () => p.mgmt('PATCH', POST_LOGIN_BINDINGS, { bindings: p.originalBindings });

        await p.check('create with a taken name', 'POST', '/actions/actions', body);
        await p.check('create without supported_triggers', 'POST', '/actions/actions', {
            name: `${name}-2`,
            code: CODE,
        });
        await p.check('create for an unknown trigger', 'POST', '/actions/actions', {
            name: `${name}-2`,
            code: CODE,
            supported_triggers: [{ id: 'nope', version: 'v1' }],
        });
        await waitForAction(p, path, (a) => a.status === 'built');
        await p.check('get', 'GET', path, undefined, { view: withoutBuildState });
        await p.check('get an unknown action', 'GET', '/actions/actions/00000000-0000-0000-0000-000000000000');
        await p.check('list by name', 'GET', `/actions/actions?actionName=${name}`, undefined, {
            view: withoutBuildState,
        });

        if (await tryBind('bind an action that is not deployed', [ref])) await unbind();
        await p.check('deploy', 'POST', `${path}/deploy`, undefined, { view: withoutBuildState });
        await waitForAction(p, path, (a) => a.all_changes_deployed === true);
        await p.check('list versions', 'GET', `${path}/versions`, undefined, { view: withoutBuildState });
        await p.check('get after deploy', 'GET', path, undefined, { view: withoutBuildState });

        await p.check(
            'patch code leaves changes undeployed',
            'PATCH',
            path,
            { code: `${CODE} // changed` },
            {
                view: (b) => ({ all_changes_deployed: obj(b).all_changes_deployed }),
            }
        );
        await waitForAction(p, path, (a) => a.status === 'built');
        await tryBind('bind a deployed action', [ref]);
        await p.check('get bindings', 'GET', POST_LOGIN_BINDINGS, undefined, { view: probeBindings });
        await p.check('delete a bound action', 'DELETE', path);
        if (
            await tryBind('bind an unknown action', [
                {
                    ref: { type: 'action_id', value: '00000000-0000-0000-0000-000000000000' },
                    display_name: `${PREFIX}-unknown`,
                },
            ])
        ) {
            await unbind();
        }
        await tryBind('bind by action name', [{ ref: { type: 'action_name', value: name }, display_name: name }]);
        await p.check('get bindings of an unknown trigger', 'GET', '/actions/triggers/nope/bindings');
        await p.check('list triggers', 'GET', '/actions/triggers', undefined, {
            view: (b) =>
                ((obj(b).triggers as Json[] | undefined) ?? [])
                    .filter((t) => t.id === 'post-login')
                    .map((t) => ({ id: t.id, version: t.version, status: t.status })),
        });

        await unbind();
        await p.check('delete a bound action with force', 'DELETE', `${path}?force=true`);
        await p.check('get after delete', 'GET', path);
    },
};
