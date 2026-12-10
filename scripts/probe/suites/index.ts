import type { Suite } from '../probe.ts';
import { actionsManagement } from './actions-management.ts';
import { actionsRuntime } from './actions-runtime.ts';
import { clients } from './clients.ts';
import { connections } from './connections.ts';
import { login } from './login.ts';
import { managementAuth } from './management-auth.ts';
import { oauth } from './oauth.ts';
import { passwordReset } from './password-reset.ts';
import { passwords } from './passwords.ts';
import { resourceServers } from './resource-servers.ts';
import { roles } from './roles.ts';
import { tenant } from './tenant.ts';
import { userMetadata } from './user-metadata.ts';
import { users } from './users.ts';

/** Every suite, in the order they run. Suites are independent: each creates the fixtures it needs. */
export const suites: Suite[] = [
    managementAuth,
    users,
    userMetadata,
    roles,
    clients,
    resourceServers,
    connections,
    actionsManagement,
    actionsRuntime,
    oauth,
    tenant,
    passwords,
    passwordReset,
    login,
];
