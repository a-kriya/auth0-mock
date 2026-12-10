import { connection, PREFIX, user, userEmail, userId } from '../fixtures.ts';
import type { Suite } from '../probe.ts';
import { obj, view } from '../record.ts';

/** Tenant-wide documents. Only read, so the probe never changes how the tenant behaves. */
const DOCUMENTS = [
    '/tenants/settings',
    '/prompts',
    '/branding',
    '/branding/themes/default',
    '/emails/provider',
    '/email-templates/verify_email',
    '/attack-protection/brute-force-protection',
    '/attack-protection/suspicious-ip-throttling',
    '/attack-protection/breached-password-detection',
];

export const tenant: Suite = {
    name: 'tenant',
    about: 'Discovery documents, the shape of tenant-wide settings (read only), and tickets',
    async run(p) {
        await p.checkAuth('openid configuration', 'GET', '/.well-known/openid-configuration');
        await p.checkAuth('jwks', 'GET', '/.well-known/jwks.json', undefined, {
            view: (body) => ({ keys: view.shape()((obj(body).keys as unknown[] | undefined)?.slice(0, 1)) }),
        });

        // Values are tenant-specific, so only property names and types are compared.
        for (const path of DOCUMENTS) await p.check(`get ${path}`, 'GET', path, undefined, { view: view.shape() });
        await p.check('get an unknown email template', 'GET', '/email-templates/nope');

        await user(p, 'tickets');
        const { id } = await connection(p);
        await p.check('password-change ticket by user_id', 'POST', '/tickets/password-change', {
            user_id: userId('tickets'),
        });
        await p.check('password-change ticket by email and connection', 'POST', '/tickets/password-change', {
            email: userEmail('tickets'),
            connection_id: id,
        });
        await p.check('password-change ticket for an unknown user', 'POST', '/tickets/password-change', {
            user_id: `auth0|${PREFIX}-missing`,
        });
        await p.check('password-change ticket without a user', 'POST', '/tickets/password-change', {});
        await p.check('email-verification ticket', 'POST', '/tickets/email-verification', {
            user_id: userId('tickets'),
        });
        await p.check('email-verification ticket for an unknown user', 'POST', '/tickets/email-verification', {
            user_id: `auth0|${PREFIX}-missing`,
        });
    },
};
