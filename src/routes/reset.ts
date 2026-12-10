import { Router, type Response } from 'express';
import { tenantName, type AppContext } from '../context.ts';
import { passwordChange, passwordPolicyOf, passwordProblem, type PasswordPolicy } from '../model/passwords.ts';
import { userConnection } from '../model/users.ts';
import type { Entity } from '../store/collection.ts';
import { generateId } from '../store/ids.ts';
import { isPlainObject } from '../util/merge.ts';
import {
    messageView,
    resetMessageView,
    resetPasswordView,
    type ResetError,
    type ResetMessageViewProps,
} from '../views/reset.ts';

const EXPIRED = {
    title: 'Link Expired',
    description:
        'To reset your password, return to the login page and select "Forgot Your Password" to send a new email.',
};
const USED = {
    title: 'Invalid Link',
    description:
        'This link has already been used. To reset your password, return to the login page and select "Forgot Your Password" to send a new email.',
};

/**
 * The pages tickets lead to. The password-change pages follow Auth0's New Universal Login as recorded from a
 * real tenant (`npm run probe -- --only password-reset`): every page answers 200 except a rejected
 * submission (400), and a ticket's `result_url` plays no part.
 */
export function ticketPages(ctx: AppContext): Router {
    const router = Router();
    const { store } = ctx;

    const clientOf = (ticket: Entity): Entity | undefined =>
        typeof ticket.client_id === 'string' ? store.clients.get(ticket.client_id) : undefined;
    /** The name pages show for the ticket's application. */
    const ownerOf = (ticket: Entity): string => String(clientOf(ticket)?.name ?? 'All Applications');
    const backTo = (ticket: Entity): ResetMessageViewProps['back'] => {
        const client = clientOf(ticket);
        if (typeof client?.initiate_login_uri !== 'string' || !URL.canParse(client.initiate_login_uri)) return;
        const href = new URL(client.initiate_login_uri);
        // A login URI is a web address; anything else, such as `javascript:`, must not become a link.
        if (href.protocol !== 'https:' && href.protocol !== 'http:') return;
        href.searchParams.set('iss', ctx.issuer);
        return { text: `Back to ${String(client.name)}`, href: href.toString() };
    };
    const message = (res: Response, props: ResetMessageViewProps) => res.type('html').send(resetMessageView(props));
    const errorPage = (res: Response, ticket: Entity, text: typeof EXPIRED) => {
        const back = backTo(ticket);
        message(res, { page: 'Password reset error', owner: ownerOf(ticket), ...text, ...(back ? { back } : {}) });
    };
    /** A ticket that does not exist, which includes one replaced by a newer ticket: no application is known. */
    const unknownTicket = (res: Response) =>
        message(res, { page: 'Password reset error', owner: tenantName(ctx), ...EXPIRED });

    /** The password-change ticket and its user, or `undefined` after answering with the page that says why not. */
    const openTicket = (res: Response, id: unknown): { ticket: Entity; user: Entity } | undefined => {
        const ticket = typeof id === 'string' ? store.tickets.get(id) : undefined;
        const user = ticket ? store.users.get(String(ticket.user_id)) : undefined;
        if (!ticket || !user || ticket.type !== 'password-change') unknownTicket(res);
        else if (ticket.used_at) errorPage(res, ticket, USED);
        else if (Number(ticket.expires_at) < Date.now()) errorPage(res, ticket, EXPIRED);
        else return { ticket, user };
        return undefined;
    };
    const policyOf = (user: Entity): PasswordPolicy =>
        passwordPolicyOf(store.connectionByName(userConnection(user) ?? ''));

    router.get('/u/reset-verify', (req, res) => {
        const opened = openTicket(res, req.query.ticket);
        if (!opened) return;
        const state = generateId.resetState();
        store.passwordResets.set(state, String(opened.ticket.id));
        res.redirect(302, `/u/reset-password/change?state=${state}`);
    });

    router.get('/u/reset-password/change', (req, res) => {
        const state = typeof req.query.state === 'string' ? req.query.state : '';
        const opened = openTicket(res, store.passwordResets.get(state));
        if (!opened) return;
        res.type('html').send(
            resetPasswordView({ state, clientName: ownerOf(opened.ticket), policy: policyOf(opened.user) })
        );
    });

    router.post('/u/reset-password/change', (req, res) => {
        const body: Entity = isPlainObject(req.body) ? req.body : {};
        const state = typeof req.query.state === 'string' ? req.query.state : String(body.state ?? '');
        const opened = openTicket(res, store.passwordResets.get(state));
        if (!opened) return;
        const { ticket, user } = opened;
        const password = typeof body['password-reset'] === 'string' ? body['password-reset'] : '';
        const repeated = typeof body['re-enter-password'] === 'string' ? body['re-enter-password'] : '';
        const policy = policyOf(user);
        const problem = password === repeated ? passwordProblem(policy, password, user) : undefined;
        const error: ResetError | undefined =
            password !== repeated
                ? 'password-mismatch'
                : problem === 'reused'
                  ? 'password-previously-used'
                  : problem
                    ? 'password-policy-not-conformant'
                    : undefined;
        if (error) {
            res.status(400)
                .type('html')
                .send(resetPasswordView({ state, clientName: ownerOf(ticket), policy, error }));
            return;
        }
        const changes = passwordChange(policy, user, password);
        if (ticket.mark_email_as_verified === true) changes.email_verified = true;
        store.users.patch(String(user.user_id), changes);
        // A blocked user stays blocked; only the lockout after failed logins ends.
        store.userBlocks.delete(String(user.user_id));
        store.tickets.patch(String(ticket.id), { used_at: Date.now() });
        const back = backTo(ticket);
        message(res, {
            page: 'Password reset successful',
            owner: ownerOf(ticket),
            title: 'Password Changed!',
            description: 'Your password has been changed successfully.',
            ...(back ? { back } : {}),
        });
    });

    router.get('/u/email-verification', (req, res) => {
        const id = req.query.ticket;
        const ticket = typeof id === 'string' ? store.tickets.get(id) : undefined;
        const user = ticket ? store.users.get(String(ticket.user_id)) : undefined;
        const usable = ticket?.type === 'email-verification' && !ticket.used_at;
        if (!ticket || !user || !usable || Number(ticket.expires_at) < Date.now()) {
            res.status(400)
                .type('html')
                .send(messageView('This link is invalid or has expired', 'Request a new link and try again.'));
            return;
        }
        store.users.patch(String(user.user_id), { email_verified: true });
        store.tickets.patch(String(ticket.id), { used_at: Date.now() });
        const text = 'Your email was verified. You can continue using the application.';
        if (typeof ticket.result_url !== 'string') {
            res.type('html').send(messageView('Success', text));
            return;
        }
        const url = new URL(ticket.result_url);
        url.searchParams.set('success', 'true');
        url.searchParams.set('message', text);
        if (ticket.include_email_in_redirect === true && user.email) url.searchParams.set('email', String(user.email));
        res.redirect(302, url.toString());
    });

    return router;
}
