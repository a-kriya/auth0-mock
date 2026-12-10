import type { CharacterType, PasswordPolicy } from '../model/passwords.ts';
import { escapeHtml, page } from './layout.ts';

/** The error codes of Auth0's `reset-password` screen that the emulator can report, with their default text. */
export const RESET_ERRORS = {
    'password-policy-not-conformant': 'The password is too weak',
    'password-mismatch': "Passwords don't match",
    // Not measured (a free tenant has no password history): the text of Auth0's `password-previously-used`.
    'password-previously-used': 'Password has previously been used',
} as const;
export type ResetError = keyof typeof RESET_ERRORS;

export interface ResetPasswordViewProps {
    state: string;
    /** The ticket's application, or `All Applications` when it names none. */
    clientName: string;
    policy: PasswordPolicy;
    error?: ResetError;
}

interface Requirement {
    code: string;
    text: string;
    children?: Requirement[];
}

const CHARACTER_TYPE_REQUIREMENTS: Record<CharacterType, Requirement> = {
    lowercase: { code: 'password-policy-lower-case', text: 'Lower case letters (a-z)' },
    uppercase: { code: 'password-policy-upper-case', text: 'Upper case letters (A-Z)' },
    number: { code: 'password-policy-numbers', text: 'Numbers (0-9)' },
    special: { code: 'password-policy-special-characters', text: 'Special characters (e.g. !@#$%^&*)' },
};

/**
 * The list under "Your password must contain:". Recorded from a real tenant for the `good` level, for the
 * default `password_options` and for `password_options` with every complexity rule; the other levels follow
 * the same wording.
 */
function requirements(policy: PasswordPolicy): Requirement[] {
    const types = policy.characterTypes.map((type) => CHARACTER_TYPE_REQUIREMENTS[type]);
    const list: Requirement[] = [
        { code: 'password-policy-length-at-least', text: `At least ${policy.minLength} characters` },
    ];
    if (types.length > 0 && policy.requiredTypes < types.length) {
        list.push({
            code: 'password-policy-contains-at-least',
            text: `At least ${policy.requiredTypes} of the following:`,
            children: types,
        });
    } else list.push(...types);
    if (policy.maxIdentical !== undefined) {
        list.push({
            code: 'password-policy-identical-chars',
            text: `No more than ${policy.maxIdentical} identical characters in a row`,
        });
    }
    if (policy.maxSequential !== undefined) {
        list.push({
            // The wording is recorded; the code follows the one for identical characters.
            code: 'password-policy-sequential-chars',
            text: `No more than ${policy.maxSequential} sequential characters in a row`,
        });
    }
    if (policy.maxLength !== undefined) list.push({ code: 'password-policy-max-length', text: 'Max length limit' });
    return list;
}

/** One requirement, with the two status lines Auth0 renders for screen readers. */
function requirementItem(item: Requirement): string {
    const text = escapeHtml(item.text);
    const children = item.children ? `<div><ul>${item.children.map(requirementItem).join('')}</ul></div>` : '';
    return `<li data-error-code="${item.code}"><span aria-hidden="true">${text}</span><span class="screen-reader-only"><span>${text}: .</span><span>${text}: .</span></span>${children}</li>`;
}

/** The hidden fields through which Auth0's page tells its own script what the policy is. */
function policyFields(policy: PasswordPolicy): Record<string, string> {
    if (!policy.flexible) {
        return {
            'passwordPolicy.isFlexible': 'false',
            strengthPolicy: policy.level ?? 'none',
            'complexityOptions.minLength': String(policy.minLength),
        };
    }
    const partial = policy.characterTypes.length > 0 && policy.requiredTypes < policy.characterTypes.length;
    return {
        'passwordPolicy.isFlexible': 'true',
        'passwordPolicy.minLength': String(policy.minLength),
        'passwordPolicy.contains': String(policy.characterTypes.length > 0),
        'passwordPolicy.containsAtLeast': partial ? String(policy.requiredTypes) : '',
        'passwordPolicy.identicalChars': policy.maxIdentical !== undefined ? String(policy.maxIdentical) : '',
        'passwordPolicy.sequentialChars': policy.maxSequential !== undefined ? String(policy.maxSequential) : '',
        'passwordPolicy.maxLength': policy.maxLength !== undefined ? String(policy.maxLength) : '',
        'passwordPolicy.characterTypes': policy.characterTypes.join(','),
    };
}

function passwordField(id: string, label: string, required: string, error: ResetError | undefined, quiet: boolean) {
    const message = error
        ? `<span id="error-element-${id}" class="ulp-input-error-message${quiet ? ' screen-reader-only' : ''}" data-error-code="${error}">${escapeHtml(RESET_ERRORS[error])}</span>`
        : `<div id="error-cs-${id}-required" class="ulp-error-info" aria-live="polite" aria-atomic="true"><span data-ulp-error-text="true">${escapeHtml(required)}</span></div>`;
    const invalid = error ? ` aria-invalid="true" aria-describedby="error-element-${id}"` : '';
    return `<div class="input-wrapper">
<div class="ulp-field password">
<label id="${id}-label" for="${id}">${label} <span class="required" aria-hidden="true">*</span></label>
<input class="input${error ? ' error' : ''}" id="${id}" type="password" aria-labelledby="${id}-label"${invalid} aria-required="true" required autocomplete="new-password" autocapitalize="none" spellcheck="false" name="${id}">
<button type="button" role="switch" aria-checked="false" aria-label="Show password" class="ulp-button-icon" data-action="toggle"><span aria-hidden="true" class="password-icon-tooltip show-password-tooltip">Show password</span></button>
</div>
${message}
</div>`;
}

/** The buttons next to the fields work without Auth0's script bundle. */
const TOGGLE_SCRIPT = `<script>
for (const button of document.querySelectorAll('button[data-action=toggle]')) {
  button.addEventListener('click', () => {
    const input = button.parentElement.querySelector('input');
    const show = input.type === 'password';
    input.type = show ? 'text' : 'password';
    button.setAttribute('aria-checked', String(show));
    button.setAttribute('aria-label', show ? 'Hide password' : 'Show password');
    button.firstElementChild.textContent = show ? 'Hide password' : 'Show password';
  });
}
</script>`;

/**
 * Auth0's New Universal Login `reset-password` screen: `input[name=password-reset]`,
 * `input[name=re-enter-password]`, `button[type=submit][name=action][value=default]`, and after a rejected
 * submission `#error-element-password-reset` (for screen readers) and `#error-element-re-enter-password`.
 */
export function resetPasswordView(props: ResetPasswordViewProps): string {
    const hidden = Object.entries({ state: props.state, ...policyFields(props.policy) })
        .map(([name, value]) => `<input type="hidden" name="${name}" value="${escapeHtml(value)}">`)
        .join('\n');
    return page(
        `Reset your password | ${props.clientName}`,
        `<header id="screen-header">
<h1>Change Your Password</h1>
<p class="description">Enter a new password below to change your password.</p>
</header>
<form method="POST" data-form-primary="true">
${hidden}
${passwordField('password-reset', 'New password', 'Enter a new password.', props.error, true)}
${passwordField('re-enter-password', 'Re-enter new password', 'New password confirmation is missing', props.error, false)}
<div id="password-security-popover" class="password-security${props.error ? '' : ' hide'}" tabindex="-1">
<span>Your password must contain:</span>
<ul>${requirements(props.policy).map(requirementItem).join('')}</ul>
</div>
<button type="submit" value="default" data-action-button-primary="true" name="action">Reset password</button>
</form>
${TOGGLE_SCRIPT}`
    );
}

export interface ResetMessageViewProps {
    /** The first part of the page title, before the application or tenant name. */
    page: 'Password reset successful' | 'Password reset error';
    /** The application's name, `All Applications`, or the tenant's name for a ticket that does not exist. */
    owner: string;
    title: string;
    description: string;
    /** The way back to the application, when the ticket names one that has a login URI. */
    back?: { text: string; href: string };
}

/** Auth0's `reset-password-success` and `reset-password-error` screens. */
export function resetMessageView(props: ResetMessageViewProps): string {
    const back = props.back
        ? `\n<a class="button" href="${escapeHtml(props.back.href)}">${escapeHtml(props.back.text)}</a>`
        : '';
    return page(
        `${props.page} | ${props.owner}`,
        `<h1>${escapeHtml(props.title)}</h1>
<p class="description">${escapeHtml(props.description)}</p>${back}`
    );
}

/** The page an email-verification ticket ends on. */
export function messageView(title: string, message: string): string {
    return page(title, `<h1>${escapeHtml(title)}</h1><p class="success">${escapeHtml(message)}</p>`);
}
