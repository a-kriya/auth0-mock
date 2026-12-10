/**
 * Error types mirroring the two envelopes Auth0 returns:
 *  - Management API v2: `{ statusCode, error, message, errorCode? }`
 *  - Authentication API (OAuth): `{ error, error_description }`
 */
export class HttpError extends Error {
    readonly status: number;
    readonly body: Record<string, unknown>;

    constructor(status: number, body: Record<string, unknown>) {
        const message =
            typeof body.message === 'string'
                ? body.message
                : typeof body.error_description === 'string'
                  ? body.error_description
                  : `HTTP ${status}`;
        super(message);
        this.name = 'HttpError';
        this.status = status;
        this.body = body;
    }
}

const REASONS: Record<number, string> = {
    400: 'Bad Request',
    401: 'Unauthorized',
    403: 'Forbidden',
    404: 'Not Found',
    409: 'Conflict',
    422: 'Unprocessable Entity',
    429: 'Too Many Requests',
    500: 'Internal Server Error',
};

/** Management API error envelope. */
export function mgmtError(status: number, message: string, errorCode?: string): HttpError {
    const body: Record<string, unknown> = { statusCode: status, error: REASONS[status] ?? 'Error', message };
    if (errorCode) body.errorCode = errorCode;
    return new HttpError(status, body);
}

export const badRequest = (message: string, errorCode = 'invalid_body'): HttpError =>
    mgmtError(400, message, errorCode);
export const unauthorized = (message = 'Missing authentication'): HttpError => mgmtError(401, message);
export const forbidden = (message = 'Insufficient scope'): HttpError => mgmtError(403, message, 'insufficient_scope');
export const notFound = (message = 'The resource does not exist', errorCode = 'inexistent_resource'): HttpError =>
    mgmtError(404, message, errorCode);
export const conflict = (message: string, errorCode = 'conflict'): HttpError => mgmtError(409, message, errorCode);

/** Not-found errors with Auth0's wording. Roles and actions carry no `errorCode`. */
export const userNotFound = (): HttpError => mgmtError(404, 'The user does not exist.', 'inexistent_user');
export const clientNotFound = (): HttpError => mgmtError(404, 'The client does not exist', 'inexistent_client');
export const resourceServerNotFound = (): HttpError =>
    mgmtError(404, 'The resource server does not exist', 'inexistent_resource_server');
export const connectionNotFound = (): HttpError =>
    mgmtError(404, 'The connection does not exist', 'inexistent_connection');
export const roleNotFound = (): HttpError => mgmtError(404, 'The role does not exist.');
export const actionNotFound = (): HttpError => mgmtError(404, 'That action does not exist.');

/** Authentication API (OAuth 2.0) error envelope. */
export function oauthError(
    status: number,
    error: string,
    description: string,
    extra: Record<string, unknown> = {}
): HttpError {
    return new HttpError(status, { error, error_description: description, ...extra });
}
