import { badRequest } from '../errors.ts';
import type { Entity } from '../store/collection.ts';
import { isPlainObject } from '../util/merge.ts';

export function ensureBody(body: unknown): Entity {
    if (!isPlainObject(body)) {
        throw badRequest(`Payload validation error: 'Expected type object but found type ${jsonTypeName(body)}'.`);
    }
    return body;
}

export function requireString(body: Entity, field: string): string {
    const value = body[field];
    if (value === undefined || value === null) {
        throw badRequest(`Payload validation error: 'Missing required property: ${field}'.`);
    }
    if (typeof value !== 'string' || value.length === 0) {
        throw badRequest(`Payload validation error: '${field}' is required and must be a non-empty string`);
    }
    return value;
}

export function optionalString(body: Entity, field: string): string | undefined {
    const value = body[field];
    if (value === undefined || value === null) return undefined;
    if (typeof value !== 'string') throw badRequest(`Payload validation error: '${field}' must be a string`);
    return value;
}

export function optionalStringArray(body: Entity, field: string): string[] | undefined {
    const value = body[field];
    if (value === undefined || value === null) return undefined;
    if (!Array.isArray(value) || value.some((v) => typeof v !== 'string')) {
        throw badRequest(`Payload validation error: '${field}' must be an array of strings`);
    }
    return value as string[];
}

/**
 * Split a comma-separated `fields` query parameter and apply `include_fields` semantics. The resource's
 * identifier (`keep`) is always returned, as clients such as the Terraform provider rely on it even when
 * they request a subset of fields.
 */
export function applyFields<T extends Entity>(item: T, query: Record<string, unknown>, keep: string[] = []): Entity {
    const raw = typeof query.fields === 'string' ? query.fields : undefined;
    if (!raw) return item;
    const fields = raw
        .split(',')
        .map((f) => f.trim())
        .filter(Boolean);
    const include = query.include_fields === undefined ? true : String(query.include_fields) !== 'false';
    const out: Entity = {};
    for (const [key, value] of Object.entries(item)) {
        if (keep.includes(key) || fields.includes(key) === include) out[key] = value;
    }
    return out;
}

/**
 * Auth0 stores metadata in a document database and rejects object keys that are empty or contain `.` or `$`,
 * at any depth. The first offending key in document order is reported, with array indexes in its path.
 * Messages were recorded from a real tenant.
 */
export function rejectInvalidFieldNames(value: unknown, path: string): void {
    if (Array.isArray(value)) {
        value.forEach((item, index) => rejectInvalidFieldNames(item, `${path}.${index}`));
        return;
    }
    if (!isPlainObject(value)) return;
    for (const [key, child] of Object.entries(value)) {
        if (key === '') {
            throw badRequest(
                `Empty field names are not allowed, please remove all empty fields. Example: ${path}.<empty>`
            );
        }
        if (key.includes('.')) {
            throw badRequest(
                `Fields with "." are not allowed, please remove all dotted fields. Example: ${path}.${key}`
            );
        }
        if (key.includes('$')) throw badRequest(`Fields with "$" are not allowed. Example: ${path}.${key}`);
        rejectInvalidFieldNames(child, `${path}.${key}`);
    }
}

/** The type name Auth0's payload validation reports for a JSON value. */
export function jsonTypeName(value: unknown): string {
    if (value === null) return 'null';
    if (Array.isArray(value)) return 'array';
    if (typeof value === 'number') return Number.isInteger(value) ? 'integer' : 'number';
    return typeof value;
}
