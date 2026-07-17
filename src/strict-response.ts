import { auditResponse } from './audit.js';
import {
  type StrictHeadersCheck,
  type StrictOptions,
  strictHeaders,
} from './strict-headers.js';

/** Union of the values whose key lowercases to L; never when absent. */
type ValueAt<H extends Record<string, string>, L extends string> = {
  [K in keyof H]: Lowercase<K & string> extends L ? H[K] : never;
}[keyof H];

type HasHeader<H extends Record<string, string>, L extends string> =
  [ValueAt<H, L>] extends [never] ? false : true;

/** True when the comma-separated list V contains the exact directive D. */
type HasDirective<V, D extends string> = [V] extends [never]
  ? false
  : [V] extends [D | `${D}, ${string}` | `${string}, ${D}` | `${string}, ${D}, ${string}`]
    ? true
    : false;

type RedirectStatus = 301 | 302 | 303 | 307 | 308;
type NullBodyStatus = 101 | 204 | 205 | 304;

/**
 * Cross-header and status↔header rules that no single-value grammar can see.
 * Resolves to unknown when clean, or to an error message string.
 */
export type ResponseCrossIssue<S extends number, H extends Record<string, string>> =
  number extends S
    ? RestCrossIssue<H>
    : [S] extends [RedirectStatus]
      ? HasHeader<H, 'location'> extends false
        ? `✗ status ${S} is a redirect — a Location header is required`
        : RestCrossIssue<H>
      : RestCrossIssue<H>;

type PublicWithSetCookie<H extends Record<string, string>> =
  HasHeader<H, 'set-cookie'> extends true
    ? HasDirective<ValueAt<H, 'cache-control'>, 'public'>
    : false;

type CredentialsWithWildcardOrigin<H extends Record<string, string>> =
  [ValueAt<H, 'access-control-allow-credentials'>] extends [never]
    ? false
    : [ValueAt<H, 'access-control-allow-origin'>] extends [never]
      ? false
      : [[ValueAt<H, 'access-control-allow-credentials'>], [ValueAt<H, 'access-control-allow-origin'>]] extends [['true'], ['*']]
        ? true
        : false;

type RestCrossIssue<H extends Record<string, string>> =
  PublicWithSetCookie<H> extends true
    ? '✗ Set-Cookie on a publicly-cacheable response — shared caches may store the cookie (drop "public" or the Set-Cookie)'
    : CredentialsWithWildcardOrigin<H> extends true
      ? '✗ Access-Control-Allow-Credentials requires a specific Access-Control-Allow-Origin — browsers reject "*" with credentials'
      : unknown;

const REDIRECT_STATUSES = new Set([301, 302, 303, 307, 308]);

/**
 * Drop-in for `new Response(body, init)` with the full strict-http check
 * stack: every header value validated (compile time for literals, runtime
 * for everything), plus cross-header and status↔header rules. Returns a
 * standard Response, so any framework that asks for one accepts it.
 */
export function strictResponse<
  const H extends Record<string, string> = Record<never, string>,
  const S extends number = number,
>(
  body: [S] extends [NullBodyStatus] ? null : BodyInit | null,
  init?: {
    status?: S;
    statusText?: string;
    headers?: H & StrictHeadersCheck<H> & ResponseCrossIssue<S, H>;
  },
  options?: StrictOptions,
): Response {
  const headers = (init?.headers ?? {}) as Record<string, string>;
  strictHeaders(headers);

  const status = init?.status;
  const lower = new Map(Object.entries(headers).map(([k, v]) => [k.toLowerCase(), v]));
  if (status !== undefined) {
    if (REDIRECT_STATUSES.has(status) && !lower.has('location')) {
      throw new TypeError(`status ${status} is a redirect — a Location header is required`);
    }
  }
  const cacheControl = lower.get('cache-control');
  if (
    lower.has('set-cookie') &&
    cacheControl !== undefined &&
    cacheControl.split(', ').includes('public')
  ) {
    throw new TypeError(
      'Set-Cookie on a publicly-cacheable response — shared caches may store the cookie (drop "public" or the Set-Cookie)',
    );
  }
  if (
    lower.get('access-control-allow-credentials') === 'true' &&
    lower.get('access-control-allow-origin') === '*'
  ) {
    throw new TypeError(
      'Access-Control-Allow-Credentials requires a specific Access-Control-Allow-Origin — browsers reject "*" with credentials',
    );
  }

  const auditMode = options?.audit;
  if (auditMode !== undefined && auditMode !== 'off') {
    const auditBody = typeof body === 'string' || body instanceof Uint8Array ? body : undefined;
    for (const finding of auditResponse({
      ...(status !== undefined ? { status } : {}),
      headers,
      ...(auditBody !== undefined ? { body: auditBody } : {}),
    })) {
      if (finding.engine === 'grammar') continue; // already enforced with a throw
      if (auditMode === 'error' && finding.severity === 'error') {
        throw new TypeError(finding.message);
      }
      console.warn(`[strict-http] ${finding.message}`);
    }
  }

  return new Response(body as BodyInit | null, {
    ...(status !== undefined ? { status } : {}),
    ...(init?.statusText !== undefined ? { statusText: init.statusText } : {}),
    headers,
  });
}
