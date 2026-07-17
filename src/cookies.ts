/**
 * Cookie toolkit: exactly-typed parsing and serialization on top of the
 * Set-Cookie and Cookie grammars. Same contract as everything else in
 * strict-http — literals are proven at compile time, and every input is
 * re-checked at runtime with identical messages (TypeError on the first
 * issue).
 */
import type { ParseCookieHeader, ValidCookieHeader } from './grammars/cookie-header.js';
import type { ParseSetCookie } from './grammars/set-cookie-parse.js';
import type {
  CookieInit,
  SerializeSetCookie,
  ValidCookieInit,
} from './grammars/set-cookie-serialize.js';
import type { ValidSetCookie } from './grammars/set-cookie.js';
import { validateCookieHeader, validateSetCookie } from './grammars/set-cookie.runtime.js';
import type { Result, ValidationResult } from './result.js';

function enforce(header: string, result: ValidationResult): void {
  if (!result.ok) throw new TypeError(`${header}: ${result.error.message}`);
}

/** Parse a Set-Cookie value into an exactly-typed object. */
export function parseSetCookie<const S extends string>(
  cookie: S & ValidSetCookie<S>,
): ParseSetCookie<S> {
  enforce('Set-Cookie', validateSetCookie(cookie));
  return parseSetCookieUnchecked(cookie) as ParseSetCookie<S>;
}

/**
 * Non-throwing variant for untrusted input — the zod-safeParse shape:
 *
 *   const r = safeParseSetCookie(upstreamHeader);
 *   if (r.ok) r.value.maxAge;
 *   else      r.error.code; // e.g. 'samesite-none-requires-secure'
 */
export function safeParseSetCookie<const S extends string>(
  cookie: S,
): Result<ParseSetCookie<S>> {
  const verdict = validateSetCookie(cookie);
  if (!verdict.ok) return verdict;
  return { ok: true, value: parseSetCookieUnchecked(cookie) as ParseSetCookie<S> };
}

function parseSetCookieUnchecked(cookie: string): Record<string, unknown> {
  const [pair = '', ...rawAttrs] = cookie.split(';');
  const eq = pair.indexOf('=');
  const out: Record<string, unknown> = {
    name: pair.slice(0, eq),
    value: unquote(pair.slice(eq + 1)),
  };
  for (const raw of rawAttrs) {
    const attr = raw.startsWith(' ') ? raw.slice(1) : raw;
    if (attr === 'Secure') out['secure'] = true;
    else if (attr === 'HttpOnly') out['httpOnly'] = true;
    else if (attr === 'Partitioned') out['partitioned'] = true;
    else if (attr.startsWith('Max-Age=')) out['maxAge'] = Number(attr.slice(8));
    else if (attr.startsWith('Expires=')) out['expires'] = attr.slice(8);
    else if (attr.startsWith('Domain=')) out['domain'] = attr.slice(7);
    else if (attr.startsWith('Path=')) out['path'] = attr.slice(5);
    else if (attr.startsWith('SameSite=')) out['sameSite'] = attr.slice(9);
    else if (attr.startsWith('Priority=')) out['priority'] = attr.slice(9);
  }
  return out;
}

/**
 * Serialize a cookie object into its exact Set-Cookie string type. The init
 * object is validated at compile time by serializing it at the type level
 * and feeding the result through the string validator; the built string is
 * re-checked at runtime.
 */
export function serializeSetCookie<const C extends CookieInit>(
  init: C & ValidCookieInit<C>,
): SerializeSetCookie<C> {
  const out = buildSetCookie(init);
  enforce('Set-Cookie', validateSetCookie(out));
  return out as SerializeSetCookie<C>;
}

/** Non-throwing serializer for dynamic inits: the built string or the issue. */
export function safeSerializeSetCookie(init: CookieInit): Result<string> {
  const out = buildSetCookie(init);
  const verdict = validateSetCookie(out);
  if (!verdict.ok) return verdict;
  return { ok: true, value: out };
}

function buildSetCookie(init: CookieInit): string {
  let out = `${init.name}=${init.value}`;
  if (init.domain !== undefined) out += `; Domain=${init.domain}`;
  if (init.path !== undefined) out += `; Path=${init.path}`;
  if (init.expires !== undefined) out += `; Expires=${init.expires}`;
  if (init.maxAge !== undefined) out += `; Max-Age=${init.maxAge}`;
  if (init.secure) out += '; Secure';
  if (init.httpOnly) out += '; HttpOnly';
  if (init.sameSite !== undefined) out += `; SameSite=${init.sameSite}`;
  if (init.priority !== undefined) out += `; Priority=${init.priority}`;
  if (init.partitioned) out += '; Partitioned';
  return out;
}

/** Parse a Cookie request-header into an exactly-typed record. */
export function parseCookieHeader<const S extends string>(
  header: S & ValidCookieHeader<S>,
): ParseCookieHeader<S> {
  enforce('Cookie', validateCookieHeader(header));
  return parseCookieHeaderUnchecked(header) as ParseCookieHeader<S>;
}

/** Non-throwing variant for untrusted Cookie headers. */
export function safeParseCookieHeader<const S extends string>(
  header: S,
): Result<ParseCookieHeader<S>> {
  const verdict = validateCookieHeader(header);
  if (!verdict.ok) return verdict;
  return { ok: true, value: parseCookieHeaderUnchecked(header) as ParseCookieHeader<S> };
}

function parseCookieHeaderUnchecked(header: string): Record<string, string> {
  const out: Record<string, string> = {};
  for (const pair of header.split('; ')) {
    const eq = pair.indexOf('=');
    if (eq === -1) continue;
    out[pair.slice(0, eq)] = unquote(pair.slice(eq + 1));
  }
  return out;
}

/**
 * Look up one cookie in a Cookie header literal. The name parameter
 * autocompletes and the return type is the exact value literal.
 */
export function getCookie<
  const S extends string,
  const N extends keyof ParseCookieHeader<S> & string,
>(header: S & ValidCookieHeader<S>, name: N): ParseCookieHeader<S>[N] {
  return parseCookieHeader(header as string)[name] as ParseCookieHeader<S>[N];
}

function unquote(value: string): string {
  return value.length >= 2 && value.startsWith('"') && value.endsWith('"')
    ? value.slice(1, -1)
    : value;
}
