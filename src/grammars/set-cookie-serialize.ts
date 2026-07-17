import type { PriorityValue, SameSiteValue, SetCookieIssue } from './set-cookie.js';

/**
 * Input shape for building a Set-Cookie string. Pass a literal object (the
 * functions use const type parameters) to get an exact literal string back.
 */
export interface CookieInit {
  name: string;
  value: string;
  domain?: string;
  path?: string;
  /** IMF-fixdate string, e.g. "Wed, 21 Oct 2026 07:28:00 GMT" */
  expires?: string;
  maxAge?: number;
  secure?: boolean;
  httpOnly?: boolean;
  sameSite?: SameSiteValue;
  priority?: PriorityValue;
  partitioned?: boolean;
}

type DomainPart<C extends CookieInit> =
  C extends { domain: infer D extends string } ? `; Domain=${D}` : '';
type PathPart<C extends CookieInit> =
  C extends { path: infer P extends string } ? `; Path=${P}` : '';
type ExpiresPart<C extends CookieInit> =
  C extends { expires: infer D extends string } ? `; Expires=${D}` : '';
type MaxAgePart<C extends CookieInit> =
  C extends { maxAge: infer N extends number } ? `; Max-Age=${N}` : '';
type SecurePart<C extends CookieInit> = C extends { secure: true } ? '; Secure' : '';
type HttpOnlyPart<C extends CookieInit> = C extends { httpOnly: true } ? '; HttpOnly' : '';
type SameSitePart<C extends CookieInit> =
  C extends { sameSite: infer V extends SameSiteValue } ? `; SameSite=${V}` : '';
type PriorityPart<C extends CookieInit> =
  C extends { priority: infer V extends PriorityValue } ? `; Priority=${V}` : '';
type PartitionedPart<C extends CookieInit> =
  C extends { partitioned: true } ? '; Partitioned' : '';

/**
 * The exact Set-Cookie string a CookieInit serializes to, in canonical
 * attribute order: Domain, Path, Expires, Max-Age, Secure, HttpOnly,
 * SameSite, Priority, Partitioned.
 */
export type SerializeSetCookie<C extends CookieInit> =
  `${C['name']}=${C['value']}${DomainPart<C>}${PathPart<C>}${ExpiresPart<C>}${MaxAgePart<C>}${SecurePart<C>}${HttpOnlyPart<C>}${SameSitePart<C>}${PriorityPart<C>}${PartitionedPart<C>}`;

/**
 * Validates a CookieInit by serializing it at the type level and running the
 * result through the Set-Cookie string validator.
 */
export type CookieInitIssue<C extends CookieInit> = SetCookieIssue<SerializeSetCookie<C>>;

/** Resolves to CookieInit when valid; otherwise to the error message. */
export type ValidCookieInit<C extends CookieInit> =
  [CookieInitIssue<C>] extends [never] ? CookieInit : `✗ ${CookieInitIssue<C>}`;
