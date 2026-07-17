/**
 * Runtime mirror of the type-level validators in ./validate.ts and ./header.ts.
 *
 * Every rule, every message and the first-issue-wins ordering matches the
 * compile-time behavior of `SetCookieIssue<S>` and `CookieHeaderIssue<S>`
 * exactly. Dependency-free, ES2022, no `Date` usage.
 */

import { CTL_MESSAGE, hasCtl } from './ctl.runtime.js';

export type ValidationResult = { valid: true } | { valid: false; issue: string };

const ok: ValidationResult = { valid: true };
const fail = (issue: string): ValidationResult => ({ valid: false, issue });

// ── character primitives ────────────────────────────────────────────────────

function isDigit(ch: string): boolean {
  return ch >= '0' && ch <= '9';
}

function isAlpha(ch: string): boolean {
  return (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z');
}

/** RFC 2616 `token` characters. Mirrors internal.ts `TokenChar`. */
const TOKEN_SPECIALS = new Set([
  '!', '#', '$', '%', '&', "'", '*', '+', '-', '.', '^', '_', '`', '|', '~',
]);

function isTokenChar(ch: string): boolean {
  return isAlpha(ch) || isDigit(ch) || TOKEN_SPECIALS.has(ch);
}

/** Mirrors internal.ts `DomainChar` = Alpha | Digit | '-' | '.'. */
function isDomainChar(ch: string): boolean {
  return isAlpha(ch) || isDigit(ch) || ch === '-' || ch === '.';
}

/** First character of `s` failing `allowed` (leftmost); null when clean. */
function firstDisallowed(s: string, allowed: (ch: string) => boolean): string | null {
  for (const ch of splitChars(s)) {
    if (!allowed(ch)) return ch;
  }
  return null;
}

/**
 * Split into the same "characters" TS template-literal inference sees: whole
 * Unicode code points. `${infer Head}${infer Tail}` consumes one code point
 * per step (an astral char is one "character"), so we iterate code points —
 * `Array.from` / the string iterator does exactly that.
 */
function splitChars(s: string): string[] {
  return Array.from(s);
}

/** Exactly `n` ASCII digits. Mirrors `IsNDigits<S, N>`. */
function isNDigits(s: string, n: number): boolean {
  if (s.length !== n) return false;
  for (let i = 0; i < s.length; i++) {
    if (!isDigit(s[i] as string)) return false;
  }
  return true;
}

/** Non-empty and all ASCII digits. Mirrors `IsAllDigits<S>`. */
function isAllDigits(s: string): boolean {
  if (s.length === 0) return false;
  for (let i = 0; i < s.length; i++) {
    if (!isDigit(s[i] as string)) return false;
  }
  return true;
}

/** Optional single leading "-", then all digits. Mirrors `IsInteger<S>`. */
function isInteger(s: string): boolean {
  if (s.startsWith('-')) return isAllDigits(s.slice(1));
  return isAllDigits(s);
}

/** Mirrors internal.ts `Unquote<V>`. */
function unquote(value: string): string {
  return value.length >= 2 && value.startsWith('"') && value.endsWith('"')
    ? value.slice(1, -1)
    : value;
}

/**
 * IMF-fixdate structural check, mirroring `IsCookieDate<S>`:
 * "Www, DD Mon YYYY HH:MM:SS GMT". No Date parsing.
 */
const WEEKDAYS = ['Mon', 'Tue', 'Wed', 'Thu', 'Fri', 'Sat', 'Sun'];
const MONTHS = [
  'Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun',
  'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec',
];

function isCookieDate(d: string): boolean {
  // `${Weekday}, ${R1}`
  let r1: string | null = null;
  for (const w of WEEKDAYS) {
    const p = `${w}, `;
    if (d.startsWith(p)) {
      r1 = d.slice(p.length);
      break;
    }
  }
  if (r1 === null) return false;

  // R1 = `${DD} ${R2}` (DD up to first space)
  const sp1 = r1.indexOf(' ');
  if (sp1 === -1) return false;
  const DD = r1.slice(0, sp1);
  const r2 = r1.slice(sp1 + 1);
  if (!isNDigits(DD, 2)) return false;

  // R2 = `${MonthName} ${R3}`
  let r3: string | null = null;
  for (const m of MONTHS) {
    const p = `${m} `;
    if (r2.startsWith(p)) {
      r3 = r2.slice(p.length);
      break;
    }
  }
  if (r3 === null) return false;

  // R3 = `${Y} ${Time}` (Y up to first space)
  const sp2 = r3.indexOf(' ');
  if (sp2 === -1) return false;
  const Y = r3.slice(0, sp2);
  const time = r3.slice(sp2 + 1);
  if (!isNDigits(Y, 4)) return false;

  // Time = `${HH}:${MM}:${SS} GMT`
  if (!time.endsWith(' GMT')) return false;
  const hms = time.slice(0, time.length - ' GMT'.length);
  const c1 = hms.indexOf(':');
  if (c1 === -1) return false;
  const HH = hms.slice(0, c1);
  const rest = hms.slice(c1 + 1);
  const c2 = rest.indexOf(':');
  if (c2 === -1) return false;
  const MM = rest.slice(0, c2);
  const SS = rest.slice(c2 + 1);
  return isNDigits(HH, 2) && isNDigits(MM, 2) && isNDigits(SS, 2);
}

// ── name / value ────────────────────────────────────────────────────────────

/** Mirrors `CheckName<Name>`: null when ok, else the message. */
function checkName(name: string): string | null {
  if (name === '') return 'cookie name must not be empty';
  const bad = firstDisallowed(name, isTokenChar);
  if (bad === null) return null;
  return `invalid character "${bad}" in cookie name "${name}" — names are RFC 2616 tokens (letters, digits and ! # $ % & ' * + - . ^ _ \` | ~)`;
}

/**
 * Needle order matches the `ForbiddenValueChar` union declaration order:
 * space, DQUOTE, comma, semicolon, backslash. The first needle that occurs
 * anywhere (not the leftmost position) is reported.
 */
const FORBIDDEN_VALUE_CHARS = [' ', '"', ',', ';', '\\'];

/** Mirrors `CheckValue<Value, Name>`: null when ok, else the message. */
function checkValue(value: string, name: string): string | null {
  const inner = unquote(value);
  for (const needle of FORBIDDEN_VALUE_CHARS) {
    if (inner.includes(needle)) {
      return `invalid character "${needle}" in the value of cookie "${name}" — whitespace, DQUOTE, comma, semicolon and backslash must be percent-encoded (RFC 6265 cookie-octet)`;
    }
  }
  return null;
}

// ── attributes ──────────────────────────────────────────────────────────────

const CANONICAL: Record<string, string> = {
  secure: 'Secure',
  httponly: 'HttpOnly',
  partitioned: 'Partitioned',
  expires: 'Expires',
  'max-age': 'Max-Age',
  domain: 'Domain',
  path: 'Path',
  samesite: 'SameSite',
  priority: 'Priority',
};

const BOOLEAN_FLAGS = new Set(['Secure', 'HttpOnly', 'Partitioned']);

/** Part before the first "=", or the whole string. Mirrors `RawKeyOf<A>`. */
function rawKeyOf(a: string): string {
  const eq = a.indexOf('=');
  return eq === -1 ? a : a.slice(0, eq);
}

type AttrOk = { kind: 'ok'; key: string };
type AttrErr = { kind: 'err'; msg: string };
type AttrResult = AttrOk | AttrErr;

/** Mirrors `UnknownAttr<A>`. */
function unknownAttr(a: string): AttrErr {
  const rawKey = rawKeyOf(a);
  const canonical = CANONICAL[rawKey.toLowerCase()];
  if (canonical === undefined) {
    return {
      kind: 'err',
      msg: `unknown attribute "${a}" — expected Expires, Max-Age, Domain, Path, Secure, HttpOnly, SameSite, Priority or Partitioned`,
    };
  }
  if (canonical === rawKey) {
    if (BOOLEAN_FLAGS.has(canonical)) {
      return {
        kind: 'err',
        msg: `"${canonical}" is a boolean flag and takes no value — write just "${canonical}"`,
      };
    }
    return { kind: 'err', msg: `"${canonical}" requires a value — write "${canonical}=…"` };
  }
  return {
    kind: 'err',
    msg: `attribute names use canonical casing — write "${canonical}", not "${rawKey}"`,
  };
}

/** Mirrors `CheckDomain<D>`. */
function checkDomain(d: string): AttrResult {
  if (d === '') return { kind: 'err', msg: 'Domain must not be empty' };
  if (d.startsWith('.')) {
    return {
      kind: 'err',
      msg: `drop the leading dot — write "Domain=${d.slice(1)}" (RFC 6265 ignores it)`,
    };
  }
  const bad = firstDisallowed(d, isDomainChar);
  if (bad === null) return { kind: 'ok', key: 'Domain' };
  return {
    kind: 'err',
    msg: `invalid character "${bad}" in Domain "${d}" — host names are letters, digits, hyphens and dots (no scheme, port or spaces)`,
  };
}

/** Mirrors `CheckPath<P>`. */
function checkPath(p: string): AttrResult {
  if (!p.startsWith('/')) {
    return { kind: 'err', msg: `Path must start with "/" — got "${p}"` };
  }
  if (p.includes(' ')) return { kind: 'err', msg: `Path "${p}" must not contain spaces` };
  return { kind: 'ok', key: 'Path' };
}

/** Attribute without its leading space. Mirrors `CheckAttr<A>`. */
function checkAttr(a: string): AttrResult {
  if (a === 'Secure' || a === 'HttpOnly' || a === 'Partitioned') {
    return { kind: 'ok', key: a };
  }
  if (a.startsWith('Expires=')) {
    const d = a.slice('Expires='.length);
    if (isCookieDate(d)) return { kind: 'ok', key: 'Expires' };
    return {
      kind: 'err',
      msg: `Expires must be an IMF-fixdate like "Wed, 21 Oct 2026 07:28:00 GMT" — got "${d}"`,
    };
  }
  if (a.startsWith('Max-Age=')) {
    const n = a.slice('Max-Age='.length);
    if (isInteger(n)) return { kind: 'ok', key: 'Max-Age' };
    return { kind: 'err', msg: `Max-Age must be an integer number of seconds — got "${n}"` };
  }
  if (a.startsWith('Domain=')) {
    return checkDomain(a.slice('Domain='.length));
  }
  if (a.startsWith('Path=')) {
    return checkPath(a.slice('Path='.length));
  }
  if (a.startsWith('SameSite=')) {
    const v = a.slice('SameSite='.length);
    if (v === 'Strict' || v === 'Lax' || v === 'None') return { kind: 'ok', key: 'SameSite' };
    return { kind: 'err', msg: `SameSite must be "Strict", "Lax" or "None" — got "${v}"` };
  }
  if (a.startsWith('Priority=')) {
    const v = a.slice('Priority='.length);
    if (v === 'Low' || v === 'Medium' || v === 'High') return { kind: 'ok', key: 'Priority' };
    return { kind: 'err', msg: `Priority must be "Low", "Medium" or "High" — got "${v}"` };
  }
  return unknownAttr(a);
}

/** Mirrors `PieceResult<Piece>`. `piece` still carries any leading space. */
function pieceResult(piece: string): AttrResult {
  if (piece.startsWith(' ')) {
    const a = piece.slice(1);
    if (a === '') return { kind: 'err', msg: 'empty attribute — remove the stray ";"' };
    if (a.startsWith(' ')) {
      return {
        kind: 'err',
        msg: `attributes are separated by exactly "; " (one space) — extra whitespace before "${a}"`,
      };
    }
    return checkAttr(a);
  }
  if (piece === '') return { kind: 'err', msg: 'empty attribute — remove the doubled ";"' };
  return {
    kind: 'err',
    msg: `attributes are separated by "; " (semicolon + space) — found ";${piece}"`,
  };
}

/**
 * Mirrors `CheckAttrPieces<Pieces>`: first piece error wins, then duplicate
 * detection per piece as it is accepted. Returns the message, or null.
 */
function checkAttrPieces(pieces: string[]): string | null {
  const seen = new Set<string>();
  for (const piece of pieces) {
    const res = pieceResult(piece);
    if (res.kind === 'err') return res.msg;
    if (seen.has(res.key)) return `duplicate attribute "${res.key}"`;
    seen.add(res.key);
  }
  return null;
}

/** Mirrors `CrossChecks<Name, StripLeadingSpace<RawAttrs>>`. */
function crossChecks(name: string, rawAttrs: string[]): string | null {
  const attrs = rawAttrs.map((p) => (p.startsWith(' ') ? p.slice(1) : p));
  const has = (v: string): boolean => attrs.includes(v);
  const hasDomain = attrs.some((a) => a.startsWith('Domain='));

  if (has('SameSite=None') && !has('Secure')) {
    return 'SameSite=None requires Secure — browsers reject SameSite=None cookies without it';
  }
  if (has('Partitioned') && !has('Secure')) {
    return 'Partitioned (CHIPS) cookies require Secure';
  }
  if (name.startsWith('__Host-')) {
    if (!has('Secure')) return '"__Host-" cookies require Secure';
    if (!has('Path=/')) return '"__Host-" cookies require exactly "Path=/"';
    if (hasDomain) return '"__Host-" cookies must not set Domain';
    return null;
  }
  if (name.startsWith('__Secure-')) {
    if (!has('Secure')) return '"__Secure-" cookies require Secure';
    return null;
  }
  return null;
}

// ── public API ──────────────────────────────────────────────────────────────

/**
 * Runtime equivalent of `SetCookieIssue<S>` — validates a Set-Cookie header
 * value and returns the first problem found (or `{ valid: true }`).
 */
export function validateSetCookie(cookie: string): ValidationResult {
  if (hasCtl(cookie)) return fail(CTL_MESSAGE);

  // SplitSemi<S>: split on every ";".
  const pieces = cookie.split(';');
  const pair = pieces[0] as string;
  const rawAttrs = pieces.slice(1);

  const eq = pair.indexOf('=');
  if (eq === -1) {
    return fail(`missing "=" between cookie name and value — got "${pair}"`);
  }
  const name = pair.slice(0, eq);
  const value = pair.slice(eq + 1);

  const nameIssue = checkName(name);
  if (nameIssue !== null) return fail(nameIssue);

  const valueIssue = checkValue(value, name);
  if (valueIssue !== null) return fail(valueIssue);

  const attrIssue = checkAttrPieces(rawAttrs);
  if (attrIssue !== null) return fail(attrIssue);

  const crossIssue = crossChecks(name, rawAttrs);
  if (crossIssue !== null) return fail(crossIssue);

  return ok;
}

/**
 * Runtime equivalent of `CookieHeaderIssue<S>` — validates a Cookie request
 * header and returns the first problem found (or `{ valid: true }`).
 */
export function validateCookieHeader(header: string): ValidationResult {
  if (hasCtl(header)) return fail(CTL_MESSAGE);

  // SplitPairs<S>: pairs separated by exactly "; ".
  const pairs = header.split('; ');
  const seen = new Set<string>();
  for (const head of pairs) {
    const eq = head.indexOf('=');
    if (eq === -1) {
      return fail(
        `missing "=" in cookie pair "${head}" — the Cookie header is "name=value" pairs separated by "; "`,
      );
    }
    const name = head.slice(0, eq);
    const value = head.slice(eq + 1);

    const nameIssue = checkName(name);
    if (nameIssue !== null) return fail(nameIssue);

    const valueIssue = checkValue(value, name);
    if (valueIssue !== null) return fail(valueIssue);

    if (seen.has(name)) return fail(`duplicate cookie "${name}"`);
    seen.add(name);
  }
  return ok;
}
