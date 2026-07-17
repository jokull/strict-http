/**
 * Runtime mirror of the type-level CORS grammars in ./cors.ts.
 *
 * Every rule, every message and the first-issue-wins ordering matches the
 * compile-time behavior of the `*Issue<S>` types exactly. Dependency-free,
 * ES2022.
 */

import { CTL_MESSAGE, hasCtl } from './ctl.runtime.js';
import { fail, ok, type ValidationResult } from '../result.js';

/** A rule violation: a stable code paired with its parity-locked message. */
type Issue = { code: string; message: string };

// ── character primitives (mirror internal.ts) ───────────────────────────────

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

/** Mirrors `OriginHostChar` = Alpha | Digit | '-' | '.'. */
function isOriginHostChar(ch: string): boolean {
  return isAlpha(ch) || isDigit(ch) || ch === '-' || ch === '.';
}

/** Whole Unicode code points, matching TS template-literal inference. */
function splitChars(s: string): string[] {
  return Array.from(s);
}

/** First character of `s` failing `allowed` (leftmost); null when clean. */
function firstDisallowed(s: string, allowed: (ch: string) => boolean): string | null {
  for (const ch of splitChars(s)) {
    if (!allowed(ch)) return ch;
  }
  return null;
}

/** Non-empty and all ASCII digits. Mirrors `IsAllDigits<S>`. */
function isAllDigits(s: string): boolean {
  if (s.length === 0) return false;
  for (const ch of splitChars(s)) {
    if (!isDigit(ch)) return false;
  }
  return true;
}

// ── Access-Control-Allow-Origin ─────────────────────────────────────────────

/** Mirrors `CheckOriginHostPort<HostPort, S>`: null when ok, else the issue. */
function checkOriginHostPort(hostPort: string, s: string): Issue | null {
  const colon = hostPort.indexOf(':');
  if (colon !== -1) {
    const host = hostPort.slice(0, colon);
    const port = hostPort.slice(colon + 1);
    if (host === '') {
      return { code: 'invalid-host', message: `Access-Control-Allow-Origin has an empty host — got "${s}"` };
    }
    const bad = firstDisallowed(host, isOriginHostChar);
    if (bad !== null) {
      return {
        code: 'invalid-host',
        message: `invalid character "${bad}" in Allow-Origin host "${host}" — hosts are letters, digits, hyphens and dots`,
      };
    }
    if (!isAllDigits(port)) {
      return {
        code: 'invalid-port',
        message: `Access-Control-Allow-Origin port must be digits — got "${port}"`,
      };
    }
    return null;
  }
  if (hostPort === '') {
    return { code: 'invalid-host', message: `Access-Control-Allow-Origin has an empty host — got "${s}"` };
  }
  const bad = firstDisallowed(hostPort, isOriginHostChar);
  if (bad !== null) {
    return {
      code: 'invalid-host',
      message: `invalid character "${bad}" in Allow-Origin host "${hostPort}" — hosts are letters, digits, hyphens and dots`,
    };
  }
  return null;
}

/** Mirrors `CheckOriginBody<Rest, S>`. `rest` is everything after the scheme. */
function checkOriginBody(rest: string, s: string): Issue | null {
  const slash = rest.indexOf('/');
  if (slash !== -1) {
    const after = rest.slice(slash + 1);
    if (after === '') {
      return { code: 'trailing-slash', message: 'Allow-Origin is a bare origin — drop the trailing "/"' };
    }
    return {
      code: 'origin-has-path',
      message: `Access-Control-Allow-Origin is an origin, not a URL — remove the path from "${s}"`,
    };
  }
  return checkOriginHostPort(rest, s);
}

/** Mirrors `CheckOrigin<S>`. */
function checkOrigin(s: string): Issue | null {
  if (s.startsWith('https://')) return checkOriginBody(s.slice('https://'.length), s);
  if (s.startsWith('http://')) return checkOriginBody(s.slice('http://'.length), s);
  return {
    code: 'invalid-scheme',
    message: `Access-Control-Allow-Origin must be a full origin like "https://example.com" or "*" — got "${s}"`,
  };
}

export function validateAllowOrigin(value: string): ValidationResult {
  if (hasCtl(value)) return fail('control-character', CTL_MESSAGE);
  if (value === '') return fail('empty-value', 'Access-Control-Allow-Origin must not be empty');
  if (value.includes(',') || value.includes(' ')) {
    return fail(
      'origin-list',
      'Access-Control-Allow-Origin takes a single origin or "*" — a list is not valid (browsers reject it); echo the matching origin per-request instead',
    );
  }
  if (value === '*') return ok;
  if (value === 'null') {
    return fail(
      'null-origin',
      '"null" is a dangerous Allow-Origin — any sandboxed document matches it; echo a specific origin instead',
    );
  }
  const issue = checkOrigin(value);
  return issue === null ? ok : fail(issue.code, issue.message);
}

// ── shared list separator taxonomy ──────────────────────────────────────────

type PieceOk = { kind: 'ok'; key: string };
type PieceErr = { kind: 'err'; code: string; msg: string };
type PieceResult = PieceOk | PieceErr;

// ── Access-Control-Allow-Methods ────────────────────────────────────────────

const METHODS = new Set(['GET', 'HEAD', 'POST', 'PUT', 'DELETE', 'PATCH', 'OPTIONS']);

/** Mirrors `CheckMethod<M>`. */
function checkMethod(m: string): PieceResult {
  if (m === '*') return { kind: 'err', code: 'wildcard-not-alone', msg: '"*" must be the only member' };
  if (METHODS.has(m)) return { kind: 'ok', key: m };
  if (METHODS.has(m.toUpperCase())) {
    return {
      kind: 'err',
      code: 'method-casing',
      msg: `methods are uppercase — write "${m.toUpperCase()}", not "${m}"`,
    };
  }
  return {
    kind: 'err',
    code: 'unknown-method',
    msg: `"${m}" is not a valid method — expected GET, HEAD, POST, PUT, DELETE, PATCH, OPTIONS`,
  };
}

/** Mirrors `MethodHeadResult<Head>`. */
function methodHeadResult(head: string): PieceResult {
  if (head === '') return { kind: 'err', code: 'empty-piece', msg: 'empty method — remove the leading ","' };
  if (head.startsWith(' ')) {
    return { kind: 'err', code: 'extra-whitespace', msg: `unexpected leading whitespace in "${head}"` };
  }
  return checkMethod(head);
}

/** Mirrors `MethodTailPieceResult<Piece>`. */
function methodTailPieceResult(piece: string): PieceResult {
  if (piece.startsWith(' ')) {
    const d = piece.slice(1);
    if (d === '') return { kind: 'err', code: 'empty-piece', msg: 'empty method — remove the stray ","' };
    if (d.startsWith(' ')) {
      return {
        kind: 'err',
        code: 'extra-whitespace',
        msg: `methods are separated by exactly ", " (one space) — extra whitespace before "${d}"`,
      };
    }
    return checkMethod(d);
  }
  if (piece === '') return { kind: 'err', code: 'empty-piece', msg: 'empty method — remove the doubled ","' };
  return {
    kind: 'err',
    code: 'bad-separator',
    msg: `methods are separated by ", " (comma + space) — found ",${piece}"`,
  };
}

export function validateAllowMethods(value: string): ValidationResult {
  if (hasCtl(value)) return fail('control-character', CTL_MESSAGE);
  if (value === '') return fail('empty-value', 'Access-Control-Allow-Methods must not be empty');
  if (value === '*') return ok;

  const pieces = value.split(',');
  const head = pieces[0] as string;
  const headRes = methodHeadResult(head);
  if (headRes.kind === 'err') return fail(headRes.code, headRes.msg);

  const seen = new Set<string>([headRes.key]);
  for (const piece of pieces.slice(1)) {
    const res = methodTailPieceResult(piece);
    if (res.kind === 'err') return fail(res.code, res.msg);
    if (seen.has(res.key)) return fail('duplicate-method', `duplicate method "${res.key}"`);
    seen.add(res.key);
  }
  return ok;
}

// ── Access-Control-Allow-Headers / Access-Control-Expose-Headers ────────────

/** Mirrors `CheckHeaderName<H>`. */
function checkHeaderName(h: string): PieceResult {
  if (h === '*') return { kind: 'err', code: 'wildcard-not-alone', msg: '"*" must be the only member' };
  const bad = firstDisallowed(h, isTokenChar);
  if (bad === null) return { kind: 'ok', key: h };
  return {
    kind: 'err',
    code: 'invalid-header-name-character',
    msg: `invalid character "${bad}" in header name "${h}" — names are RFC 2616 tokens (letters, digits and ! # $ % & ' * + - . ^ _ \` | ~)`,
  };
}

/** Mirrors `HeaderHeadResult<Head>`. */
function headerHeadResult(head: string): PieceResult {
  if (head === '') return { kind: 'err', code: 'empty-piece', msg: 'empty header name — remove the leading ","' };
  if (head.startsWith(' ')) {
    return { kind: 'err', code: 'extra-whitespace', msg: `unexpected leading whitespace in "${head}"` };
  }
  return checkHeaderName(head);
}

/** Mirrors `HeaderTailPieceResult<Piece>`. */
function headerTailPieceResult(piece: string): PieceResult {
  if (piece.startsWith(' ')) {
    const d = piece.slice(1);
    if (d === '') return { kind: 'err', code: 'empty-piece', msg: 'empty header name — remove the stray ","' };
    if (d.startsWith(' ')) {
      return {
        kind: 'err',
        code: 'extra-whitespace',
        msg: `header names are separated by exactly ", " (one space) — extra whitespace before "${d}"`,
      };
    }
    return checkHeaderName(d);
  }
  if (piece === '') return { kind: 'err', code: 'empty-piece', msg: 'empty header name — remove the doubled ","' };
  return {
    kind: 'err',
    code: 'bad-separator',
    msg: `header names are separated by ", " (comma + space) — found ",${piece}"`,
  };
}

export function validateAllowHeaders(value: string): ValidationResult {
  if (hasCtl(value)) return fail('control-character', CTL_MESSAGE);
  if (value === '') return fail('empty-value', 'Access-Control-Allow-Headers must not be empty');
  if (value === '*') return ok;

  const pieces = value.split(',');
  const head = pieces[0] as string;
  const headRes = headerHeadResult(head);
  if (headRes.kind === 'err') return fail(headRes.code, headRes.msg);

  const seen = new Set<string>([headRes.key.toLowerCase()]);
  for (const piece of pieces.slice(1)) {
    const res = headerTailPieceResult(piece);
    if (res.kind === 'err') return fail(res.code, res.msg);
    if (seen.has(res.key.toLowerCase())) {
      return fail('duplicate-header-name', `duplicate header name "${res.key}"`);
    }
    seen.add(res.key.toLowerCase());
  }
  return ok;
}

// ── Access-Control-Allow-Credentials ────────────────────────────────────────

export function validateAllowCredentials(value: string): ValidationResult {
  if (hasCtl(value)) return fail('control-character', CTL_MESSAGE);
  if (value === '') return fail('empty-value', 'Access-Control-Allow-Credentials must not be empty');
  if (value === 'true') return ok;
  if (value === 'false') {
    return fail(
      'credentials-false',
      'Access-Control-Allow-Credentials has no "false" value — omit the header instead',
    );
  }
  if (value.toLowerCase() === 'true') {
    return fail(
      'credentials-casing',
      `Access-Control-Allow-Credentials is lowercase "true" — write "true", not "${value}"`,
    );
  }
  return fail(
    'invalid-credentials',
    `Access-Control-Allow-Credentials must be exactly "true" — got "${value}"`,
  );
}

// ── Access-Control-Max-Age ──────────────────────────────────────────────────

export function validateCorsMaxAge(value: string): ValidationResult {
  if (hasCtl(value)) return fail('control-character', CTL_MESSAGE);
  if (value === '') return fail('empty-value', 'Access-Control-Max-Age must not be empty');
  if (isAllDigits(value)) return ok;
  if (value === '-1') return ok;
  return fail(
    'invalid-cors-max-age',
    `Access-Control-Max-Age must be a non-negative integer number of seconds (or -1) — got "${value}"`,
  );
}
