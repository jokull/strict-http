/**
 * Runtime mirror of the type-level validator in ./content-type.ts.
 *
 * Every rule, every message and the first-issue-wins ordering matches the
 * compile-time behavior of `ContentTypeIssue<S>` exactly. Dependency-free,
 * ES2022.
 */

import { CTL_MESSAGE, hasCtl } from './ctl.runtime.js';
import { fail, ok, type ValidationResult } from '../result.js';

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

/** Media type/subtype chars: letters, digits and - + . Mirrors `MediaTypeChar`. */
function isMediaTypeChar(ch: string): boolean {
  return isAlpha(ch) || isDigit(ch) || ch === '-' || ch === '+' || ch === '.';
}

/** First code point of `s` failing `allowed` (leftmost); null when clean. */
function firstDisallowed(s: string, allowed: (ch: string) => boolean): string | null {
  for (const ch of Array.from(s)) {
    if (!allowed(ch)) return ch;
  }
  return null;
}

// ── media type ──────────────────────────────────────────────────────────────

type CheckOk = { kind: 'ok'; key?: string };
type CheckErr = { kind: 'err'; code: string; msg: string };
type CheckResult = CheckOk | CheckErr;

/** Mirrors `CheckMediaType<M>`. */
function checkMediaType(m: string): CheckResult {
  const slash = m.indexOf('/');
  if (slash === -1) {
    return {
      kind: 'err',
      code: 'invalid-media-type',
      msg: `media type must be "type/subtype" — got "${m}"`,
    };
  }
  const t = m.slice(0, slash);
  const sub = m.slice(slash + 1);
  if (sub.includes('/')) {
    return {
      kind: 'err',
      code: 'invalid-media-type',
      msg: `media type must be "type/subtype" with a single "/" — got "${m}"`,
    };
  }
  if (t === '') {
    return {
      kind: 'err',
      code: 'invalid-media-type',
      msg: `media type is missing a type before "/" — got "${m}"`,
    };
  }
  if (sub === '') {
    return {
      kind: 'err',
      code: 'invalid-media-type',
      msg: `media type is missing a subtype after "/" — got "${m}"`,
    };
  }
  const badT = firstDisallowed(t, isMediaTypeChar);
  if (badT !== null) {
    return {
      kind: 'err',
      code: 'invalid-media-type',
      msg: `invalid character "${badT}" in media type "${t}" — types are letters, digits and - + .`,
    };
  }
  const badSub = firstDisallowed(sub, isMediaTypeChar);
  if (badSub !== null) {
    return {
      kind: 'err',
      code: 'invalid-media-type',
      msg: `invalid character "${badSub}" in media subtype "${sub}" — subtypes are letters, digits and - + .`,
    };
  }
  if (m !== m.toLowerCase()) {
    return {
      kind: 'err',
      code: 'media-type-casing',
      msg: `media types are lowercase — write "${m.toLowerCase()}", not "${m}"`,
    };
  }
  return { kind: 'ok' };
}

// ── parameters ──────────────────────────────────────────────────────────────

const CANONICAL_PARAMS: Record<string, string> = {
  charset: 'charset',
  boundary: 'boundary',
};

/** Part before the first "=", or the whole string. Mirrors `RawKeyOf<A>`. */
function rawKeyOf(a: string): string {
  const eq = a.indexOf('=');
  return eq === -1 ? a : a.slice(0, eq);
}

/** Mirrors `UnknownParam<A>`. */
function unknownParam(a: string): CheckErr {
  const rawKey = rawKeyOf(a);
  const canonical = CANONICAL_PARAMS[rawKey.toLowerCase()];
  if (canonical === undefined) {
    return {
      kind: 'err',
      code: 'unknown-parameter',
      msg: `unknown parameter "${a}" — Content-Type accepts charset and boundary`,
    };
  }
  if (canonical === rawKey) {
    return {
      kind: 'err',
      code: 'requires-value',
      msg: `"${canonical}" requires a value — write "${canonical}=…"`,
    };
  }
  return {
    kind: 'err',
    code: 'canonical-casing',
    msg: `parameter names are lowercase — write "${canonical}", not "${rawKey}"`,
  };
}

/** Mirrors `CheckCharset<V>`. */
function checkCharset(v: string): CheckResult {
  if (v === '') {
    return {
      kind: 'err',
      code: 'requires-value',
      msg: '"charset" requires a value — write "charset=…"',
    };
  }
  const bad = firstDisallowed(v, isTokenChar);
  if (bad !== null) {
    return {
      kind: 'err',
      code: 'invalid-charset',
      msg: `invalid character "${bad}" in charset "${v}" — charset is an RFC 9110 token`,
    };
  }
  if (v !== v.toLowerCase()) {
    return {
      kind: 'err',
      code: 'charset-casing',
      msg: `charset values are lowercase — write "charset=${v.toLowerCase()}", not "charset=${v}"`,
    };
  }
  return { kind: 'ok', key: 'charset' };
}

/** Mirrors `CheckBoundary<V>`. */
function checkBoundary(v: string): CheckResult {
  if (v === '') {
    return {
      kind: 'err',
      code: 'requires-value',
      msg: '"boundary" requires a value — write "boundary=…"',
    };
  }
  const bad = firstDisallowed(v, isTokenChar);
  if (bad !== null) {
    return {
      kind: 'err',
      code: 'invalid-boundary',
      msg: `invalid character "${bad}" in boundary "${v}" — boundary is an RFC 9110 token`,
    };
  }
  return { kind: 'ok', key: 'boundary' };
}

/** A bare parameter (no leading space, non-empty). Mirrors `CheckParam<A>`. */
function checkParam(a: string): CheckResult {
  if (a.startsWith('charset=')) return checkCharset(a.slice('charset='.length));
  if (a.startsWith('boundary=')) return checkBoundary(a.slice('boundary='.length));
  return unknownParam(a);
}

/** Mirrors `ParamPieceResult<Piece>`. `piece` still carries any leading space. */
function paramPieceResult(piece: string): CheckResult {
  if (piece.startsWith(' ')) {
    const a = piece.slice(1);
    if (a === '') {
      return { kind: 'err', code: 'empty-piece', msg: 'empty parameter — remove the stray ";"' };
    }
    if (a.startsWith(' ')) {
      return {
        kind: 'err',
        code: 'extra-whitespace',
        msg: `parameters are separated by exactly "; " (one space) — extra whitespace before "${a}"`,
      };
    }
    return checkParam(a);
  }
  if (piece === '') {
    return { kind: 'err', code: 'empty-piece', msg: 'empty parameter — remove the doubled ";"' };
  }
  return {
    kind: 'err',
    code: 'bad-separator',
    msg: `parameters are separated by "; " (semicolon + space) — found ";${piece}"`,
  };
}

// ── public API ──────────────────────────────────────────────────────────────

/**
 * Runtime equivalent of `ContentTypeIssue<S>` — validates a Content-Type header
 * value and returns the first problem found (or `{ ok: true }`).
 */
export function validateContentType(value: string): ValidationResult {
  if (hasCtl(value)) return fail('control-character', CTL_MESSAGE);
  if (value === '') return fail('empty-value', 'Content-Type must be a media type like "text/html"');

  // SplitSemi<S>: split on every ";".
  const pieces = value.split(';');
  const media = pieces[0] as string;
  const params = pieces.slice(1);

  const mediaRes = checkMediaType(media);
  if (mediaRes.kind === 'err') return fail(mediaRes.code, mediaRes.msg);

  const seen = new Set<string>();
  for (const piece of params) {
    const res = paramPieceResult(piece);
    if (res.kind === 'err') return fail(res.code, res.msg);
    const key = res.key as string;
    if (seen.has(key)) return fail('duplicate-parameter', `duplicate parameter "${key}"`);
    seen.add(key);
  }

  return ok;
}
