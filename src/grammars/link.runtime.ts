/**
 * Runtime mirror of the type-level Link validator in ./link.ts.
 *
 * Every rule, every message and the first-issue-wins ordering matches the
 * compile-time behavior of `LinkIssue<S>` exactly: the bracketed URI, then
 * per-parameter problems, then the cross-parameter requirements.
 * Dependency-free, ES2022.
 */

import { CTL_MESSAGE, hasCtl } from './ctl.runtime.js';
import { fail, ok, type ValidationResult } from '../result.js';

/** A rule violation: a stable code paired with its parity-locked message. */
type Issue = { code: string; message: string };

// ── character classes ───────────────────────────────────────────────────────

function isDigit(ch: string): boolean {
  return ch >= '0' && ch <= '9';
}

function isAlpha(ch: string): boolean {
  return (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z');
}

function isLowerAlpha(ch: string): boolean {
  return ch >= 'a' && ch <= 'z';
}

/** Mirrors `RelationChar` = lowercase letters | digits | "-" | ".". */
function isRelationChar(ch: string): boolean {
  return isLowerAlpha(ch) || isDigit(ch) || ch === '-' || ch === '.';
}

/** Mirrors `MimeChar` = letters | digits | "-" | "+" | ".". */
function isMimeChar(ch: string): boolean {
  return isAlpha(ch) || isDigit(ch) || ch === '-' || ch === '+' || ch === '.';
}

/**
 * Split into whole Unicode code points — the same "characters" the type-level
 * `${infer Head}${infer Tail}` inference consumes one at a time.
 */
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

/**
 * First needle from `needles` that occurs anywhere in `s`, in needle order —
 * mirrors `ContainedChars<S, A | B>` whose result is the first matching member
 * of the needle union. Null when none occur.
 */
function firstContained(s: string, needles: string[]): string | null {
  for (const needle of needles) {
    if (s.includes(needle)) return needle;
  }
  return null;
}

// ── shared constants ────────────────────────────────────────────────────────

const AS_VALUES = new Set([
  'audio', 'document', 'embed', 'fetch', 'font', 'image',
  'object', 'script', 'style', 'track', 'video', 'worker',
]);

const AS_VALUE_LIST =
  'audio, document, embed, fetch, font, image, object, script, style, track, video, worker';

const KNOWN_PARAM_LIST =
  'rel, as, crossorigin, fetchpriority, type, title, media, hreflang, imagesrcset, imagesizes, integrity or nopush';

/** Canonical lowercase names → themselves. Mirrors `KnownParam`. */
const KNOWN_PARAMS = new Set([
  'rel', 'as', 'crossorigin', 'fetchpriority', 'type',
  'title', 'media', 'hreflang', 'imagesrcset', 'imagesizes',
  'integrity', 'nopush',
]);

/** Freeform pass-through parameters — any value accepted. */
const FREEFORM_PARAMS = new Set([
  'title', 'media', 'hreflang', 'imagesrcset', 'imagesizes', 'integrity', 'nopush',
]);

type ParamOk = { kind: 'ok'; key: string };
type ParamErr = { kind: 'err'; code: string; msg: string };
type ParamResult = ParamOk | ParamErr;

/** Part before the first "=", or the whole string. Mirrors `RawKeyOf<P>`. */
function rawKeyOf(p: string): string {
  const eq = p.indexOf('=');
  return eq === -1 ? p : p.slice(0, eq);
}

// ── relation-type validation ────────────────────────────────────────────────

/** Mirrors `CheckRelToken<Tok>`. */
function checkRelToken(tok: string): ParamResult {
  if (tok === '') return { kind: 'err', code: 'empty-relation', msg: 'relation type must not be empty' };
  const bad = firstDisallowed(tok, isRelationChar);
  if (bad === null) return { kind: 'ok', key: 'rel' };
  return {
    kind: 'err',
    code: 'invalid-relation-character',
    msg: `invalid character "${bad}" in relation type "${tok}" — relation types are lowercase letters, digits, "-" and "."`,
  };
}

/** Mirrors `CheckRel<V>`: quoted values hold space-separated relation types. */
function checkRel(v: string): ParamResult {
  if (v.length >= 2 && v.startsWith('"') && v.endsWith('"')) {
    const inner = v.slice(1, -1);
    for (const tok of inner.split(' ')) {
      const res = checkRelToken(tok);
      if (res.kind === 'err') return res;
    }
    return { kind: 'ok', key: 'rel' };
  }
  return checkRelToken(v);
}

// ── media-type validation ───────────────────────────────────────────────────

/** Mirrors `CheckType<V>`. */
function checkType(v: string): ParamResult {
  const bad: ParamResult = {
    kind: 'err',
    code: 'invalid-mime-type',
    msg: `type must be a MIME type like "text/css" — got "${v}"`,
  };
  const slash = v.indexOf('/');
  if (slash === -1) return bad;
  const type = v.slice(0, slash);
  const sub = v.slice(slash + 1);
  if (type === '' || sub === '') return bad;
  if (sub.includes('/')) return bad;
  if (firstDisallowed(type, isMimeChar) !== null) return bad;
  if (firstDisallowed(sub, isMimeChar) !== null) return bad;
  return { kind: 'ok', key: 'type' };
}

// ── single parameter ─────────────────────────────────────────────────────────

/** Mirrors `UnknownParam<P>`. */
function unknownParam(p: string): ParamErr {
  const rawKey = rawKeyOf(p);
  const canonical = KNOWN_PARAMS.has(rawKey.toLowerCase()) ? rawKey.toLowerCase() : null;
  if (canonical === null) {
    return {
      kind: 'err',
      code: 'unknown-parameter',
      msg: `unknown parameter "${p}" — expected ${KNOWN_PARAM_LIST}`,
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
    msg: `parameter names use canonical casing — write "${canonical}", not "${rawKey}"`,
  };
}

/** Mirrors `CheckParam<P>`: `p` has its leading separator space stripped. */
function checkParam(p: string): ParamResult {
  if (p === 'crossorigin') return { kind: 'ok', key: 'crossorigin' };
  if (p === 'nopush') return { kind: 'ok', key: 'nopush' };

  if (p.startsWith('rel=')) return checkRel(p.slice('rel='.length));

  if (p.startsWith('as=')) {
    const v = p.slice('as='.length);
    if (AS_VALUES.has(v)) return { kind: 'ok', key: 'as' };
    return { kind: 'err', code: 'invalid-as', msg: `as must be one of ${AS_VALUE_LIST} — got "${v}"` };
  }

  if (p.startsWith('crossorigin=')) {
    const v = p.slice('crossorigin='.length);
    if (v === 'anonymous' || v === 'use-credentials') return { kind: 'ok', key: 'crossorigin' };
    return {
      kind: 'err',
      code: 'invalid-crossorigin',
      msg: `crossorigin must be "anonymous" or "use-credentials" — got "${v}"`,
    };
  }

  if (p.startsWith('fetchpriority=')) {
    const v = p.slice('fetchpriority='.length);
    if (v === 'high' || v === 'low' || v === 'auto') return { kind: 'ok', key: 'fetchpriority' };
    return {
      kind: 'err',
      code: 'invalid-fetchpriority',
      msg: `fetchpriority must be "high", "low" or "auto" — got "${v}"`,
    };
  }

  if (p.startsWith('type=')) return checkType(p.slice('type='.length));

  // Freeform pass-through: `name=<anything>` accepted for the known freeform set.
  const eq = p.indexOf('=');
  if (eq !== -1) {
    const key = p.slice(0, eq);
    if (FREEFORM_PARAMS.has(key)) return { kind: 'ok', key };
  }

  return unknownParam(p);
}

/** Mirrors `PieceResult<Piece>`. `piece` still carries any leading space. */
function pieceResult(piece: string): ParamResult {
  if (piece.startsWith(' ')) {
    const p = piece.slice(1);
    if (p === '') return { kind: 'err', code: 'empty-piece', msg: 'empty parameter — remove the stray ";"' };
    if (p.startsWith(' ')) {
      return {
        kind: 'err',
        code: 'extra-whitespace',
        msg: `parameters are separated by exactly "; " (one space) — extra whitespace before "${p}"`,
      };
    }
    return checkParam(p);
  }
  if (piece === '') return { kind: 'err', code: 'empty-piece', msg: 'empty parameter — remove the doubled ";"' };
  return {
    kind: 'err',
    code: 'bad-separator',
    msg: `parameters are separated by "; " (semicolon + space) — found ";${piece}"`,
  };
}

// ── cross-parameter requirements ────────────────────────────────────────────

/** True when a rel value contains the space-delimited relation `preload`. */
function hasPreload(v: string): boolean {
  const inner = v.length >= 2 && v.startsWith('"') && v.endsWith('"') ? v.slice(1, -1) : v;
  return ` ${inner} `.includes(' preload ');
}

/**
 * Mirrors `LinkCross<Norm>`: rel is required, and a rel that names `preload`
 * requires an `as`. `norm` holds the accepted parameters with the leading
 * separator space stripped.
 */
function linkCross(norm: string[]): Issue | null {
  const relPiece = norm.find((p) => p.startsWith('rel='));
  if (relPiece === undefined) {
    return { code: 'missing-rel', message: 'link-value requires a "rel" parameter' };
  }
  const relValue = relPiece.slice('rel='.length);
  if (hasPreload(relValue)) {
    const hasAs = norm.some((p) => p.startsWith('as='));
    if (!hasAs) {
      return {
        code: 'preload-requires-as',
        message:
          '"rel=preload" requires an "as" parameter (the browser needs the destination to prioritize the fetch)',
      };
    }
  }
  return null;
}

// ── single link-value ────────────────────────────────────────────────────────

/** Mirrors `CheckParamsSection<AfterUri>`. */
function checkParamsSection(afterUri: string): Issue | null {
  // SplitSemi<AfterUri>: split on every ";".
  const pieces = afterUri.split(';');
  const boundary = pieces[0] as string;
  const params = pieces.slice(1);

  if (boundary !== '') {
    return {
      code: 'unexpected-text-after-uri',
      message: `link-value has unexpected text "${boundary}" between ">" and the first parameter`,
    };
  }

  const norm: string[] = [];
  const seen = new Set<string>();
  for (const piece of params) {
    const res = pieceResult(piece);
    if (res.kind === 'err') return { code: res.code, message: res.msg };
    if (seen.has(res.key)) {
      return { code: 'duplicate-parameter', message: `duplicate parameter "${res.key}"` };
    }
    seen.add(res.key);
    norm.push(piece.startsWith(' ') ? piece.slice(1) : piece);
  }

  return linkCross(norm);
}

/** Mirrors `CheckLinkValue<LV>`: null when ok, else the issue. */
function checkLinkValue(lv: string): Issue | null {
  if (!lv.startsWith('<')) {
    return { code: 'missing-bracket', message: `link-value must start with "<" — got "${lv}"` };
  }
  const rest = lv.slice(1);
  const gt = rest.indexOf('>');
  if (gt === -1) return { code: 'missing-closing-bracket', message: 'missing ">" after the URI' };
  const uri = rest.slice(0, gt);
  const afterUri = rest.slice(gt + 1);

  if (uri === '') {
    return { code: 'empty-uri', message: 'the URI between "<" and ">" must not be empty' };
  }
  const bad = firstContained(uri, [' ', '<']);
  if (bad !== null) {
    return {
      code: 'invalid-uri-character',
      message: `invalid character "${bad}" in the URI "${uri}" — a link target must not contain spaces or angle brackets`,
    };
  }

  return checkParamsSection(afterUri);
}

// ── public API ───────────────────────────────────────────────────────────────

/**
 * Runtime equivalent of `LinkIssue<S>` — validates a Link header value and
 * returns the first problem found (or `{ ok: true }`).
 */
export function validateLink(value: string): ValidationResult {
  if (hasCtl(value)) return fail('control-character', CTL_MESSAGE);
  if (value === '') return fail('empty-value', 'Link must contain at least one link-value');

  // SplitCommaSpace<S>: link-values separated by exactly ", ".
  const linkValues = value.split(', ');
  for (const lv of linkValues) {
    const issue = checkLinkValue(lv);
    if (issue !== null) return fail(issue.code, issue.message);
  }
  return ok;
}
