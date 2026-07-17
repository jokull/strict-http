/**
 * Runtime mirror of the type-level validator in ./cache-control.ts.
 *
 * Every rule, every message and the first-issue-wins ordering matches the
 * compile-time behavior of `CacheControlIssue<S>` exactly. Dependency-free,
 * ES2022. Used for both Cache-Control and CDN-Cache-Control.
 */

import { CTL_MESSAGE, hasCtl } from './ctl.runtime.js';
import { fail, ok, type ValidationResult } from '../result.js';

/** A rule violation: a stable code paired with its parity-locked message. */
type Issue = { code: string; message: string };

// ── character primitives ────────────────────────────────────────────────────

function isDigit(ch: string): boolean {
  return ch >= '0' && ch <= '9';
}

/** Non-empty and all ASCII digits. Mirrors internal.ts `IsAllDigits<S>`. */
function isAllDigits(s: string): boolean {
  if (s.length === 0) return false;
  for (let i = 0; i < s.length; i++) {
    if (!isDigit(s[i] as string)) return false;
  }
  return true;
}

// ── directives ──────────────────────────────────────────────────────────────

/** Boolean (valueless) directives, canonical lowercase. Mirrors `FlagDirective`. */
const FLAG_DIRECTIVES = new Set([
  'public',
  'private',
  'no-cache',
  'no-store',
  'no-transform',
  'must-revalidate',
  'proxy-revalidate',
  'must-understand',
  'immutable',
]);

/** Valued directives, canonical lowercase. Mirrors `ValuedDirective`. */
const VALUED_DIRECTIVES = ['max-age', 's-maxage', 'stale-while-revalidate', 'stale-if-error'];

/** Every canonical directive name (lowercase). */
const ALL_DIRECTIVES = new Set([...FLAG_DIRECTIVES, ...VALUED_DIRECTIVES]);

type DirOk = { kind: 'ok'; key: string };
type DirErr = { kind: 'err'; code: string; msg: string };
type DirResult = DirOk | DirErr;

/** Part before the first "=", or the whole string. Mirrors `RawKeyOf<D>`. */
function rawKeyOf(d: string): string {
  const eq = d.indexOf('=');
  return eq === -1 ? d : d.slice(0, eq);
}

/** Mirrors `UnknownDirective<D>`. */
function unknownDirective(d: string): DirErr {
  const rawKey = rawKeyOf(d);
  const lower = rawKey.toLowerCase();
  const canonical = ALL_DIRECTIVES.has(lower) ? lower : undefined;
  if (canonical === undefined) {
    return {
      kind: 'err',
      code: 'unknown-directive',
      msg: `unknown directive "${d}" — expected one of: public, private, no-cache, no-store, no-transform, must-revalidate, proxy-revalidate, must-understand, immutable, max-age, s-maxage, stale-while-revalidate, stale-if-error`,
    };
  }
  if (canonical === rawKey) {
    if (FLAG_DIRECTIVES.has(canonical)) {
      return {
        kind: 'err',
        code: 'flag-takes-no-value',
        msg: `"${canonical}" is a flag directive and takes no value — write just "${canonical}"`,
      };
    }
    return {
      kind: 'err',
      code: 'requires-value',
      msg: `"${canonical}" requires a value — write "${canonical}=…"`,
    };
  }
  return {
    kind: 'err',
    code: 'canonical-casing',
    msg: `directive names use canonical (lowercase) casing — write "${canonical}", not "${rawKey}"`,
  };
}

/** A bare directive (no leading space, non-empty). Mirrors `CheckDirective<D>`. */
function checkDirective(d: string): DirResult {
  if (FLAG_DIRECTIVES.has(d)) return { kind: 'ok', key: d };
  for (const key of VALUED_DIRECTIVES) {
    const prefix = `${key}=`;
    if (d.startsWith(prefix)) {
      const n = d.slice(prefix.length);
      if (isAllDigits(n)) return { kind: 'ok', key };
      return {
        kind: 'err',
        code: 'invalid-delta-seconds',
        msg: `${key} must be a non-negative integer number of seconds — got "${n}"`,
      };
    }
  }
  return unknownDirective(d);
}

/** Mirrors `HeadResult<Head>`. */
function headResult(head: string): DirResult {
  if (head === '') {
    return { kind: 'err', code: 'empty-piece', msg: 'empty directive — remove the leading ","' };
  }
  if (head.startsWith(' ')) {
    return {
      kind: 'err',
      code: 'leading-whitespace',
      msg: `unexpected leading whitespace in "${head}"`,
    };
  }
  return checkDirective(head);
}

/** Mirrors `TailPieceResult<Piece>`. `piece` still carries any leading space. */
function tailPieceResult(piece: string): DirResult {
  if (piece.startsWith(' ')) {
    const d = piece.slice(1);
    if (d === '') {
      return { kind: 'err', code: 'empty-piece', msg: 'empty directive — remove the stray ","' };
    }
    if (d.startsWith(' ')) {
      return {
        kind: 'err',
        code: 'extra-whitespace',
        msg: `directives are separated by exactly ", " (one space) — extra whitespace before "${d}"`,
      };
    }
    return checkDirective(d);
  }
  if (piece === '') {
    return { kind: 'err', code: 'empty-piece', msg: 'empty directive — remove the doubled ","' };
  }
  return {
    kind: 'err',
    code: 'bad-separator',
    msg: `directives are separated by ", " (comma + space) — found ",${piece}"`,
  };
}

/** Mirrors `CrossChecks<Keys>`. `seen` holds every present canonical key. */
function crossChecks(seen: Set<string>): Issue | null {
  // Rule 1: no-store forbids caching, so it contradicts any of these — first wins.
  if (seen.has('no-store')) {
    const others = [
      'max-age',
      's-maxage',
      'public',
      'private',
      'immutable',
      'no-cache',
      'must-revalidate',
      'stale-while-revalidate',
      'stale-if-error',
    ];
    for (const o of others) {
      if (seen.has(o)) {
        return {
          code: 'no-store-contradiction',
          message: `"no-store" contradicts "${o}" — no-store forbids caching entirely`,
        };
      }
    }
  }
  // Rule 2
  if (seen.has('public') && seen.has('private')) {
    return {
      code: 'public-private-conflict',
      message: '"public" and "private" are mutually exclusive',
    };
  }
  // Rule 3
  if (seen.has('no-cache') && seen.has('immutable')) {
    return {
      code: 'no-cache-immutable-conflict',
      message: '"no-cache" contradicts "immutable" — no-cache forces revalidation on every use',
    };
  }
  // Rule 4
  if (seen.has('private') && seen.has('s-maxage')) {
    return {
      code: 'private-s-maxage-conflict',
      message: '"s-maxage" has no effect with "private" — s-maxage only applies to shared caches',
    };
  }
  return null;
}

// ── public API ──────────────────────────────────────────────────────────────

/**
 * Runtime equivalent of `CacheControlIssue<S>` — validates a Cache-Control (or
 * CDN-Cache-Control) header value and returns the first problem found (or
 * `{ valid: true }`).
 */
export function validateCacheControl(value: string): ValidationResult {
  if (hasCtl(value)) return fail('control-character', CTL_MESSAGE);
  if (value === '') {
    return fail('empty-value', 'Cache-Control must contain at least one directive');
  }

  // SplitComma<S>: split on every ",".
  const pieces = value.split(',');
  const head = pieces[0] as string;
  const tail = pieces.slice(1);

  const headRes = headResult(head);
  if (headRes.kind === 'err') return fail(headRes.code, headRes.msg);

  const seen = new Set<string>([headRes.key]);
  for (const piece of tail) {
    const res = tailPieceResult(piece);
    if (res.kind === 'err') return fail(res.code, res.msg);
    if (seen.has(res.key)) return fail('duplicate-directive', `duplicate directive "${res.key}"`);
    seen.add(res.key);
  }

  const crossIssue = crossChecks(seen);
  if (crossIssue !== null) return fail(crossIssue.code, crossIssue.message);

  return ok;
}
