/**
 * Runtime mirror of the type-level validator in ./vary.ts.
 *
 * Every rule, every message and the first-issue-wins ordering matches the
 * compile-time behavior of `VaryIssue<S>` exactly. Dependency-free, ES2022.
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

/** First code point of `s` failing `allowed` (leftmost); null when clean. */
function firstDisallowed(s: string, allowed: (ch: string) => boolean): string | null {
  for (const ch of Array.from(s)) {
    if (!allowed(ch)) return ch;
  }
  return null;
}

// ── per-name checks ─────────────────────────────────────────────────────────

type NameOk = { kind: 'ok'; name: string };
type NameErr = { kind: 'err'; code: string; msg: string };
type NameResult = NameOk | NameErr;

/** A bare header name (no leading space, non-empty). Mirrors `CheckName<D>`. */
function checkName(d: string): NameResult {
  const bad = firstDisallowed(d, isTokenChar);
  if (bad === null) return { kind: 'ok', name: d };
  return {
    kind: 'err',
    code: 'invalid-header-name-character',
    msg: `invalid character "${bad}" in header name "${d}" — names are RFC 9110 tokens (letters, digits and ! # $ % & ' * + - . ^ _ \` | ~)`,
  };
}

/** Mirrors `HeadResult<Head>`. */
function headResult(head: string): NameResult {
  if (head === '') {
    return { kind: 'err', code: 'empty-piece', msg: 'empty header name — remove the leading ","' };
  }
  if (head.startsWith(' ')) {
    return {
      kind: 'err',
      code: 'extra-whitespace',
      msg: `unexpected leading whitespace in "${head}"`,
    };
  }
  return checkName(head);
}

/** Mirrors `TailPieceResult<Piece>`. `piece` still carries any leading space. */
function tailPieceResult(piece: string): NameResult {
  if (piece.startsWith(' ')) {
    const d = piece.slice(1);
    if (d === '') {
      return { kind: 'err', code: 'empty-piece', msg: 'empty header name — remove the stray ","' };
    }
    if (d.startsWith(' ')) {
      return {
        kind: 'err',
        code: 'extra-whitespace',
        msg: `header names are separated by exactly ", " (one space) — extra whitespace before "${d}"`,
      };
    }
    return checkName(d);
  }
  if (piece === '') {
    return { kind: 'err', code: 'empty-piece', msg: 'empty header name — remove the doubled ","' };
  }
  return {
    kind: 'err',
    code: 'bad-separator',
    msg: `header names are separated by ", " (comma + space) — found ",${piece}"`,
  };
}

// ── public API ──────────────────────────────────────────────────────────────

/**
 * Runtime equivalent of `VaryIssue<S>` — validates a Vary header value and
 * returns the first problem found (or `{ ok: true }`).
 */
export function validateVary(value: string): ValidationResult {
  if (hasCtl(value)) return fail('control-character', CTL_MESSAGE);
  if (value === '') return fail('empty-value', 'Vary must list header names or be "*"');
  if (value === '*') return ok;
  if (value.includes('*')) return fail('wildcard-not-alone', '"*" must be the only member of Vary');

  // SplitComma<S>: split on every ",".
  const pieces = value.split(',');
  const head = pieces[0] as string;
  const tail = pieces.slice(1);

  const headRes = headResult(head);
  if (headRes.kind === 'err') return fail(headRes.code, headRes.msg);

  const seen = new Set<string>([headRes.name.toLowerCase()]);
  for (const piece of tail) {
    const res = tailPieceResult(piece);
    if (res.kind === 'err') return fail(res.code, res.msg);
    const key = res.name.toLowerCase();
    if (seen.has(key)) {
      return fail('duplicate-header-name', `duplicate header name "${res.name}" in Vary`);
    }
    seen.add(key);
  }

  return ok;
}
