/**
 * Runtime mirror of the type-level validator in ./permissions-policy.ts.
 *
 * Every rule, every message and the first-issue-wins ordering matches the
 * compile-time behavior of `PermissionsPolicyIssue<S>` exactly. Dependency-free,
 * ES2022.
 */

import { CTL_MESSAGE, hasCtl } from './ctl.runtime.js';
import { fail, ok, type ValidationResult } from '../result.js';

/** A rule violation: a stable code paired with its parity-locked message. */
type Issue = { code: string; message: string };

// ── low-level helpers ────────────────────────────────────────────────────────

/** Split into the same code points TS template inference sees. */
function splitChars(s: string): string[] {
  return Array.from(s);
}

function isLetter(ch: string): boolean {
  return (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z');
}

function isDigit(ch: string): boolean {
  return ch >= '0' && ch <= '9';
}

type ItemResult = { kind: 'ok'; key: string } | { kind: 'err'; code: string; msg: string };

// ── feature name ─────────────────────────────────────────────────────────────

/** Mirrors `CheckFeature<F>`: null when ok, else the issue. */
function checkFeature(f: string): Issue | null {
  if (f === '') return { code: 'empty-feature', message: 'feature name must not be empty' };
  for (const ch of splitChars(f)) {
    if (!(isLetter(ch) || isDigit(ch) || ch === '-')) {
      return {
        code: 'invalid-feature-character',
        message: `invalid character "${ch}" in feature name "${f}" — features are lowercase letters, digits and "-"`,
      };
    }
  }
  if (f.toLowerCase() !== f) {
    return {
      code: 'feature-casing',
      message: `feature names are lowercase — write "${f.toLowerCase()}", not "${f}"`,
    };
  }
  return null;
}

// ── allowlist items ──────────────────────────────────────────────────────────

/** Mirrors `CheckOrigin<Q>` — `q` is the inside of a `"…"` token. */
function checkOrigin(q: string): Issue | null {
  if (!q.startsWith('http')) {
    return {
      code: 'invalid-origin',
      message: `origin "${q}" must be an absolute http(s) origin — write e.g. "https://example.com"`,
    };
  }
  if (!q.includes('://')) {
    return {
      code: 'invalid-origin',
      message: `origin "${q}" must include a scheme — write e.g. "https://example.com"`,
    };
  }
  if (q.includes(' ')) {
    return { code: 'invalid-origin', message: `origin "${q}" must not contain spaces` };
  }
  return null;
}

/** Mirrors `CheckItem<Item, Feature>` — null when acceptable, else the issue. */
function checkItem(item: string, feature: string): Issue | null {
  if (item === '') {
    return { code: 'extra-whitespace', message: `extra whitespace in allowlist of "${feature}"` };
  }
  if (item === 'self' || item === 'src') return null;
  if (item.length >= 2 && item.startsWith("'") && item.endsWith("'")) {
    const k = item.slice(1, -1);
    return {
      code: 'quoted-keyword',
      message: `Permissions-Policy uses unquoted keywords — write ${k}, not '${k}' (the opposite of CSP)`,
    };
  }
  if (item.length >= 2 && item.startsWith('"') && item.endsWith('"')) {
    const q = item.slice(1, -1);
    if (q === 'self' || q === 'src') {
      return {
        code: 'double-quoted-keyword',
        message: `${q} is a keyword — write it unquoted; only origins take double quotes`,
      };
    }
    return checkOrigin(q);
  }
  if (item.includes('://')) {
    return {
      code: 'unquoted-origin',
      message: `origins must be double-quoted — write "\"${item}\"", not "${item}"`,
    };
  }
  if (item.includes("'")) {
    return {
      code: 'stray-quote',
      message: `stray "'" in "${item}" — Permissions-Policy keywords are unquoted (self, src)`,
    };
  }
  return {
    code: 'invalid-allowlist-item',
    message: `invalid allowlist item "${item}" in "${feature}" — expected self, src or a double-quoted origin`,
  };
}

/** Mirrors `IterItems<Items, Feature>`. */
function checkList(items: string[], feature: string): Issue | null {
  for (const it of items) {
    const r = checkItem(it, feature);
    if (r !== null) return r;
  }
  return null;
}

/** Mirrors `CheckAllowlist<Allow, Feature>`: null when ok, else the issue. */
function checkAllowlist(allow: string, feature: string): Issue | null {
  if (allow === '*') return null;
  if (allow === '()') return null;
  if (allow.length >= 2 && allow.startsWith('(') && allow.endsWith(')')) {
    const inner = allow.slice(1, -1);
    return checkList(inner.split(' '), feature);
  }
  if (allow.startsWith('(')) {
    return {
      code: 'unterminated-allowlist',
      message: `unterminated allowlist "${allow}" — add the closing ")"`,
    };
  }
  return {
    code: 'bare-allowlist',
    message: `allowlists are parenthesized — write "${feature}=(${allow})"`,
  };
}

// ── entry ────────────────────────────────────────────────────────────────────

/** Mirrors `CheckEntry<D>` — splits feature from allowlist at the first "=". */
function checkEntry(d: string): ItemResult {
  const eq = d.indexOf('=');
  if (eq === -1) {
    return { kind: 'err', code: 'missing-equals', msg: `entry must be "feature=allowlist" — got "${d}"` };
  }
  const feature = d.slice(0, eq);
  const allow = d.slice(eq + 1);

  const fr = checkFeature(feature);
  if (fr !== null) return { kind: 'err', code: fr.code, msg: fr.message };

  const ar = checkAllowlist(allow, feature);
  if (ar !== null) return { kind: 'err', code: ar.code, msg: ar.message };

  return { kind: 'ok', key: feature };
}

// ── separator taxonomy ──────────────────────────────────────────────────────

/** Mirrors `HeadResult<Head>`. */
function headResult(head: string): ItemResult {
  if (head === '') return { kind: 'err', code: 'empty-piece', msg: 'empty entry — remove the leading ","' };
  if (head.startsWith(' ')) {
    return { kind: 'err', code: 'extra-whitespace', msg: `unexpected leading whitespace in "${head}"` };
  }
  return checkEntry(head);
}

/** Mirrors `TailPieceResult<Piece>`. `piece` still carries any leading space. */
function tailPieceResult(piece: string): ItemResult {
  if (piece.startsWith(' ')) {
    const d = piece.slice(1);
    if (d === '') return { kind: 'err', code: 'empty-piece', msg: 'empty entry — remove the stray ","' };
    if (d.startsWith(' ')) {
      return {
        kind: 'err',
        code: 'extra-whitespace',
        msg: `entries are separated by exactly ", " (one space) — extra whitespace before "${d}"`,
      };
    }
    return checkEntry(d);
  }
  if (piece === '') return { kind: 'err', code: 'empty-piece', msg: 'empty entry — remove the doubled ","' };
  return {
    kind: 'err',
    code: 'bad-separator',
    msg: `entries are separated by ", " (comma + space) — found ",${piece}"`,
  };
}

// ── public API ──────────────────────────────────────────────────────────────

/**
 * Runtime equivalent of `PermissionsPolicyIssue<S>` — validates a
 * Permissions-Policy header value and returns the first problem found (or
 * `{ ok: true }`).
 */
export function validatePermissionsPolicy(value: string): ValidationResult {
  if (hasCtl(value)) return fail('control-character', CTL_MESSAGE);
  if (value === '') return fail('empty-value', 'Permissions-Policy must contain at least one entry');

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
    if (seen.has(res.key)) return fail('duplicate-feature', `duplicate feature "${res.key}"`);
    seen.add(res.key);
  }

  return ok;
}
