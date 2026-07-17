/**
 * Runtime mirror of the type-level validator in ./permissions-policy.ts.
 *
 * Every rule, every message and the first-issue-wins ordering matches the
 * compile-time behavior of `PermissionsPolicyIssue<S>` exactly. Dependency-free,
 * ES2022.
 */

import { CTL_MESSAGE, hasCtl } from './ctl.runtime.js';
import type { ValidationResult } from './set-cookie.runtime.js';

const ok: ValidationResult = { valid: true };
const fail = (issue: string): ValidationResult => ({ valid: false, issue });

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

type ItemResult = { kind: 'ok'; key: string } | { kind: 'err'; msg: string };

// ── feature name ─────────────────────────────────────────────────────────────

/** Mirrors `CheckFeature<F>`: null when ok, else the message. */
function checkFeature(f: string): string | null {
  if (f === '') return 'feature name must not be empty';
  for (const ch of splitChars(f)) {
    if (!(isLetter(ch) || isDigit(ch) || ch === '-')) {
      return `invalid character "${ch}" in feature name "${f}" — features are lowercase letters, digits and "-"`;
    }
  }
  if (f.toLowerCase() !== f) {
    return `feature names are lowercase — write "${f.toLowerCase()}", not "${f}"`;
  }
  return null;
}

// ── allowlist items ──────────────────────────────────────────────────────────

/** Mirrors `CheckOrigin<Q>` — `q` is the inside of a `"…"` token. */
function checkOrigin(q: string): string | null {
  if (!q.startsWith('http')) {
    return `origin "${q}" must be an absolute http(s) origin — write e.g. "https://example.com"`;
  }
  if (!q.includes('://')) {
    return `origin "${q}" must include a scheme — write e.g. "https://example.com"`;
  }
  if (q.includes(' ')) return `origin "${q}" must not contain spaces`;
  return null;
}

/** Mirrors `CheckItem<Item, Feature>` — null when acceptable, else the message. */
function checkItem(item: string, feature: string): string | null {
  if (item === '') return `extra whitespace in allowlist of "${feature}"`;
  if (item === 'self' || item === 'src') return null;
  if (item.length >= 2 && item.startsWith("'") && item.endsWith("'")) {
    const k = item.slice(1, -1);
    return `Permissions-Policy uses unquoted keywords — write ${k}, not '${k}' (the opposite of CSP)`;
  }
  if (item.length >= 2 && item.startsWith('"') && item.endsWith('"')) {
    const q = item.slice(1, -1);
    if (q === 'self' || q === 'src') {
      return `${q} is a keyword — write it unquoted; only origins take double quotes`;
    }
    return checkOrigin(q);
  }
  if (item.includes('://')) {
    return `origins must be double-quoted — write "\"${item}\"", not "${item}"`;
  }
  if (item.includes("'")) {
    return `stray "'" in "${item}" — Permissions-Policy keywords are unquoted (self, src)`;
  }
  return `invalid allowlist item "${item}" in "${feature}" — expected self, src or a double-quoted origin`;
}

/** Mirrors `IterItems<Items, Feature>`. */
function checkList(items: string[], feature: string): string | null {
  for (const it of items) {
    const r = checkItem(it, feature);
    if (r !== null) return r;
  }
  return null;
}

/** Mirrors `CheckAllowlist<Allow, Feature>`: null when ok, else the message. */
function checkAllowlist(allow: string, feature: string): string | null {
  if (allow === '*') return null;
  if (allow === '()') return null;
  if (allow.length >= 2 && allow.startsWith('(') && allow.endsWith(')')) {
    const inner = allow.slice(1, -1);
    return checkList(inner.split(' '), feature);
  }
  if (allow.startsWith('(')) {
    return `unterminated allowlist "${allow}" — add the closing ")"`;
  }
  return `allowlists are parenthesized — write "${feature}=(${allow})"`;
}

// ── entry ────────────────────────────────────────────────────────────────────

/** Mirrors `CheckEntry<D>` — splits feature from allowlist at the first "=". */
function checkEntry(d: string): ItemResult {
  const eq = d.indexOf('=');
  if (eq === -1) {
    return { kind: 'err', msg: `entry must be "feature=allowlist" — got "${d}"` };
  }
  const feature = d.slice(0, eq);
  const allow = d.slice(eq + 1);

  const fr = checkFeature(feature);
  if (fr !== null) return { kind: 'err', msg: fr };

  const ar = checkAllowlist(allow, feature);
  if (ar !== null) return { kind: 'err', msg: ar };

  return { kind: 'ok', key: feature };
}

// ── separator taxonomy ──────────────────────────────────────────────────────

/** Mirrors `HeadResult<Head>`. */
function headResult(head: string): ItemResult {
  if (head === '') return { kind: 'err', msg: 'empty entry — remove the leading ","' };
  if (head.startsWith(' ')) {
    return { kind: 'err', msg: `unexpected leading whitespace in "${head}"` };
  }
  return checkEntry(head);
}

/** Mirrors `TailPieceResult<Piece>`. `piece` still carries any leading space. */
function tailPieceResult(piece: string): ItemResult {
  if (piece.startsWith(' ')) {
    const d = piece.slice(1);
    if (d === '') return { kind: 'err', msg: 'empty entry — remove the stray ","' };
    if (d.startsWith(' ')) {
      return {
        kind: 'err',
        msg: `entries are separated by exactly ", " (one space) — extra whitespace before "${d}"`,
      };
    }
    return checkEntry(d);
  }
  if (piece === '') return { kind: 'err', msg: 'empty entry — remove the doubled ","' };
  return {
    kind: 'err',
    msg: `entries are separated by ", " (comma + space) — found ",${piece}"`,
  };
}

// ── public API ──────────────────────────────────────────────────────────────

/**
 * Runtime equivalent of `PermissionsPolicyIssue<S>` — validates a
 * Permissions-Policy header value and returns the first problem found (or
 * `{ valid: true }`).
 */
export function validatePermissionsPolicy(value: string): ValidationResult {
  if (hasCtl(value)) return fail(CTL_MESSAGE);
  if (value === '') return fail('Permissions-Policy must contain at least one entry');

  // SplitComma<S>: split on every ",".
  const pieces = value.split(',');
  const head = pieces[0] as string;
  const tail = pieces.slice(1);

  const headRes = headResult(head);
  if (headRes.kind === 'err') return fail(headRes.msg);

  const seen = new Set<string>([headRes.key]);
  for (const piece of tail) {
    const res = tailPieceResult(piece);
    if (res.kind === 'err') return fail(res.msg);
    if (seen.has(res.key)) return fail(`duplicate feature "${res.key}"`);
    seen.add(res.key);
  }

  return ok;
}
