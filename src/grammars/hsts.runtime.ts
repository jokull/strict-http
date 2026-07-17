/**
 * Runtime mirror of the type-level validator in ./hsts.ts.
 *
 * Every rule, every message and the first-issue-wins ordering matches the
 * compile-time behavior of `HstsIssue<S>` exactly. Dependency-free, ES2022,
 * no BigInt/Number — the max-age comparison is lexicographic on the digit
 * string, so it stays exact for values beyond Number.MAX_SAFE_INTEGER.
 */
import { CTL_MESSAGE, hasCtl } from './ctl.runtime.js';
import { fail, ok, type ValidationResult } from '../result.js';

// ── character primitives ────────────────────────────────────────────────────

/** Non-empty and all ASCII digits. Mirrors internal.ts `IsAllDigits<S>`. */
function isAllDigits(s: string): boolean {
  if (s.length === 0) return false;
  for (let i = 0; i < s.length; i++) {
    const ch = s[i] as string;
    if (ch < '0' || ch > '9') return false;
  }
  return true;
}

/** N >= 31536000 on a non-empty ASCII digit string. Mirrors `GteYear<N>`. */
function gteYear(n: string): boolean {
  if (n.length > 8) return true;
  if (n.length < 8) return false;
  // Equal-length digit strings compare lexicographically = numerically.
  return n >= '31536000';
}

// ── per-directive checks ────────────────────────────────────────────────────

const CANONICAL: Record<string, string> = {
  'max-age': 'max-age',
  includesubdomains: 'includeSubDomains',
  preload: 'preload',
};

const BOOLEAN_FLAGS = new Set(['includeSubDomains', 'preload']);

/** Part before the first "=", or the whole string. Mirrors `RawKeyOf<A>`. */
function rawKeyOf(a: string): string {
  const eq = a.indexOf('=');
  return eq === -1 ? a : a.slice(0, eq);
}

/** A carried defect: stable code plus the parity-locked message. */
type Issue = { code: string; msg: string };

type DirOk = { kind: 'ok'; key: string };
type DirErr = { kind: 'err'; code: string; msg: string };
type DirResult = DirOk | DirErr;

/** Mirrors `UnknownDirective<A>`. */
function unknownDirective(a: string): DirErr {
  const rawKey = rawKeyOf(a);
  const canonical = CANONICAL[rawKey.toLowerCase()];
  if (canonical === undefined) {
    return {
      kind: 'err',
      code: 'unknown-directive',
      msg: `unknown directive "${a}" — expected max-age, includeSubDomains or preload`,
    };
  }
  if (canonical === rawKey) {
    if (BOOLEAN_FLAGS.has(canonical)) {
      return {
        kind: 'err',
        code: 'flag-takes-no-value',
        msg: `"${canonical}" is a boolean flag and takes no value — write just "${canonical}"`,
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
    msg: `directive names use canonical casing — write "${canonical}", not "${rawKey}"`,
  };
}

/** A directive with its leading space already stripped. Mirrors `CheckDirective<A>`. */
function checkDirective(a: string): DirResult {
  if (a === 'includeSubDomains' || a === 'preload') {
    return { kind: 'ok', key: a };
  }
  if (a.startsWith('max-age=')) {
    const n = a.slice('max-age='.length);
    if (isAllDigits(n)) return { kind: 'ok', key: 'max-age' };
    return {
      kind: 'err',
      code: 'invalid-max-age',
      msg: `max-age must be a non-negative integer — got "${n}"`,
    };
  }
  return unknownDirective(a);
}

/** Mirrors `PieceResult<Piece, IsFirst>`. `piece` still carries any leading space. */
function pieceResult(piece: string, isFirst: boolean): DirResult {
  if (isFirst) {
    if (piece === '') {
      return { kind: 'err', code: 'empty-piece', msg: 'empty directive — remove the leading ";"' };
    }
    if (piece.startsWith(' ')) {
      const a = piece.slice(1);
      return {
        kind: 'err',
        code: 'extra-whitespace',
        msg: `directives are separated by exactly "; " (one space) — extra whitespace before "${a}"`,
      };
    }
    return checkDirective(piece);
  }
  if (piece.startsWith(' ')) {
    const a = piece.slice(1);
    if (a === '') {
      return { kind: 'err', code: 'empty-piece', msg: 'empty directive — remove the stray ";"' };
    }
    if (a.startsWith(' ')) {
      return {
        kind: 'err',
        code: 'extra-whitespace',
        msg: `directives are separated by exactly "; " (one space) — extra whitespace before "${a}"`,
      };
    }
    return checkDirective(a);
  }
  if (piece === '') {
    return { kind: 'err', code: 'empty-piece', msg: 'empty directive — remove the doubled ";"' };
  }
  return {
    kind: 'err',
    code: 'bad-separator',
    msg: `directives are separated by "; " (semicolon + space) — found ";${piece}"`,
  };
}

/** Mirrors `CheckDirectivePieces<Pieces>`: first error wins, then duplicates. */
function checkDirectivePieces(pieces: string[]): Issue | null {
  const seen = new Set<string>();
  for (let i = 0; i < pieces.length; i++) {
    const res = pieceResult(pieces[i] as string, i === 0);
    if (res.kind === 'err') return { code: res.code, msg: res.msg };
    if (seen.has(res.key)) {
      return { code: 'duplicate-directive', msg: `duplicate directive "${res.key}"` };
    }
    seen.add(res.key);
  }
  return null;
}

// ── cross-directive checks ──────────────────────────────────────────────────

/** Mirrors `CrossChecks<StripLeadingSpace<SplitSemi<S>>>`. */
function crossChecks(directives: string[]): Issue | null {
  const has = (v: string): boolean => directives.includes(v);
  const maxAge = directives.find((d) => d.startsWith('max-age='));

  if (maxAge === undefined) {
    return {
      code: 'missing-max-age',
      msg: 'Strict-Transport-Security requires a max-age directive',
    };
  }
  if (has('preload')) {
    if (!has('includeSubDomains')) {
      return {
        code: 'preload-requires-includesubdomains',
        msg: '"preload" requires "includeSubDomains" (hstspreload.org submission requirements)',
      };
    }
    const n = maxAge.slice('max-age='.length);
    if (!gteYear(n)) {
      return {
        code: 'preload-requires-year',
        msg: `"preload" requires max-age of at least 31536000 (one year) — got "${n}"`,
      };
    }
  }
  return null;
}

// ── public API ──────────────────────────────────────────────────────────────

/**
 * Runtime equivalent of `HstsIssue<S>` — validates a Strict-Transport-Security
 * header value and returns the first problem found (or `{ ok: true }`).
 */
export function validateHsts(value: string): ValidationResult {
  if (hasCtl(value)) return fail('control-character', CTL_MESSAGE);
  if (value === '') {
    return fail('empty-value', 'Strict-Transport-Security must contain max-age');
  }

  // SplitSemi<S>: split on every ";".
  const pieces = value.split(';');

  const pieceIssue = checkDirectivePieces(pieces);
  if (pieceIssue !== null) return fail(pieceIssue.code, pieceIssue.msg);

  // StripLeadingSpace: drop the single leading space each later piece carries.
  const directives = pieces.map((p) => (p.startsWith(' ') ? p.slice(1) : p));

  const crossIssue = crossChecks(directives);
  if (crossIssue !== null) return fail(crossIssue.code, crossIssue.msg);

  return ok;
}
