/**
 * Runtime mirror of the type-level validator in ./csp.ts.
 *
 * Every rule, every message and the first-issue-wins ordering matches the
 * compile-time behavior of `CspIssue<S>` exactly. Dependency-free, ES2022.
 */
import { fail, ok, type ValidationResult } from '../result.js';
import { CTL_MESSAGE, hasCtl } from './ctl.runtime.js';

// ── directive taxonomy (mirrors csp.ts) ─────────────────────────────────────

const SOURCE_LIST_DIRECTIVES = new Set([
  'default-src',
  'script-src',
  'script-src-elem',
  'script-src-attr',
  'style-src',
  'style-src-elem',
  'style-src-attr',
  'img-src',
  'font-src',
  'connect-src',
  'media-src',
  'object-src',
  'frame-src',
  'child-src',
  'worker-src',
  'manifest-src',
  'prefetch-src',
  'base-uri',
  'form-action',
  'frame-ancestors',
]);

const CANONICAL_DIRECTIVES = new Set([
  ...SOURCE_LIST_DIRECTIVES,
  'sandbox',
  'upgrade-insecure-requests',
  'block-all-mixed-content',
  'report-uri',
  'report-to',
  'require-trusted-types-for',
  'trusted-types',
]);

const SANDBOX_TOKENS = new Set([
  'allow-downloads',
  'allow-forms',
  'allow-modals',
  'allow-orientation-lock',
  'allow-pointer-lock',
  'allow-popups',
  'allow-popups-to-escape-sandbox',
  'allow-presentation',
  'allow-same-origin',
  'allow-scripts',
  'allow-top-navigation',
  'allow-top-navigation-by-user-activation',
  'allow-top-navigation-to-custom-protocols',
]);

const CSP_KEYWORDS = new Set([
  'self',
  'none',
  'unsafe-inline',
  'unsafe-eval',
  'strict-dynamic',
  'wasm-unsafe-eval',
  'unsafe-hashes',
  'report-sample',
  'inline-speculation-rules',
]);

// ── shared message fragments (mirror csp.ts) ────────────────────────────────

const FETCH_DIRECTIVE_LIST =
  'default-src, script-src, style-src, img-src, font-src, connect-src, media-src, object-src, frame-src, child-src, worker-src, manifest-src, prefetch-src, script-src-elem, script-src-attr, style-src-elem, style-src-attr, base-uri, form-action, frame-ancestors';

const OTHER_DIRECTIVE_LIST =
  'sandbox, upgrade-insecure-requests, report-uri, report-to, require-trusted-types-for, trusted-types';

const SANDBOX_LIST =
  'allow-downloads, allow-forms, allow-modals, allow-orientation-lock, allow-pointer-lock, allow-popups, allow-popups-to-escape-sandbox, allow-presentation, allow-same-origin, allow-scripts, allow-top-navigation, allow-top-navigation-by-user-activation, allow-top-navigation-to-custom-protocols';

const QUOTED_KEYWORD_LIST =
  "'self', 'none', 'unsafe-inline', 'unsafe-eval', 'strict-dynamic', 'wasm-unsafe-eval', 'unsafe-hashes', 'report-sample' and 'inline-speculation-rules'";

// ── low-level helpers ────────────────────────────────────────────────────────

/** Split into the same code points TS template inference sees. */
function splitChars(s: string): string[] {
  return Array.from(s);
}

/** Non-empty and only base64ish characters. Mirrors `IsBase64ish<S>`. */
function isBase64ish(s: string): boolean {
  if (s.length === 0) return false;
  for (const ch of splitChars(s)) {
    const ok64 =
      (ch >= 'a' && ch <= 'z') ||
      (ch >= 'A' && ch <= 'Z') ||
      (ch >= '0' && ch <= '9') ||
      ch === '+' ||
      ch === '/' ||
      ch === '=' ||
      ch === '_' ||
      ch === '-';
    if (!ok64) return false;
  }
  return true;
}

/** A carried defect: stable code plus the parity-locked message. */
type Issue = { code: string; msg: string };

type DirResult = { kind: 'ok'; key: string } | { kind: 'err'; code: string; msg: string };

// ── source-expression validation ────────────────────────────────────────────

/** Mirrors `CheckQuoted<K>` — `k` is the inside of a `'…'` token. */
function checkQuoted(k: string): Issue | null {
  if (CSP_KEYWORDS.has(k)) return null;
  if (k.startsWith('nonce-')) {
    return isBase64ish(k.slice('nonce-'.length))
      ? null
      : {
          code: 'invalid-nonce',
          msg: `invalid nonce "'${k}'" — write "'nonce-<base64>'" with a non-empty base64 value`,
        };
  }
  for (const algo of ['sha256', 'sha384', 'sha512']) {
    if (k.startsWith(`${algo}-`)) {
      return isBase64ish(k.slice(algo.length + 1))
        ? null
        : {
            code: 'invalid-hash',
            msg: `invalid hash "'${k}'" — write "'${algo}-<base64>'" with a non-empty base64 value`,
          };
    }
  }
  if (k.includes('-')) {
    return {
      code: 'unknown-hash-algorithm',
      msg: `unknown hash algorithm in "'${k}'" — CSP supports 'nonce-…', 'sha256-…', 'sha384-…' and 'sha512-…'`,
    };
  }
  return {
    code: 'unknown-quoted-keyword',
    msg: `unknown quoted keyword "'${k}'" — valid CSP keywords are ${QUOTED_KEYWORD_LIST}`,
  };
}

/** Mirrors `CheckSource<S, Dir>` — null when acceptable, else the issue. */
function checkSource(s: string, dir: string): Issue | null {
  if (s === '') {
    return { code: 'empty-source', msg: `extra whitespace in source list of "${dir}"` };
  }
  if (CSP_KEYWORDS.has(s)) {
    return {
      code: 'unquoted-keyword',
      msg: `CSP keywords must be single-quoted — write "'${s}'", not "${s}" (unquoted ${s} is a host name)`,
    };
  }
  if (s.length >= 2 && s.startsWith("'") && s.endsWith("'")) {
    return checkQuoted(s.slice(1, -1));
  }
  if (s.includes("'")) {
    return {
      code: 'stray-quote',
      msg: `stray "'" in source "${s}" — CSP keywords use matching single quotes, e.g. "'self'"`,
    };
  }
  return null;
}

/** Mirrors `CheckSourceList<Value, Dir>` — null when ok, else the issue. */
function checkSourceList(value: string, dir: string): Issue | null {
  const sources = value.split(' ');
  for (const src of sources) {
    const issue = checkSource(src, dir);
    if (issue !== null) return issue;
  }
  if (sources.includes("'none'") && sources.length > 1) {
    return { code: 'none-not-alone', msg: `"'none'" must be the only source in a directive` };
  }
  return null;
}

// ── other directive value shapes ────────────────────────────────────────────

/** Mirrors `CheckSandbox<Value>`. */
function checkSandbox(value: string): Issue | null {
  for (const tok of value.split(' ')) {
    if (tok === '') {
      return { code: 'extra-whitespace', msg: 'extra whitespace in "sandbox" value' };
    }
    if (!SANDBOX_TOKENS.has(tok)) {
      return {
        code: 'unknown-sandbox-flag',
        msg: `unknown sandbox flag "${tok}" — expected one of: ${SANDBOX_LIST}`,
      };
    }
  }
  return null;
}

/** Mirrors `TokenListLoose<Value, Dir>`. */
function tokenListLoose(value: string, dir: string): Issue | null {
  if (value.split(' ').includes('')) {
    return { code: 'extra-whitespace', msg: `extra whitespace in "${dir}" value` };
  }
  return null;
}

/** Mirrors `CheckReportTo<Value>`. */
function checkReportTo(value: string): DirResult {
  if (value === '') {
    return { kind: 'err', code: 'invalid-report-to', msg: '"report-to" requires a single token' };
  }
  if (value.includes(' ')) {
    return {
      kind: 'err',
      code: 'invalid-report-to',
      msg: `"report-to" accepts a single token — got "${value}"`,
    };
  }
  return { kind: 'ok', key: 'report-to' };
}

// ── directive dispatch ──────────────────────────────────────────────────────

function wrap(issue: Issue | null, key: string): DirResult {
  return issue === null ? { kind: 'ok', key } : { kind: 'err', code: issue.code, msg: issue.msg };
}

/** Mirrors `ValidateDirective<C, Value, HasValue>`; `c` is the canonical name. */
function validateDirective(c: string, value: string, hasValue: boolean): DirResult {
  if (c === 'block-all-mixed-content') {
    return {
      kind: 'err',
      code: 'deprecated-directive',
      msg: '"block-all-mixed-content" is deprecated — use "upgrade-insecure-requests"',
    };
  }
  if (c === 'upgrade-insecure-requests') {
    return hasValue
      ? {
          kind: 'err',
          code: 'takes-no-value',
          msg: `"upgrade-insecure-requests" takes no value — got "${value}"`,
        }
      : { kind: 'ok', key: c };
  }
  if (c === 'sandbox') {
    return hasValue ? wrap(checkSandbox(value), c) : { kind: 'ok', key: c };
  }
  if (c === 'report-uri') {
    return hasValue
      ? wrap(tokenListLoose(value, 'report-uri'), c)
      : { kind: 'err', code: 'requires-value', msg: '"report-uri" requires at least one URI' };
  }
  if (c === 'report-to') {
    return checkReportTo(value);
  }
  if (c === 'require-trusted-types-for') {
    return value === "'script'"
      ? { kind: 'ok', key: c }
      : {
          kind: 'err',
          code: 'invalid-trusted-types-for',
          msg: `"require-trusted-types-for" must be "'script'" (quoted) — got "${value}"`,
        };
  }
  if (c === 'trusted-types') {
    return hasValue ? wrap(tokenListLoose(value, 'trusted-types'), c) : { kind: 'ok', key: c };
  }
  // source-list directive
  return hasValue ? wrap(checkSourceList(value, c), c) : { kind: 'ok', key: c };
}

/** Mirrors `DispatchName<Name, Value, HasValue>`. */
function dispatchName(name: string, value: string, hasValue: boolean): DirResult {
  const canonical = name.toLowerCase();
  if (!CANONICAL_DIRECTIVES.has(canonical)) {
    return {
      kind: 'err',
      code: 'unknown-directive',
      msg: `unknown directive "${name}" — expected a fetch directive (${FETCH_DIRECTIVE_LIST}) or one of: ${OTHER_DIRECTIVE_LIST}`,
    };
  }
  if (canonical !== name) {
    return {
      kind: 'err',
      code: 'canonical-casing',
      msg: `directive names use canonical (lowercase) casing — write "${canonical}", not "${name}"`,
    };
  }
  return validateDirective(canonical, value, hasValue);
}

/** Mirrors `CheckDirective<D>` — splits name from value at the first space. */
function checkDirective(d: string): DirResult {
  const sp = d.indexOf(' ');
  if (sp === -1) return dispatchName(d, '', false);
  return dispatchName(d.slice(0, sp), d.slice(sp + 1), true);
}

// ── separator taxonomy ──────────────────────────────────────────────────────

/** Mirrors `HeadResult<Head>`. */
function headResult(head: string): DirResult {
  if (head === '') {
    return { kind: 'err', code: 'empty-piece', msg: 'empty directive — remove the leading ";"' };
  }
  if (head.startsWith(' ')) {
    return {
      kind: 'err',
      code: 'extra-whitespace',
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
      return { kind: 'err', code: 'empty-piece', msg: 'empty directive — remove the stray ";"' };
    }
    if (d.startsWith(' ')) {
      return {
        kind: 'err',
        code: 'extra-whitespace',
        msg: `directives are separated by exactly "; " (one space) — extra whitespace before "${d}"`,
      };
    }
    return checkDirective(d);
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

// ── public API ──────────────────────────────────────────────────────────────

/**
 * Runtime equivalent of `CspIssue<S>` — validates a Content-Security-Policy
 * (or -Report-Only) value and returns the first problem found.
 */
export function validateCsp(value: string): ValidationResult {
  if (hasCtl(value)) return fail('control-character', CTL_MESSAGE);
  if (value === '') {
    return fail('empty-value', 'Content-Security-Policy must contain at least one directive');
  }

  // SplitSemi<S>: split on every ";".
  const pieces = value.split(';');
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
  return ok;
}
