import type {
  Alpha,
  ContainedChars,
  CtlChar,
  CtlMessage,
  Digit,
  FirstDisallowedChar,
  SplitSemi,
} from '../internal.js';

/**
 * `Content-Security-Policy` grammar (pragmatic subset), also used verbatim for
 * `Content-Security-Policy-Report-Only`.
 *
 * A policy is a list of directives separated by exactly "; " (semicolon + one
 * space) — the same separator taxonomy as Set-Cookie. A directive is a name,
 * optionally followed by a single space and a space-separated value (a source
 * list for the fetch/source directives). Everything is checked first-error-wins
 * in the same shape as the other grammars: per-directive problems, reported in
 * ['ok', key] / ['err', message] tuples, then duplicate-name detection via a
 * Seen accumulator.
 *
 * The core value is source-expression validation: the classic bug is writing a
 * CSP keyword like `self` without the single quotes (a bare `self` is a host
 * name, not the keyword), so that gets a didactic message.
 */

// ── directive taxonomy ──────────────────────────────────────────────────────

/** Fetch / source-list directives whose value is a space-separated source list. */
type SourceListDirective =
  | 'default-src'
  | 'script-src'
  | 'script-src-elem'
  | 'script-src-attr'
  | 'style-src'
  | 'style-src-elem'
  | 'style-src-attr'
  | 'img-src'
  | 'font-src'
  | 'connect-src'
  | 'media-src'
  | 'object-src'
  | 'frame-src'
  | 'child-src'
  | 'worker-src'
  | 'manifest-src'
  | 'prefetch-src'
  | 'base-uri'
  | 'form-action'
  | 'frame-ancestors';

/** Every canonical (lowercase) directive name we recognize. */
type CanonicalDirective =
  | SourceListDirective
  | 'sandbox'
  | 'upgrade-insecure-requests'
  | 'block-all-mixed-content'
  | 'report-uri'
  | 'report-to'
  | 'require-trusted-types-for'
  | 'trusted-types';

/** The `sandbox` directive's flag tokens. */
type SandboxToken =
  | 'allow-downloads'
  | 'allow-forms'
  | 'allow-modals'
  | 'allow-orientation-lock'
  | 'allow-pointer-lock'
  | 'allow-popups'
  | 'allow-popups-to-escape-sandbox'
  | 'allow-presentation'
  | 'allow-same-origin'
  | 'allow-scripts'
  | 'allow-top-navigation'
  | 'allow-top-navigation-by-user-activation'
  | 'allow-top-navigation-to-custom-protocols';

/** Source-list keywords — valid only when wrapped in single quotes. */
type CspKeyword =
  | 'self'
  | 'none'
  | 'unsafe-inline'
  | 'unsafe-eval'
  | 'strict-dynamic'
  | 'wasm-unsafe-eval'
  | 'unsafe-hashes'
  | 'report-sample'
  | 'inline-speculation-rules';

// ── shared message fragments (kept in one place so the runtime can mirror) ───

type FetchDirectiveList =
  'default-src, script-src, style-src, img-src, font-src, connect-src, media-src, object-src, frame-src, child-src, worker-src, manifest-src, prefetch-src, script-src-elem, script-src-attr, style-src-elem, style-src-attr, base-uri, form-action, frame-ancestors';

type OtherDirectiveList =
  'sandbox, upgrade-insecure-requests, report-uri, report-to, require-trusted-types-for, trusted-types';

type SandboxList =
  'allow-downloads, allow-forms, allow-modals, allow-orientation-lock, allow-pointer-lock, allow-popups, allow-popups-to-escape-sandbox, allow-presentation, allow-same-origin, allow-scripts, allow-top-navigation, allow-top-navigation-by-user-activation, allow-top-navigation-to-custom-protocols';

type QuotedKeywordList =
  "'self', 'none', 'unsafe-inline', 'unsafe-eval', 'strict-dynamic', 'wasm-unsafe-eval', 'unsafe-hashes', 'report-sample' and 'inline-speculation-rules'";

// ── low-level string helpers ─────────────────────────────────────────────────

/** Split on every " " — a directive value is a space-separated token list. */
type SplitSpace<S extends string> =
  S extends `${infer H} ${infer T}` ? [H, ...SplitSpace<T>] : [S];

/** base64ish alphabet accepted in nonces and hashes (loose — includes url-safe). */
type Base64Char = Alpha | Digit | '+' | '/' | '=' | '_' | '-';

/** Non-empty and only base64ish characters. */
type IsBase64ish<S extends string> =
  S extends '' ? false : [FirstDisallowedChar<S, Base64Char>] extends [never] ? true : false;

type HasEmptyToken<Toks extends string[]> = '' extends Toks[number] ? true : false;

// ── source-expression validation (the core of the grammar) ──────────────────

/** A single quoted token `'…'`, after the outer quotes are stripped. */
type CheckQuoted<K extends string> =
  K extends CspKeyword
    ? true
    : K extends `nonce-${infer R}`
      ? IsBase64ish<R> extends true
        ? true
        : `invalid nonce "'${K}'" — write "'nonce-<base64>'" with a non-empty base64 value`
      : K extends `sha256-${infer R}`
        ? IsBase64ish<R> extends true
          ? true
          : `invalid hash "'${K}'" — write "'sha256-<base64>'" with a non-empty base64 value`
        : K extends `sha384-${infer R}`
          ? IsBase64ish<R> extends true
            ? true
            : `invalid hash "'${K}'" — write "'sha384-<base64>'" with a non-empty base64 value`
          : K extends `sha512-${infer R}`
            ? IsBase64ish<R> extends true
              ? true
              : `invalid hash "'${K}'" — write "'sha512-<base64>'" with a non-empty base64 value`
            : K extends `${string}-${string}`
              ? `unknown hash algorithm in "'${K}'" — CSP supports 'nonce-…', 'sha256-…', 'sha384-…' and 'sha512-…'`
              : `unknown quoted keyword "'${K}'" — valid CSP keywords are ${QuotedKeywordList}`;

/** One space-separated source. `true` when acceptable, else the message. */
type CheckSource<S extends string, Dir extends string> =
  S extends ''
    ? `extra whitespace in source list of "${Dir}"`
    : S extends CspKeyword
      ? `CSP keywords must be single-quoted — write "'${S}'", not "${S}" (unquoted ${S} is a host name)`
      : S extends `'${infer K}'`
        ? CheckQuoted<K>
        : S extends `${string}'${string}`
          ? `stray "'" in source "${S}" — CSP keywords use matching single quotes, e.g. "'self'"`
          : true;

type IterSources<Srcs extends string[], Dir extends string> =
  Srcs extends [infer H extends string, ...infer T extends string[]]
    ? CheckSource<H, Dir> extends infer R
      ? R extends string
        ? R
        : IterSources<T, Dir>
      : never
    : true;

/** `'none'` must be the only source in its directive. */
type NoneOnly<Srcs extends string[]> =
  "'none'" extends Srcs[number]
    ? Srcs extends readonly [unknown]
      ? true
      : `"'none'" must be the only source in a directive`
    : true;

type CheckSourceList<Value extends string, Dir extends string> =
  SplitSpace<Value> extends infer Srcs extends string[]
    ? IterSources<Srcs, Dir> extends infer R
      ? R extends string
        ? R
        : NoneOnly<Srcs>
      : never
    : never;

// ── other directive value shapes ────────────────────────────────────────────

type IterSandbox<Toks extends string[]> =
  Toks extends [infer H extends string, ...infer T extends string[]]
    ? H extends ''
      ? 'extra whitespace in "sandbox" value'
      : H extends SandboxToken
        ? IterSandbox<T>
        : `unknown sandbox flag "${H}" — expected one of: ${SandboxList}`
    : true;

type CheckSandbox<Value extends string> = IterSandbox<SplitSpace<Value>>;

/** A loose token list — every token passes, only empty pieces are rejected. */
type TokenListLoose<Value extends string, Dir extends string> =
  HasEmptyToken<SplitSpace<Value>> extends true ? `extra whitespace in "${Dir}" value` : true;

type CheckReportTo<Value extends string> =
  Value extends ''
    ? ['err', '"report-to" requires a single token']
    : Value extends `${string} ${string}`
      ? ['err', `"report-to" accepts a single token — got "${Value}"`]
      : ['ok', 'report-to'];

// ── directive dispatch ──────────────────────────────────────────────────────

/** Wrap a `true | message` source/value result into an ['ok'|'err'] tuple. */
type Wrap<R, C extends string> = R extends string ? ['err', R] : ['ok', C];

type ValidateDirective<C extends string, Value extends string, HasValue extends boolean> =
  C extends 'block-all-mixed-content'
    ? ['err', '"block-all-mixed-content" is deprecated — use "upgrade-insecure-requests"']
    : C extends 'upgrade-insecure-requests'
      ? HasValue extends true
        ? ['err', `"upgrade-insecure-requests" takes no value — got "${Value}"`]
        : ['ok', C]
      : C extends 'sandbox'
        ? HasValue extends true
          ? Wrap<CheckSandbox<Value>, C>
          : ['ok', C]
        : C extends 'report-uri'
          ? HasValue extends true
            ? Wrap<TokenListLoose<Value, 'report-uri'>, C>
            : ['err', '"report-uri" requires at least one URI']
          : C extends 'report-to'
            ? CheckReportTo<Value>
            : C extends 'require-trusted-types-for'
              ? Value extends `'script'`
                ? ['ok', C]
                : ['err', `"require-trusted-types-for" must be "'script'" (quoted) — got "${Value}"`]
              : C extends 'trusted-types'
                ? HasValue extends true
                  ? Wrap<TokenListLoose<Value, 'trusted-types'>, C>
                  : ['ok', C]
                : HasValue extends true
                  ? Wrap<CheckSourceList<Value, C>, C>
                  : ['ok', C];

/** Canonical (lowercase) name for Name, or never when unrecognized. */
type CanonicalDirectiveName<Name extends string> =
  Lowercase<Name> extends infer L extends string
    ? L extends CanonicalDirective
      ? L
      : never
    : never;

type DispatchName<Name extends string, Value extends string, HasValue extends boolean> =
  CanonicalDirectiveName<Name> extends infer C
    ? [C] extends [never]
      ? ['err', `unknown directive "${Name}" — expected a fetch directive (${FetchDirectiveList}) or one of: ${OtherDirectiveList}`]
      : C extends string
        ? C extends Name
          ? ValidateDirective<C, Value, HasValue>
          : ['err', `directive names use canonical (lowercase) casing — write "${C}", not "${Name}"`]
        : never
    : never;

/** A bare directive (no leading separator space, non-empty). */
type CheckDirective<D extends string> =
  D extends `${infer Name} ${infer Value}`
    ? DispatchName<Name, Value, true>
    : DispatchName<D, '', false>;

// ── separator taxonomy (mirrors Set-Cookie's "; " handling) ──────────────────

/** The first directive carries no leading separator. */
type HeadResult<Head extends string> =
  Head extends ''
    ? ['err', 'empty directive — remove the leading ";"']
    : Head extends ` ${string}`
      ? ['err', `unexpected leading whitespace in "${Head}"`]
      : CheckDirective<Head>;

/** Every directive after the first must carry exactly one leading space. */
type TailPieceResult<Piece extends string> =
  Piece extends ` ${infer D}`
    ? D extends ''
      ? ['err', 'empty directive — remove the stray ";"']
      : D extends ` ${string}`
        ? ['err', `directives are separated by exactly "; " (one space) — extra whitespace before "${D}"`]
        : CheckDirective<D>
    : Piece extends ''
      ? ['err', 'empty directive — remove the doubled ";"']
      : ['err', `directives are separated by "; " (semicolon + space) — found ";${Piece}"`];

type CheckTailPieces<Pieces extends string[], Seen extends string> =
  Pieces extends [infer Head extends string, ...infer Tail extends string[]]
    ? TailPieceResult<Head> extends ['err', infer Msg extends string]
      ? Msg
      : TailPieceResult<Head> extends ['ok', infer Key extends string]
        ? Key extends Seen
          ? `duplicate directive "${Key}"`
          : CheckTailPieces<Tail, Seen | Key>
        : never
    : true;

/**
 * The first problem found in S, as a human-readable string literal type — or
 * never when S is a valid Content-Security-Policy value. Wide strings pass
 * (they can only be checked at runtime).
 */
export type CspIssue<S extends string> =
  string extends S
    ? never
    : [ContainedChars<S, CtlChar>] extends [never]
      ? CspGrammarIssue<S>
      : CtlMessage;

type CspGrammarIssue<S extends string> =
  S extends ''
    ? 'Content-Security-Policy must contain at least one directive'
    : SplitSemi<S> extends [infer Head extends string, ...infer Tail extends string[]]
      ? HeadResult<Head> extends ['err', infer M extends string]
        ? M
        : HeadResult<Head> extends ['ok', infer K extends string]
          ? CheckTailPieces<Tail, K> extends infer TR
            ? TR extends string
              ? TR
              : never
            : never
          : never
      : never;

export type IsValidCsp<S extends string> = [CspIssue<S>] extends [never] ? true : false;
