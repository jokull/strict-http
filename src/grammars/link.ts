import type {
  Alpha,
  ContainedChars,
  CtlChar,
  CtlMessage,
  Digit,
  FirstDisallowedChar,
  SplitSemi,
  StripLeadingSpace,
} from '../internal.js';

/**
 * Response `Link` header grammar — a pragmatic, preload-focused subset of
 * RFC 8288.
 *
 * A Link value is one or more link-values separated by exactly ", " (comma +
 * one space). Each link-value is a bracketed URI `<target>` followed by zero
 * or more `; param` parts (separator exactly "; "). Everything is checked
 * first-error-wins, in the same shape as the Set-Cookie validator: the URI,
 * then per-parameter problems, then cross-parameter requirements.
 *
 * Subset note: link-values split on ", " and parameters split on "; ", so a
 * value that embeds those sequences (e.g. a comma-separated `imagesrcset`) is
 * out of scope — this grammar targets preload/preconnect style hints.
 */

// ── character classes ───────────────────────────────────────────────────────

type LowerAlpha =
  | 'a' | 'b' | 'c' | 'd' | 'e' | 'f' | 'g' | 'h' | 'i' | 'j' | 'k' | 'l' | 'm'
  | 'n' | 'o' | 'p' | 'q' | 'r' | 's' | 't' | 'u' | 'v' | 'w' | 'x' | 'y' | 'z';

/** RFC 8288 relation types (this subset): lowercase letters, digits, "-", ".". */
type RelationChar = LowerAlpha | Digit | '-' | '.';

/** MIME `token` characters used on either side of the "/" in a media type. */
type MimeChar = Alpha | Digit | '-' | '+' | '.';

/** Closed enum for the `as` destination keyword. */
type AsValue =
  | 'audio' | 'document' | 'embed' | 'fetch' | 'font' | 'image'
  | 'object' | 'script' | 'style' | 'track' | 'video' | 'worker';

/** Known parameter names, in canonical lowercase form. */
type KnownParam =
  | 'rel' | 'as' | 'crossorigin' | 'fetchpriority' | 'type'
  | 'title' | 'media' | 'hreflang' | 'imagesrcset' | 'imagesizes'
  | 'integrity' | 'nopush';

type KnownParamList =
  'rel, as, crossorigin, fetchpriority, type, title, media, hreflang, imagesrcset, imagesizes, integrity or nopush';

type AsValueList =
  'audio, document, embed, fetch, font, image, object, script, style, track, video, worker';

// ── split helpers ───────────────────────────────────────────────────────────

/** Split on every ", " — the link-value separator; well-formedness is per-value. */
type SplitCommaSpace<S extends string> =
  S extends `${infer Head}, ${infer Tail}` ? [Head, ...SplitCommaSpace<Tail>] : [S];

/** Part before the first "=", or the whole string. */
type RawKeyOf<P extends string> = P extends `${infer K}=${string}` ? K : P;

/** Canonical (lowercase) name for P's key, or never when unrecognized. */
type CanonicalParamName<P extends string> =
  Lowercase<RawKeyOf<P>> extends infer L extends string
    ? L extends KnownParam ? L : never
    : never;

// ── relation-type validation ────────────────────────────────────────────────

type CheckRelToken<Tok extends string> =
  Tok extends ''
    ? ['err', 'relation type must not be empty']
    : [FirstDisallowedChar<Tok, RelationChar>] extends [never]
      ? ['ok', 'rel']
      : ['err', `invalid character "${FirstDisallowedChar<Tok, RelationChar>}" in relation type "${Tok}" — relation types are lowercase letters, digits, "-" and "."`];

/** Quoted rel values hold one or more space-separated relation types. */
type CheckRelList<Inner extends string> =
  Inner extends `${infer H} ${infer T}`
    ? CheckRelToken<H> extends ['err', infer M extends string]
      ? ['err', M]
      : CheckRelList<T>
    : CheckRelToken<Inner>;

type CheckRel<V extends string> =
  V extends `"${infer Inner}"` ? CheckRelList<Inner> : CheckRelToken<V>;

// ── media-type validation ───────────────────────────────────────────────────

type BadType<V extends string> =
  ['err', `type must be a MIME type like "text/css" — got "${V}"`];

type CheckType<V extends string> =
  V extends `${infer T}/${infer Sub}`
    ? T extends ''
      ? BadType<V>
      : Sub extends ''
        ? BadType<V>
        : [ContainedChars<Sub, '/'>] extends [never]
          ? [FirstDisallowedChar<T, MimeChar>] extends [never]
            ? [FirstDisallowedChar<Sub, MimeChar>] extends [never]
              ? ['ok', 'type']
              : BadType<V>
            : BadType<V>
          : BadType<V>
    : BadType<V>;

// ── single parameter ────────────────────────────────────────────────────────

/** Mirrors the Set-Cookie `UnknownAttr` fallback: unknown / miscased / no value. */
type UnknownParam<P extends string> =
  CanonicalParamName<P> extends infer K
    ? [K] extends [never]
      ? ['err', `unknown parameter "${P}" — expected ${KnownParamList}`]
      : K extends RawKeyOf<P>
        ? ['err', `"${K & string}" requires a value — write "${K & string}=…"`]
        : ['err', `parameter names use canonical casing — write "${K & string}", not "${RawKeyOf<P>}"`]
    : never;

/** A bare parameter (leading separator space already stripped, non-empty). */
type CheckParam<P extends string> =
  P extends 'crossorigin'
    ? ['ok', 'crossorigin']
    : P extends 'nopush'
      ? ['ok', 'nopush']
      : P extends `rel=${infer V}`
        ? CheckRel<V>
        : P extends `as=${infer V}`
          ? V extends AsValue
            ? ['ok', 'as']
            : ['err', `as must be one of ${AsValueList} — got "${V}"`]
          : P extends `crossorigin=${infer V}`
            ? V extends 'anonymous' | 'use-credentials'
              ? ['ok', 'crossorigin']
              : ['err', `crossorigin must be "anonymous" or "use-credentials" — got "${V}"`]
            : P extends `fetchpriority=${infer V}`
              ? V extends 'high' | 'low' | 'auto'
                ? ['ok', 'fetchpriority']
                : ['err', `fetchpriority must be "high", "low" or "auto" — got "${V}"`]
              : P extends `type=${infer V}`
                ? CheckType<V>
                : P extends `title=${string}` ? ['ok', 'title']
                  : P extends `media=${string}` ? ['ok', 'media']
                    : P extends `hreflang=${string}` ? ['ok', 'hreflang']
                      : P extends `imagesrcset=${string}` ? ['ok', 'imagesrcset']
                        : P extends `imagesizes=${string}` ? ['ok', 'imagesizes']
                          : P extends `integrity=${string}` ? ['ok', 'integrity']
                            : P extends `nopush=${string}` ? ['ok', 'nopush']
                              : UnknownParam<P>;

/** Each parameter piece must carry exactly one leading separator space. */
type PieceResult<Piece extends string> =
  Piece extends ` ${infer P}`
    ? P extends ''
      ? ['err', 'empty parameter — remove the stray ";"']
      : P extends ` ${string}`
        ? ['err', `parameters are separated by exactly "; " (one space) — extra whitespace before "${P}"`]
        : CheckParam<P>
    : Piece extends ''
      ? ['err', 'empty parameter — remove the doubled ";"']
      : ['err', `parameters are separated by "; " (semicolon + space) — found ";${Piece}"`];

type CheckParamPieces<Pieces extends string[], Seen extends string = never> =
  Pieces extends [infer Head extends string, ...infer Tail extends string[]]
    ? PieceResult<Head> extends ['err', infer Msg extends string]
      ? Msg
      : PieceResult<Head> extends ['ok', infer Key extends string]
        ? Key extends Seen
          ? `duplicate parameter "${Key}"`
          : CheckParamPieces<Tail, Seen | Key>
        : never
    : true;

// ── cross-parameter requirements ────────────────────────────────────────────

/** Inner text of a rel value, unwrapping the optional surrounding quotes. */
type RelInner<V extends string> = V extends `"${infer Inner}"` ? Inner : V;

/** True when the rel value contains the space-delimited relation `preload`. */
type HasPreload<V extends string> =
  ` ${RelInner<V>} ` extends `${string} preload ${string}` ? true : false;

type RelValueOf<Norm extends string[]> =
  Extract<Norm[number], `rel=${string}`> extends `rel=${infer V}` ? V : never;

type LinkCross<Norm extends string[]> =
  [Extract<Norm[number], `rel=${string}`>] extends [never]
    ? 'link-value requires a "rel" parameter'
    : HasPreload<RelValueOf<Norm>> extends true
      ? [Extract<Norm[number], `as=${string}`>] extends [never]
        ? '"rel=preload" requires an "as" parameter (the browser needs the destination to prioritize the fetch)'
        : never
      : never;

// ── single link-value ───────────────────────────────────────────────────────

type CheckParamsSection<AfterUri extends string> =
  SplitSemi<AfterUri> extends [infer Boundary extends string, ...infer Params extends string[]]
    ? Boundary extends ''
      ? CheckParamPieces<Params> extends infer PR
        ? PR extends string
          ? PR
          : LinkCross<StripLeadingSpace<Params>> extends infer CR
            ? CR extends string
              ? CR
              : never
            : never
        : never
      : `link-value has unexpected text "${Boundary}" between ">" and the first parameter`
    : never;

type CheckLinkValue<LV extends string> =
  LV extends `<${infer Rest}`
    ? Rest extends `${infer URI}>${infer AfterUri}`
      ? URI extends ''
        ? 'the URI between "<" and ">" must not be empty'
        : [ContainedChars<URI, ' ' | '<'>] extends [never]
          ? CheckParamsSection<AfterUri>
          : `invalid character "${ContainedChars<URI, ' ' | '<'>}" in the URI "${URI}" — a link target must not contain spaces or angle brackets`
      : 'missing ">" after the URI'
    : `link-value must start with "<" — got "${LV}"`;

type CheckLinkValues<LVs extends string[]> =
  LVs extends [infer Head extends string, ...infer Tail extends string[]]
    ? [CheckLinkValue<Head>] extends [never]
      ? CheckLinkValues<Tail>
      : CheckLinkValue<Head>
    : never;

/**
 * The first problem found in S, as a human-readable string literal type — or
 * never when S is a valid Link header value. Wide strings pass (they can only
 * be checked at runtime).
 */
export type LinkIssue<S extends string> =
  string extends S
    ? never
    : [ContainedChars<S, CtlChar>] extends [never]
      ? LinkGrammarIssue<S>
      : CtlMessage;

type LinkGrammarIssue<S extends string> =
  S extends ''
    ? 'Link must contain at least one link-value'
    : CheckLinkValues<SplitCommaSpace<S>>;

export type IsValidLink<S extends string> =
  [LinkIssue<S>] extends [never] ? true : false;
