import { expectTypeOf } from 'vitest';
import type { IsValidLink, LinkIssue } from '../src/grammars/link.js';

// ── valid literals (issue is never, IsValid is true) ────────────────────────

expectTypeOf<LinkIssue<'</style.css>; rel=preload; as=style'>>().toEqualTypeOf<never>();
expectTypeOf<LinkIssue<'</a.js>; rel=modulepreload; as=script; crossorigin'>>().toEqualTypeOf<never>();
expectTypeOf<LinkIssue<'</next>; rel=next'>>().toEqualTypeOf<never>();
expectTypeOf<LinkIssue<'</x>; rel="preload prefetch"; as=image'>>().toEqualTypeOf<never>();
expectTypeOf<
  LinkIssue<'</a.css>; rel=preload; as=style, </b.js>; rel=preload; as=script'>
>().toEqualTypeOf<never>();
expectTypeOf<
  LinkIssue<'</img.avif>; rel=preload; as=image; fetchpriority=high'>
>().toEqualTypeOf<never>();
expectTypeOf<
  LinkIssue<'</font.woff2>; rel=preload; as=font; crossorigin=anonymous'>
>().toEqualTypeOf<never>();
expectTypeOf<
  LinkIssue<'</a.css>; rel=preload; as=style; type=text/css'>
>().toEqualTypeOf<never>();
expectTypeOf<LinkIssue<'<https://cdn.example.com>; rel=preconnect'>>().toEqualTypeOf<never>();
expectTypeOf<IsValidLink<'</feed>; rel=alternate; type=application/rss+xml; title=Feed'>>().toEqualTypeOf<true>();

// ── invalid literals with EXACT message assertions ─────────────────────────

// missing brackets around the URI
expectTypeOf<LinkIssue<'style.css; rel=preload; as=style'>>().toEqualTypeOf<
  'link-value must start with "<" — got "style.css; rel=preload; as=style"'
>();

// rel=preload without the required as
expectTypeOf<LinkIssue<'</style.css>; rel=preload'>>().toEqualTypeOf<
  '"rel=preload" requires an "as" parameter (the browser needs the destination to prioritize the fetch)'
>();

// bad as value (not in the closed enum)
expectTypeOf<LinkIssue<'</style.css>; rel=preload; as=stylesheet'>>().toEqualTypeOf<
  'as must be one of audio, document, embed, fetch, font, image, object, script, style, track, video, worker — got "stylesheet"'
>();

// unknown parameter
expectTypeOf<LinkIssue<'</a.css>; rel=preload; as=style; foo=bar'>>().toEqualTypeOf<
  'unknown parameter "foo=bar" — expected rel, as, crossorigin, fetchpriority, type, title, media, hreflang, imagesrcset, imagesizes, integrity or nopush'
>();

// duplicate parameter by canonical name
expectTypeOf<LinkIssue<'</a.css>; rel=preload; as=style; as=script'>>().toEqualTypeOf<
  'duplicate parameter "as"'
>();

// missing the required rel
expectTypeOf<LinkIssue<'</a.css>; as=style'>>().toEqualTypeOf<
  'link-value requires a "rel" parameter'
>();

// bad crossorigin value
expectTypeOf<LinkIssue<'</a.js>; rel=preload; as=script; crossorigin=whatever'>>().toEqualTypeOf<
  'crossorigin must be "anonymous" or "use-credentials" — got "whatever"'
>();

// space inside the URI
expectTypeOf<LinkIssue<'<a b.css>; rel=preload; as=style'>>().toEqualTypeOf<
  'invalid character " " in the URI "a b.css" — a link target must not contain spaces or angle brackets'
>();

// missing closing ">"
expectTypeOf<LinkIssue<'</style.css; rel=preload; as=style'>>().toEqualTypeOf<
  'missing ">" after the URI'
>();

// canonical casing suggestion for a miscased known parameter name
expectTypeOf<LinkIssue<'</a.css>; Rel=preload; as=style'>>().toEqualTypeOf<
  'parameter names use canonical casing — write "rel", not "Rel"'
>();

// separator: semicolon without a following space
expectTypeOf<LinkIssue<'</a.css>;rel=preload'>>().toEqualTypeOf<
  'parameters are separated by "; " (semicolon + space) — found ";rel=preload"'
>();

// asserted invalid without pinning the message
expectTypeOf<IsValidLink<''>>().toEqualTypeOf<false>();
expectTypeOf<IsValidLink<'</a.css>; rel=BADREL'>>().toEqualTypeOf<false>();
expectTypeOf<IsValidLink<'</a.css>; rel=preload; as=style; fetchpriority=medium'>>().toEqualTypeOf<false>();

// ── control characters (header-injection screen, before all other rules) ────

expectTypeOf<LinkIssue<'</a.css>; rel=preload; as=style\r\nX: y'>>().toEqualTypeOf<
  'value must not contain control characters — header-injection risk'
>();
expectTypeOf<IsValidLink<'</a.css>; rel=preload; as=style\r\nX: y'>>().toEqualTypeOf<false>();

// ── wide-string passthrough ─────────────────────────────────────────────────

expectTypeOf<LinkIssue<string>>().toEqualTypeOf<never>();
expectTypeOf<IsValidLink<string>>().toEqualTypeOf<true>();
