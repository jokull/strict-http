# strict-http

**Deep validation for HTTP header values. Proven in your editor when a value
is literal; enforced at runtime when it isn't. One set of rules, two engines,
byte-identical messages.**

```ts
import { strictCacheControl } from 'strict-http';

c.header('Cache-Control', strictCacheControl('no-store, max-age=3600'));
//                                            ~~~~~~~~~~~~~~~~~~~~~~
// Argument of type '"no-store, max-age=3600"' is not assignable to parameter
// of type '… & "✗ \"no-store\" contradicts \"max-age\" — no-store forbids
// caching entirely"'

strictCacheControl(someDynamicString);
// TypeError: Cache-Control: "no-store" contradicts "max-age" — no-store
// forbids caching entirely
```

Same defect, same sentence — one caught by the compiler, one thrown at
runtime. There is no mode where a `strict*` function lets a bad value
through.

## Two engines, one grammar

Every header grammar in this library is implemented twice:

- **A type-level parser** — recursive descent written in template literal
  types. Character-class validation, duplicate detection, cross-directive
  contradiction rules, even numeric comparison (HSTS's `preload` requires
  `max-age ≥ 31536000`, and that comparison happens in the type system).
  No build step, no ESLint plugin, no codegen.
- **A runtime mirror** — a dependency-free validator implementing the same
  rules in the same order. Not a regex sanity check: the full grammar,
  including the contradiction and cross-header logic, executing on the
  strings the compiler can't see (session IDs, nonces, echoed origins).

The two are held together by **parity tests**: every grammar's suite asserts
that the type-level diagnostic and the runtime message are the same string.
The error in your production logs is the error you'd have seen in your
editor.

Static checking goes as far as the type system can genuinely see — then
runtime covers the last mile with the same contract, not a weaker one.

And beyond the mirrored grammars there is a third layer: the **audit tier**,
where runtime is allowed to know things the compiler never can.

## The audit tier

`audit*` functions return *all* findings (not first-wins), each tagged with
which engine produced it:

```ts
import { auditSetCookie } from 'strict-http';

auditSetCookie('id=1; Expires=Mon, 21 Oct 2026 07:28:00 GMT; Max-Age=99999999');
// [
//   { severity: 'error', rule: 'expires-date', engine: 'runtime',
//     message: 'Expires weekday is wrong — 21 Oct 2026 is a Wed, not Mon' },
//   { severity: 'warn', rule: 'lifetime-cap', engine: 'runtime',
//     message: 'Max-Age 99999999 exceeds 34560000 (400 days) — …' },
// ]
```

Runtime-only checks: the 4096-octet cookie cap (measured in real octets),
`Expires` date semantics (does that weekday exist? does that date?) and the
400-day lifetime cap browsers now enforce, CSP nonce entropy (≥128 bits),
duplicate CSP sources, 32-bit delta-seconds overflow, `Link` target URL
parsing, `Content-Length` vs. the actual body, and total-header byte budgets.

The composites take an opt-in audit mode:

```ts
strictResponse(body, init, { audit: 'warn' });  // console.warn findings
strictResponse(body, init, { audit: 'error' }); // throw on error-severity
```

Grammar findings never appear twice — they're already enforced with a throw.

## Results, not just throws

Throwing is right for the writing path (an invalid literal is a bug — fail
fast). For *untrusted input* — a Set-Cookie from an upstream you don't
control — every operation has a zod-safeParse-shaped variant:

```ts
import { safeParseSetCookie } from 'strict-http';

const r = safeParseSetCookie(upstreamHeader);
if (r.ok) r.value.maxAge;   // parsed, exactly typed
else      r.error.code;     // 'samesite-none-requires-secure'
```

Every `validate*` function returns the same tagged shape:
`{ ok: true } | { ok: false, error: { code, message } }`. The `message` is
the parity artifact — byte-identical to the compiler diagnostic. The `code`
is a stable kebab-case rule id for programmatic handling (branching, i18n,
telemetry), pinned by dedicated tests in every grammar. (Effect's
`Cookies.makeCookie` independently converged on `Result<Cookie, Error>` for
exactly this job — we take that as confirmation, minus the `_tag` machinery.)

## It's just strings

Every function in the granular tier is a **validated identity function**: it
returns its argument, typed as the literal you passed. That means it slots
into any API that accepts a string — no framework cooperation required:

```ts
import { strictCacheControl, strictHsts, strictSetCookie } from 'strict-http';

// Hono
c.header('Cache-Control', strictCacheControl('public, immutable, max-age=31536000'));

// next.config.ts
headers: [
  { key: 'Strict-Transport-Security',
    value: strictHsts('max-age=63072000; includeSubDomains; preload') },
]

// TanStack Start
setResponseHeaders(new Headers({
  'Set-Cookie': strictSetCookie('__Host-session=x; Secure; Path=/; HttpOnly'),
}));
```

Delete the wrapper and your code still works — you just lose the bouncer.

## Three tiers

| Tier | Import | Checks |
| --- | --- | --- |
| Value | `strictCacheControl('…')` etc. | one header's grammar |
| Record | `strictHeaders({...})` | every entry's name + grammar |
| Response | `strictResponse(body, init)` | everything above **+ cross-header/status rules**, returns a real `Response` |

All three run both engines: compile-time for literals, runtime for
everything. For a literal the runtime pass is redundant by construction — it
costs microseconds on a short string and keeps the guarantee unconditional.

`strictHeaders` puts the error on the exact property:

```ts
const headers = strictHeaders({
  'Content-Type': 'application/json',
  'Cache-Control': 'public, private',
  //               ~~~~~~~~~~~~~~~~~
  // Type '"public, private"' is not assignable to
  // type '"✗ \"public\" and \"private\" are mutually exclusive"'
});
```

`strictResponse` is a drop-in for `new Response` — it returns a standard
`Response`, so Hono handlers, Next.js route handlers, and TanStack Start
server routes all accept it — and it sees the rules no single value can:

```ts
return strictResponse(body, {
  status: 301,                    // ✗ status 301 is a redirect — a Location header is required
  headers: {
    'Cache-Control': 'public, max-age=600',
    'Set-Cookie': 'id=1; Secure', // ✗ Set-Cookie on a publicly-cacheable response
  },
});

strictResponse('…', { status: 204 });
// ✗ body must be null for status 204 — caught at compile time,
//   where `new Response` throws the same complaint at runtime
```

## The cookie toolkit

The Set-Cookie grammar comes with exactly-typed parsing and serialization:

```ts
import { parseSetCookie, serializeSetCookie, getCookie } from 'strict-http';

const c = parseSetCookie('id=a3f; Path=/; Secure; Max-Age=3600');
c.maxAge; // type: 3600 — a numeric literal, not number

serializeSetCookie({ name: 'sid', value: 'x', path: '/', secure: true });
// type: "sid=x; Path=/; Secure" — the init object is validated by
// serializing it at the type level and feeding it back through the validator

getCookie('session=abc; theme=dark', 'theme'); // type: "dark" — names autocomplete
```

Frameworks with object-based cookie APIs (Next.js `cookies().set`, h3,
hono/cookie) never show you a raw Set-Cookie string — the object-shape rules
still apply there: `serializeSetCookie({ name: '__Host-id', value: 'x', path: '/x' })`
is a compile error before any string exists. And `WithTypedSetCookie<H>`
retrofits literal validation onto any `Headers`-shaped object's `append`/`set`.
The request side is covered too: the `Cookie` header has its own grammar
(registered as `cookie`), with `parseCookieHeader` returning an exact record.

## Runtime-interpolated values: the `csp` tag

Nonce-based CSPs can't be literals — the nonce changes per request. The `csp`
tag validates the *joined* policy with the same grammar and messages:

```ts
import { csp } from 'strict-http';

const policy = csp`default-src 'self'; script-src 'self' 'nonce-${nonce}' 'strict-dynamic'`;
```

Because the whole policy is checked, hole breakouts are caught too — a nonce
containing a space or quote fails the `'nonce-<base64>'` shape rule. (When
TypeScript ships literal types for tagged-template chunks —
[#33304](https://github.com/microsoft/TypeScript/issues/33304) — the static
parts of the skeleton will be checked at compile time with no API change.)

## Showcases

The whole point of building on standard `Request`/`Response`: if your
framework speaks fetch, everything here already works with it.

**Any fetch runtime** — Cloudflare Workers, Bun, Deno:

```ts
export default {
  fetch() {
    return strictResponse('<h1>hi</h1>', {
      headers: {
        'Content-Type': 'text/html; charset=utf-8',
        'Cache-Control': 'private, max-age=60',
        'Strict-Transport-Security': 'max-age=63072000; includeSubDomains; preload',
      },
    });
  },
};
```

**Hono** — validated values slot straight into `c.header()`, and handlers can
return a `strictResponse` directly:

```ts
app.get('/report.pdf', (c) => {
  c.header('Cache-Control', strictCacheControl('public, immutable, max-age=31536000'));
  return c.body(pdf);
});
```

**Next.js** — route handlers return standard Responses; `next.config.ts`
header values are always literals, so every one of them can be strict:

```ts
// app/api/health/route.ts
export function GET() {
  return strictResponse(JSON.stringify({ ok: true }), {
    headers: { 'Content-Type': 'application/json', 'Cache-Control': 'no-store' },
  });
}

// next.config.ts
headers: [{ key: 'Strict-Transport-Security',
            value: strictHsts('max-age=63072000; includeSubDomains; preload') }]
```

**TanStack Start** — `strictHeaders` returns a plain record, assignable
anywhere `HeadersInit` is accepted:

```ts
setResponseHeaders(new Headers(strictHeaders({
  'Cache-Control': 'public, max-age=300',
  'CDN-Cache-Control': 'max-age=3600, stale-while-revalidate=600',
})));
```

## What gets caught

| Header | Rules |
| --- | --- |
| `Cache-Control` / `CDN-Cache-Control` | directive grammar, integer values, duplicates, casing — and contradictions: `no-store` vs `max-age`, `public` vs `private`, `no-cache` vs `immutable`, `private` + `s-maxage` |
| `Set-Cookie` | RFC 6265 name/value character rules, IMF-fixdate `Expires`, integer `Max-Age`, `SameSite=None` ⇒ `Secure`, `Partitioned` ⇒ `Secure`, `__Host-`/`__Secure-` prefix rules, duplicates, separators |
| `Cookie` | pair grammar, name/value character rules, duplicate cookie names |
| `Strict-Transport-Security` | directive grammar, duplicates, required `max-age` — and the preload contract: `preload` ⇒ `includeSubDomains` + `max-age ≥ 31536000` |
| `Content-Security-Policy` (+ `-Report-Only`) | directive names and casing, duplicates — and source-expression rules: bare keywords (`self` vs `'self'`, the classic), nonce/hash shape (`'nonce-<base64>'`, `sha256/384/512`), `'none'` must be alone, `upgrade-insecure-requests` takes no value, deprecated `block-all-mixed-content`, sandbox flag enum |
| `Link` | `<URI>` bracketing, parameter grammar, duplicates — `rel` required, `rel=preload` ⇒ `as` with the destination enum, `crossorigin`/`fetchpriority` value enums, MIME-shaped `type` |
| `ETag` | must be quoted (`"abc"` not `abc` — the classic), `W/` weak prefix casing, forbidden characters in the opaque tag |
| CORS (`Access-Control-*`) | `Allow-Origin` takes ONE origin or `*`, never a list (the classic); `null` flagged as dangerous; `Allow-Credentials` is exactly `true` (there is no `false`); method/header lists with casing, duplicates and `*`-must-be-alone; integer `Max-Age` |
| `Permissions-Policy` | entry grammar, feature casing, duplicates — and the anti-CSP quoting trap: keywords are *unquoted* (`camera=(self)`, not `('self')`), origins are *double-quoted* |
| `Content-Type` | `type/subtype` shape, lowercase canonical form, `charset`/`boundary` params with separator and casing rules |
| `Retry-After` | delta-seconds integer or IMF-fixdate |
| `Vary` | header-name tokens, `*` must be alone, case-insensitive duplicates |
| header names | RFC 9110 token characters |
| **every value** | control characters (CR/LF/NUL…) rejected everywhere — the header-injection class, screened before any grammar rule in both engines |
| cross-header | `Set-Cookie` + `Cache-Control: public`, `Access-Control-Allow-Credentials: true` + `Allow-Origin: *`, redirects without `Location`, null-body statuses with a body |

Every row applies to **both engines** — the type-level check on literals and
the `validate*` runtime mirrors (`validateSetCookie`, `validateCacheControl`,
`validateHsts`, `validateCsp`, `validateLink`, `validateETag`,
`validateHeaderValue`) on everything else.

## What neither engine checks

Deployment context (is this actually served over HTTPS? does this `Domain`
match the origin?) is nobody's validation job. Unregistered headers pass
through with only the universal control-character screen: per-grammar
strictness is opt-in by design, and the registry keeps growing.

## Prior art

As far as we know, the Set-Cookie grammar here was the first type-level
Set-Cookie validator anywhere — runtime cookie libraries (`cookie`,
`cookie-es`, `set-cookie-parser`, `tough-cookie`) all type their inputs as
plain `string`. The type-level technique owes debts to
[ts-sql](https://github.com/codemix/ts-sql), [ArkType](https://arktype.io),
and [HOTScript](https://github.com/gvergnaud/hotscript); the fluent runtime
inspiration is Michael Jackson's
[@remix-run/headers](https://www.npmjs.com/package/@remix-run/headers) — use
their classes to *read* wild headers, this library to *write* correct ones.

## Development

```sh
bun install
npx tsc --noEmit           # typecheck
npx vitest run --typecheck # runtime + type-level tests
```

MIT
