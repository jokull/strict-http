# strict-http

**Compile-time validation for the HTTP header values you write by hand.**

```ts
import { strictCacheControl } from 'strict-http';

c.header('Cache-Control', strictCacheControl('no-store, max-age=3600'));
//                                            ~~~~~~~~~~~~~~~~~~~~~~
// Argument of type '"no-store, max-age=3600"' is not assignable to parameter
// of type '… & "✗ \"no-store\" contradicts \"max-age\" — no-store forbids
// caching entirely"'
```

The red squiggle is the product. The error message is the diagnosis. There is
no build step, no ESLint plugin, no wrapper class — the validators are
recursive-descent parsers written in TypeScript template literal types.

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

**One contract everywhere:** static checking goes as far as the type system
can see, and the last mile is runtime. Literals are proven in your editor;
dynamic strings hit the same rules at runtime and throw a `TypeError` with
the *identical message*. There is no mode where a `strict*` function lets a
bad value through.

## Three tiers

| Tier | Import | Checks |
| --- | --- | --- |
| Value | `strictCacheControl('…')` etc. | one header's grammar |
| Record | `strictHeaders({...})` | every entry's name + grammar |
| Response | `strictResponse(body, init)` | everything above **+ cross-header/status rules**, returns a real `Response` |

All three: compile-time for literals, runtime for everything else. For a
literal the runtime pass is redundant by construction — it costs microseconds
on a short string and keeps the guarantee unconditional.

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

The Set-Cookie grammar comes with exactly-typed parsing and serialization
(folded in from [cookie-ts-const](https://github.com/jokull/cookie-ts-const),
where this library began):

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
| `Strict-Transport-Security` | directive grammar, duplicates, required `max-age` — and the preload contract: `preload` ⇒ `includeSubDomains` + `max-age ≥ 31536000` (yes, the numeric comparison happens in the type system) |
| `Content-Security-Policy` (+ `-Report-Only`) | directive names and casing, duplicates — and source-expression rules: bare keywords (`self` vs `'self'`, the classic), nonce/hash shape (`'nonce-<base64>'`, `sha256/384/512`), `'none'` must be alone, `upgrade-insecure-requests` takes no value, deprecated `block-all-mixed-content`, sandbox flag enum |
| `Link` | `<URI>` bracketing, parameter grammar, duplicates — `rel` required, `rel=preload` ⇒ `as` with the destination enum, `crossorigin`/`fetchpriority` value enums, MIME-shaped `type` |
| `ETag` | must be quoted (`"abc"` not `abc` — the classic), `W/` weak prefix casing, forbidden characters in the opaque tag |
| header names | RFC 9110 token characters |
| cross-header | `Set-Cookie` + `Cache-Control: public`, `Access-Control-Allow-Credentials: true` + `Allow-Origin: *`, redirects without `Location`, null-body statuses with a body |

Every rule has a **runtime mirror with the same message** (`validateSetCookie`,
`validateCacheControl`, `validateHsts`, `validateHeaderValue`) — so dynamic
values get the same scrutiny at the `strictHeaders`/`strictResponse` tier,
and the error you see in production logs is the error you'd have seen in
your editor.

## What it can't check

Honesty section: values assembled at runtime (nonce-interpolated CSP, echoed
CORS origins) pass the type layer by design — that's what the runtime tier is
for. Deployment context (is this actually served over HTTPS?) is nobody's
compile-time job. And unregistered headers pass through untouched: strictness
is opt-in per grammar, and the registry is growing (CSP, ETag, Link,
Permissions-Policy are on the roadmap).

## Origins

The engine began as [cookie-ts-const](https://github.com/jokull/cookie-ts-const)
— a type-level Set-Cookie validator, as far as we know the first of its kind.
The technique owes debts to [ts-sql](https://github.com/codemix/ts-sql),
[ArkType](https://arktype.io), and [HOTScript](https://github.com/gvergnaud/hotscript);
the fluent runtime inspiration is Michael Jackson's
[@remix-run/headers](https://www.npmjs.com/package/@remix-run/headers) — use
their classes to *read* wild headers, this library to *write* correct ones.

## Development

```sh
bun install
npx tsc --noEmit           # typecheck
npx vitest run --typecheck # runtime + type-level tests
```

MIT
