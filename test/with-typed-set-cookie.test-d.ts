/**
 * The project tsconfig has no DOM lib, so declare the built-in Headers
 * surface the way lib.dom.d.ts shapes it, then apply the cast type.
 */
import { describe, it } from 'vitest';
import { withTypedSetCookie } from '../src/index.js';
import type { WithTypedSetCookie } from '../src/index.js';

interface HeadersLike {
  append(name: string, value: string): void;
  set(name: string, value: string): void;
  get(name: string): string | null;
  delete(name: string): void;
}

declare const raw: HeadersLike;
declare const dynamic: string;
const headers = withTypedSetCookie(raw);

describe('WithTypedSetCookie (cookie-ts-const/headers)', () => {
  it('validates Set-Cookie literals and leaves everything else alone', () => {
    headers.append('Set-Cookie', 'session=abc; Path=/; HttpOnly; Secure; SameSite=Lax');
    headers.set('Set-Cookie', '__Host-id=1; Secure; Path=/');
    // header names are case-insensitive
    headers.append('set-cookie', 'theme=dark');

    // @ts-expect-error SameSite=None requires Secure
    headers.append('Set-Cookie', 'id=1; SameSite=None');
    // @ts-expect-error separator must be "; "
    headers.set('Set-Cookie', 'id=1;Path=/');
    // @ts-expect-error duplicate attribute
    headers.append('Set-Cookie', 'id=1; Secure; Secure');
    // @ts-expect-error lowercase name is still validated
    headers.append('set-cookie', 'id=1; SameSite=None');

    // dynamic values fall back to string (checked at runtime instead)
    headers.append('Set-Cookie', dynamic);
    headers.append(dynamic, dynamic);
    // other header names use plain strings
    headers.append('X-Custom', 'anything goes; even this');
    headers.set('Content-Type', 'text/html');

    // untouched members survive the Omit
    const _got: string | null = headers.get('Set-Cookie');
    headers.delete('Set-Cookie');

    const _sameShape: WithTypedSetCookie<HeadersLike> = headers;
  });
});
