import { describe, expect, it } from 'vitest';
import { validateLink } from '../src/grammars/link.runtime.js';

const issue = (v: string): string | null => {
  const r = validateLink(v);
  return r.ok ? null : r.error.message;
};

const code = (v: string): string | null => {
  const r = validateLink(v);
  return r.ok ? null : r.error.code;
};

describe('validateLink — valid values', () => {
  it('accepts preload with a destination', () => {
    expect(validateLink('</style.css>; rel=preload; as=style')).toEqual({ ok: true });
    expect(validateLink('</app.js>; rel=preload; as=script')).toEqual({ ok: true });
    expect(validateLink('</img.avif>; rel=preload; as=image; fetchpriority=high')).toEqual({
      ok: true,
    });
  });

  it('accepts modulepreload (not treated as preload)', () => {
    expect(validateLink('</a.js>; rel=modulepreload; as=script; crossorigin')).toEqual({
      ok: true,
    });
  });

  it('accepts relations that do not require a destination', () => {
    expect(validateLink('</next>; rel=next')).toEqual({ ok: true });
    expect(validateLink('</prev>; rel=prev')).toEqual({ ok: true });
    expect(validateLink('<https://cdn.example.com>; rel=preconnect')).toEqual({ ok: true });
    expect(validateLink('</a>; rel=dns-prefetch')).toEqual({ ok: true });
    expect(validateLink('</style.css>; rel=stylesheet')).toEqual({ ok: true });
  });

  it('accepts a quoted multi-relation value', () => {
    expect(validateLink('</x>; rel="preload prefetch"; as=image')).toEqual({ ok: true });
  });

  it('accepts crossorigin as a flag or with a value', () => {
    expect(validateLink('</font.woff2>; rel=preload; as=font; crossorigin')).toEqual({
      ok: true,
    });
    expect(validateLink('</font.woff2>; rel=preload; as=font; crossorigin=anonymous')).toEqual({
      ok: true,
    });
    expect(
      validateLink('</font.woff2>; rel=preload; as=font; crossorigin=use-credentials'),
    ).toEqual({ ok: true });
  });

  it('accepts type and freeform pass-through parameters', () => {
    expect(validateLink('</a.css>; rel=preload; as=style; type=text/css')).toEqual({
      ok: true,
    });
    expect(
      validateLink('</feed>; rel=alternate; type=application/rss+xml; title=My Feed'),
    ).toEqual({ ok: true });
    expect(validateLink('</a.css>; rel=preload; as=style; nopush')).toEqual({ ok: true });
  });

  it('accepts multiple comma-separated link-values', () => {
    expect(
      validateLink('</a.css>; rel=preload; as=style, </b.js>; rel=preload; as=script'),
    ).toEqual({ ok: true });
  });

  it('passes wide/dynamic strings unchecked semantics still validate', () => {
    // sanity: a plainly valid dynamic value validates true
    const dynamic: string = '</z.css>; rel=preload; as=style';
    expect(validateLink(dynamic)).toEqual({ ok: true });
  });
});

describe('validateLink — structural errors', () => {
  it('rejects empty input', () => {
    expect(issue('')).toBe('Link must contain at least one link-value');
  });

  it('rejects a link-value without an opening bracket', () => {
    expect(issue('style.css; rel=preload; as=style')).toBe(
      'link-value must start with "<" — got "style.css; rel=preload; as=style"',
    );
  });

  it('rejects a missing closing bracket', () => {
    expect(issue('</style.css; rel=preload; as=style')).toBe('missing ">" after the URI');
  });

  it('rejects an empty URI', () => {
    expect(issue('<>; rel=preload; as=style')).toBe(
      'the URI between "<" and ">" must not be empty',
    );
  });

  it('rejects a space inside the URI', () => {
    expect(issue('<a b.css>; rel=preload; as=style')).toBe(
      'invalid character " " in the URI "a b.css" — a link target must not contain spaces or angle brackets',
    );
  });
});

describe('validateLink — separator errors', () => {
  it('rejects a semicolon without a following space', () => {
    expect(issue('</a.css>;rel=preload')).toBe(
      'parameters are separated by "; " (semicolon + space) — found ";rel=preload"',
    );
  });

  it('rejects a doubled semicolon (empty parameter)', () => {
    expect(issue('</a.css>; rel=preload;; as=style')).toBe(
      'empty parameter — remove the doubled ";"',
    );
  });

  it('rejects a stray semicolon+space (empty parameter)', () => {
    expect(issue('</a.css>; rel=preload; ; as=style')).toBe(
      'empty parameter — remove the stray ";"',
    );
  });

  it('rejects extra whitespace between parameters', () => {
    expect(issue('</a.css>; rel=preload;  as=style')).toBe(
      'parameters are separated by exactly "; " (one space) — extra whitespace before " as=style"',
    );
  });
});

describe('validateLink — per-parameter errors', () => {
  it('rejects a bad as value with the enum', () => {
    expect(issue('</style.css>; rel=preload; as=stylesheet')).toBe(
      'as must be one of audio, document, embed, fetch, font, image, object, script, style, track, video, worker — got "stylesheet"',
    );
  });

  it('rejects a bad crossorigin value', () => {
    expect(issue('</a.js>; rel=preload; as=script; crossorigin=whatever')).toBe(
      'crossorigin must be "anonymous" or "use-credentials" — got "whatever"',
    );
  });

  it('rejects a bad fetchpriority value', () => {
    expect(issue('</a.css>; rel=preload; as=style; fetchpriority=medium')).toBe(
      'fetchpriority must be "high", "low" or "auto" — got "medium"',
    );
  });

  it('rejects a malformed type', () => {
    expect(issue('</a.css>; rel=preload; as=style; type=text')).toBe(
      'type must be a MIME type like "text/css" — got "text"',
    );
  });

  it('rejects an invalid relation charset', () => {
    expect(issue('</a.css>; rel=Preload')).toBe(
      'invalid character "P" in relation type "Preload" — relation types are lowercase letters, digits, "-" and "."',
    );
  });

  it('rejects an unknown parameter with the known set', () => {
    expect(issue('</a.css>; rel=preload; as=style; foo=bar')).toBe(
      'unknown parameter "foo=bar" — expected rel, as, crossorigin, fetchpriority, type, title, media, hreflang, imagesrcset, imagesizes, integrity or nopush',
    );
  });

  it('suggests canonical casing for a miscased known parameter', () => {
    expect(issue('</a.css>; Rel=preload; as=style')).toBe(
      'parameter names use canonical casing — write "rel", not "Rel"',
    );
  });

  it('rejects a valued parameter given with no value', () => {
    expect(issue('</a.css>; rel')).toBe('"rel" requires a value — write "rel=…"');
  });

  it('rejects a duplicate parameter by canonical key', () => {
    expect(issue('</a.css>; rel=preload; as=style; as=script')).toBe('duplicate parameter "as"');
  });
});

describe('validateLink — cross-parameter requirements', () => {
  it('requires rel in every link-value', () => {
    expect(issue('</a.css>; as=style')).toBe('link-value requires a "rel" parameter');
    expect(issue('</a.css>')).toBe('link-value requires a "rel" parameter');
  });

  it('requires as when rel names preload', () => {
    expect(issue('</style.css>; rel=preload')).toBe(
      '"rel=preload" requires an "as" parameter (the browser needs the destination to prioritize the fetch)',
    );
    expect(issue('</x>; rel="preload prefetch"')).toBe(
      '"rel=preload" requires an "as" parameter (the browser needs the destination to prioritize the fetch)',
    );
  });

  it('checks per-parameter errors before cross rules', () => {
    // bad as value wins over the (also-missing) nothing; ensures order
    expect(issue('</a.css>; rel=preload; as=bogus')).toBe(
      'as must be one of audio, document, embed, fetch, font, image, object, script, style, track, video, worker — got "bogus"',
    );
  });

  it('reports the first failing link-value in order', () => {
    expect(issue('</a.css>; rel=preload; as=style, badvalue; rel=next')).toBe(
      'link-value must start with "<" — got "badvalue; rel=next"',
    );
  });
});

describe('validateLink — control characters (header-injection screen)', () => {
  const CTL = 'value must not contain control characters — header-injection risk';

  it('rejects CR/LF, NUL and tab before any other rule', () => {
    expect(validateLink('</a.css>; rel=preload; as=style\r\nX: y')).toMatchObject({
      ok: false,
      error: { message: CTL },
    });
    expect(validateLink('</a.css>; rel=preload; as=style ')).toMatchObject({
      ok: false,
      error: { message: CTL },
    });
    expect(validateLink('</a.css>; rel=preload; as=style\t')).toMatchObject({
      ok: false,
      error: { message: CTL },
    });
  });
});

// ── stable programmatic codes (never appear in compiler output) ─────────────

describe('error codes are stable', () => {
  const cases: Array<[string, string]> = [
    ['</a.css>; rel=preload; as=style\r\nX: y', 'control-character'],
    ['style.css; rel=preload; as=style', 'missing-bracket'],
    ['</style.css>; rel=preload', 'preload-requires-as'],
    ['</a.css>; as=style', 'missing-rel'],
    ['</style.css>; rel=preload; as=stylesheet', 'invalid-as'],
    ['</a.css>; rel=preload; as=style; foo=bar', 'unknown-parameter'],
    ['</a.css>; rel=preload; as=style; as=script', 'duplicate-parameter'],
    ['</a.css>; rel=Preload', 'invalid-relation-character'],
  ];

  it.each(cases)('validateLink(%j).error.code === %j', (input, expected) => {
    expect(code(input)).toBe(expected);
  });
});

// ── type/runtime parity: identical messages returned at runtime ─────────────

describe('type-level ↔ runtime parity (exact messages)', () => {
  const parity: Array<[string, string]> = [
    [
      '</a.css>; rel=preload; as=style\r\nX: y',
      'value must not contain control characters — header-injection risk',
    ],
    [
      'style.css; rel=preload; as=style',
      'link-value must start with "<" — got "style.css; rel=preload; as=style"',
    ],
    [
      '</style.css>; rel=preload',
      '"rel=preload" requires an "as" parameter (the browser needs the destination to prioritize the fetch)',
    ],
    [
      '</style.css>; rel=preload; as=stylesheet',
      'as must be one of audio, document, embed, fetch, font, image, object, script, style, track, video, worker — got "stylesheet"',
    ],
    [
      '</a.css>; rel=preload; as=style; foo=bar',
      'unknown parameter "foo=bar" — expected rel, as, crossorigin, fetchpriority, type, title, media, hreflang, imagesrcset, imagesizes, integrity or nopush',
    ],
    ['</a.css>; rel=preload; as=style; as=script', 'duplicate parameter "as"'],
    ['</a.css>; as=style', 'link-value requires a "rel" parameter'],
    [
      '</a.js>; rel=preload; as=script; crossorigin=whatever',
      'crossorigin must be "anonymous" or "use-credentials" — got "whatever"',
    ],
    [
      '<a b.css>; rel=preload; as=style',
      'invalid character " " in the URI "a b.css" — a link target must not contain spaces or angle brackets',
    ],
  ];

  it.each(parity)('validateLink(%j) === type message', (input, message) => {
    expect(issue(input)).toBe(message);
  });
});
