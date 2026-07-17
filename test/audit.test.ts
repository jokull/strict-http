import { describe, expect, it, vi } from 'vitest';
import {
  auditCacheControl,
  auditCsp,
  auditHeaderValue,
  auditLink,
  auditResponse,
  auditSetCookie,
  strictHeaders,
  strictResponse,
} from '../src/index.js';
import type { AuditFinding } from '../src/index.js';

const rules = (findings: AuditFinding[]) => findings.map((f) => f.rule);

describe('auditSetCookie', () => {
  it('returns no findings for a clean cookie', () => {
    expect(auditSetCookie('id=1; Secure; HttpOnly; Max-Age=3600')).toEqual([]);
  });

  it('reports grammar findings with engine=grammar and the real code as rule', () => {
    const findings = auditSetCookie('id=1; SameSite=None');
    expect(findings).toEqual([
      {
        severity: 'error',
        rule: 'samesite-none-requires-secure',
        engine: 'grammar',
        message: 'SameSite=None requires Secure — browsers reject SameSite=None cookies without it',
      },
    ]);
  });

  it('flags oversize name+value (4096 octet cap)', () => {
    const findings = auditSetCookie(`big=${'x'.repeat(5000)}`);
    expect(rules(findings)).toEqual(['size-limit']);
    expect(findings[0]?.engine).toBe('runtime');
  });

  it('flags a wrong Expires weekday', () => {
    // 21 Oct 2026 is a Wednesday
    const findings = auditSetCookie('id=1; Expires=Mon, 21 Oct 2026 07:28:00 GMT');
    expect(rules(findings)).toEqual(['expires-date']);
    expect(findings[0]?.message).toContain('is a Wed, not Mon');
  });

  it('flags a nonexistent date', () => {
    const findings = auditSetCookie('id=1; Expires=Mon, 30 Feb 2026 07:28:00 GMT');
    expect(rules(findings)).toEqual(['expires-date']);
    expect(findings[0]?.message).toContain('does not exist');
  });

  it('warns on the 400-day lifetime cap for Max-Age', () => {
    const findings = auditSetCookie('id=1; Max-Age=99999999');
    expect(findings).toEqual([
      expect.objectContaining({ rule: 'lifetime-cap', severity: 'warn', engine: 'runtime' }),
    ]);
  });

  it('accepts a correct weekday/date pair', () => {
    expect(auditSetCookie('id=1; Expires=Wed, 21 Oct 2026 07:28:00 GMT')).toEqual([]);
  });
});

describe('auditCacheControl', () => {
  it('warns on 32-bit delta-seconds overflow', () => {
    expect(rules(auditCacheControl('public, max-age=9999999999'))).toEqual([
      'delta-seconds-overflow',
    ]);
    expect(auditCacheControl('public, max-age=31536000')).toEqual([]);
  });
});

describe('auditCsp', () => {
  it('warns on low-entropy nonces', () => {
    const findings = auditCsp("script-src 'nonce-abc123'");
    expect(rules(findings)).toEqual(['nonce-entropy']);
    expect(auditCsp("script-src 'nonce-aGVsbG8td29ybGQtb2stZ28='")).toEqual([]);
  });

  it('warns on duplicate sources', () => {
    expect(rules(auditCsp("script-src 'self' 'self'"))).toEqual(['duplicate-source']);
  });
});

describe('auditLink', () => {
  it('flags unparseable absolute URLs', () => {
    const findings = auditLink('<https://exa mple.com>; rel=preload; as=style');
    // space in URI is a grammar error first
    expect(findings[0]?.engine).toBe('grammar');
    expect(auditLink('</ok.css>; rel=preload; as=style')).toEqual([]);
    expect(rules(auditLink('<https://:>; rel=preload; as=style'))).toEqual(['link-url']);
  });
});

describe('auditResponse', () => {
  it('cross-checks Content-Length against the body', () => {
    const findings = auditResponse({
      headers: { 'Content-Length': '5' },
      body: 'four',
    });
    expect(rules(findings)).toEqual(['content-length-mismatch']);
    expect(
      auditResponse({ headers: { 'Content-Length': '4' }, body: 'four' }),
    ).toEqual([]);
  });

  it('prefixes header-scoped findings with the header name', () => {
    const findings = auditResponse({ headers: { 'Set-Cookie': 'id=1; Max-Age=99999999' } });
    expect(findings[0]?.message).toMatch(/^Set-Cookie: Max-Age/);
  });

  it('warns when total header bytes exceed the proxy budget', () => {
    const findings = auditResponse({ headers: { 'X-Big': 'v'.repeat(20000) } });
    expect(rules(findings)).toEqual(['header-budget']);
  });
});

describe('audit option on composites', () => {
  it('strictHeaders warn mode logs runtime findings', () => {
    const spy = vi.spyOn(console, 'warn').mockImplementation(() => {});
    strictHeaders({ 'Set-Cookie': 'id=1; Max-Age=99999999' }, { audit: 'warn' });
    expect(spy).toHaveBeenCalledWith(expect.stringContaining('[strict-http] Set-Cookie: Max-Age'));
    spy.mockRestore();
  });

  it('strictResponse error mode throws on error-severity findings', () => {
    const headers: Record<string, string> = { 'Content-Length': '5' };
    expect(() => strictResponse('four', { headers }, { audit: 'error' })).toThrowError(
      'Content-Length is 5 but the body is 4 bytes',
    );
  });

  it('audit off (default) stays silent', () => {
    const spy = vi.spyOn(console, 'warn').mockImplementation(() => {});
    strictHeaders({ 'Set-Cookie': 'id=1; Max-Age=99999999' });
    expect(spy).not.toHaveBeenCalled();
    spy.mockRestore();
  });
});
