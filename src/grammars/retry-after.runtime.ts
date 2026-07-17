/**
 * Runtime mirror of the type-level validator in ./retry-after.ts.
 *
 * Every rule, every message and the first-issue-wins ordering matches the
 * compile-time behavior of `RetryAfterIssue<S>` exactly. Dependency-free,
 * ES2022, no `Date` parsing — the IMF-fixdate is checked structurally, exactly
 * as `IsImfFixdate<S>` does at the type level.
 */

import { CTL_MESSAGE, hasCtl } from './ctl.runtime.js';
import type { ValidationResult } from './set-cookie.runtime.js';

const ok: ValidationResult = { valid: true };
const fail = (issue: string): ValidationResult => ({ valid: false, issue });

// ── character primitives ────────────────────────────────────────────────────

function isDigit(ch: string): boolean {
  return ch >= '0' && ch <= '9';
}

/** Non-empty and all ASCII digits. Mirrors internal.ts `IsAllDigits<S>`. */
function isAllDigits(s: string): boolean {
  if (s.length === 0) return false;
  for (let i = 0; i < s.length; i++) {
    if (!isDigit(s[i] as string)) return false;
  }
  return true;
}

/** Exactly `n` ASCII digits. Mirrors `IsNDigits<S, N>`. */
function isNDigits(s: string, n: number): boolean {
  if (s.length !== n) return false;
  for (let i = 0; i < s.length; i++) {
    if (!isDigit(s[i] as string)) return false;
  }
  return true;
}

/** True when `s` begins with an ASCII digit. Mirrors `StartsWithDigit<S>`. */
function startsWithDigit(s: string): boolean {
  return s.length > 0 && isDigit(s[0] as string);
}

/**
 * IMF-fixdate structural check, mirroring `IsImfFixdate<S>` / `IsCookieDate<S>`:
 * "Www, DD Mon YYYY HH:MM:SS GMT". No Date parsing.
 */
const WEEKDAYS = ['Mon', 'Tue', 'Wed', 'Thu', 'Fri', 'Sat', 'Sun'];
const MONTHS = [
  'Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun',
  'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec',
];

function isImfFixdate(d: string): boolean {
  // `${Weekday}, ${R1}`
  let r1: string | null = null;
  for (const w of WEEKDAYS) {
    const p = `${w}, `;
    if (d.startsWith(p)) {
      r1 = d.slice(p.length);
      break;
    }
  }
  if (r1 === null) return false;

  // R1 = `${DD} ${R2}` (DD up to first space)
  const sp1 = r1.indexOf(' ');
  if (sp1 === -1) return false;
  const DD = r1.slice(0, sp1);
  const r2 = r1.slice(sp1 + 1);
  if (!isNDigits(DD, 2)) return false;

  // R2 = `${MonthName} ${R3}`
  let r3: string | null = null;
  for (const m of MONTHS) {
    const p = `${m} `;
    if (r2.startsWith(p)) {
      r3 = r2.slice(p.length);
      break;
    }
  }
  if (r3 === null) return false;

  // R3 = `${Y} ${Time}` (Y up to first space)
  const sp2 = r3.indexOf(' ');
  if (sp2 === -1) return false;
  const Y = r3.slice(0, sp2);
  const time = r3.slice(sp2 + 1);
  if (!isNDigits(Y, 4)) return false;

  // Time = `${HH}:${MM}:${SS} GMT`
  if (!time.endsWith(' GMT')) return false;
  const hms = time.slice(0, time.length - ' GMT'.length);
  const c1 = hms.indexOf(':');
  if (c1 === -1) return false;
  const HH = hms.slice(0, c1);
  const rest = hms.slice(c1 + 1);
  const c2 = rest.indexOf(':');
  if (c2 === -1) return false;
  const MM = rest.slice(0, c2);
  const SS = rest.slice(c2 + 1);
  return isNDigits(HH, 2) && isNDigits(MM, 2) && isNDigits(SS, 2);
}

// ── public API ──────────────────────────────────────────────────────────────

/**
 * Runtime equivalent of `RetryAfterIssue<S>` — validates a Retry-After header
 * value and returns the first problem found (or `{ valid: true }`).
 */
export function validateRetryAfter(value: string): ValidationResult {
  if (hasCtl(value)) return fail(CTL_MESSAGE);
  if (value === '') return fail('Retry-After must be delta-seconds or an IMF-fixdate');
  if (isAllDigits(value)) return ok;
  if (startsWithDigit(value)) {
    return fail(`Retry-After delta-seconds must be a non-negative integer — got "${value}"`);
  }
  if (isImfFixdate(value)) return ok;
  return fail(
    `Retry-After must be delta-seconds (e.g. "120") or an IMF-fixdate like "Wed, 21 Oct 2026 07:28:00 GMT" — got "${value}"`,
  );
}
