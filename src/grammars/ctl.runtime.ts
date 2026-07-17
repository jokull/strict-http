/**
 * Runtime mirror of the control-character screen in internal.ts
 * (`CtlChar` / `HeaderCtlChar` / `CtlMessage`).
 */

export const CTL_MESSAGE =
  'value must not contain control characters — header-injection risk';

/**
 * True when `s` contains a C0 control character or DEL. `allowTab` mirrors
 * `HeaderCtlChar` (RFC 9110 field-values may contain HTAB); grammars use the
 * strict form.
 */
export function hasCtl(s: string, allowTab = false): boolean {
  for (let i = 0; i < s.length; i++) {
    const code = s.charCodeAt(i);
    if (code === 0x09 && allowTab) continue;
    if (code < 0x20 || code === 0x7f) return true;
  }
  return false;
}
