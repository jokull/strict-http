/**
 * The canonical result shapes for the runtime engine — zod-safeParse-style
 * tagged unions instead of throws on the reading path.
 *
 * `message` is the parity artifact: byte-identical to the type-level
 * diagnostic, pinned by every grammar's parity tests. `code` is stable
 * runtime-only enrichment (kebab-case rule ids) for programmatic handling —
 * branching, i18n, telemetry — and never appears in compiler output.
 */

export interface HeaderIssue {
  /** Stable kebab-case rule id, e.g. 'samesite-none-requires-secure'. */
  code: string;
  /** Byte-identical to the compile-time diagnostic for the same defect. */
  message: string;
}

/** Validators return no data — just the verdict. */
export type ValidationResult = { ok: true } | { ok: false; error: HeaderIssue };

/** safeParse-style operations return the parsed value or the issue. */
export type Result<T> = { ok: true; value: T } | { ok: false; error: HeaderIssue };

export const ok: ValidationResult = { ok: true };

export const fail = (code: string, message: string): ValidationResult => ({
  ok: false,
  error: { code, message },
});
