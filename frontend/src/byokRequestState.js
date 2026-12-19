/** Whether a Diagnose/Scan request attempted to use a BYOK key (#123 regression).
 *
 * Extracted out of App.jsx so this is unit-testable under the project's
 * plain `node --test` runner, which cannot import a .jsx file directly.
 *
 * Before BYOK moved server-side/per-provider, this was a single boolean
 * state (`byokApiKey`). That state was removed, but 5 call sites in
 * App.jsx kept referencing it directly -- `Boolean(byokApiKey.trim())` --
 * which threw `ReferenceError: byokApiKey is not defined` and crashed the
 * success handler for every Diagnose/Scan/follow-up call (capture and
 * investigation), discarding a backend answer that had already come back
 * 200. Found by Cat QA's headed regression pass on the live deploy.
 *
 * `byok_sent` is a boolean only (never the key itself) -- it exists so the
 * "Narrated by" label can refuse to claim Stub for a request that really
 * attempted a BYOK provider (#84). This is "attempted", not "used": the
 * backend can still refuse the key (get_byok_client raises when
 * PARSECAT_ALLOW_BYOK is off, app/llm/__init__.py), so a true byok_sent
 * doesn't prove a user key actually ran. That's the safe direction here,
 * since byok_sent only ever suppresses the Stub label -- it never adds a
 * claim of its own (Arch review on #123). A request attempted BYOK when
 * the currently selected provider is BYOK-capable AND either a one-off
 * key was typed for it, or (per _resolve_byok in routes.py, which falls
 * through to the saved key when none is typed) that provider has a saved
 * account key.
 */
export function byokWasSent(provider, byokProviderIds, byokDrafts, byokStatus) {
  if (!byokProviderIds.has(provider)) return false;
  const draft = byokDrafts[provider];
  if (draft && draft.apiKey.trim()) return true;
  return Boolean(byokStatus[provider]?.configured);
}
