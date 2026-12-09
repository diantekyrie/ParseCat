import { test } from "node:test";
import assert from "node:assert/strict";
import { byokWasSent } from "./byokRequestState.js";

const BYOK_IDS = new Set(["anthropic", "openai", "grok", "openrouter"]);

test("not BYOK-capable provider (Stub) never reports BYOK sent", () => {
  assert.equal(
    byokWasSent("stub", BYOK_IDS, { stub: { apiKey: "whatever", model: "" } }, { stub: { configured: true } }),
    false,
  );
});

test("BYOK-capable provider with a typed draft key reports sent", () => {
  assert.equal(
    byokWasSent("anthropic", BYOK_IDS, { anthropic: { apiKey: "sk-ant-abc", model: "" } }, {}),
    true,
  );
});

test("BYOK-capable provider with only a saved account key reports sent", () => {
  assert.equal(
    byokWasSent(
      "openrouter", BYOK_IDS,
      { openrouter: { apiKey: "", model: "" } },
      { openrouter: { configured: true, model: null } },
    ),
    true,
  );
});

test("BYOK-capable provider with neither a draft nor a saved key reports not sent", () => {
  assert.equal(
    byokWasSent("grok", BYOK_IDS, { grok: { apiKey: "  ", model: "" } }, { grok: { configured: false } }),
    false,
  );
});

test("missing drafts/status entries for the provider default to not sent", () => {
  assert.equal(byokWasSent("openai", BYOK_IDS, {}, {}), false);
});

test("a saved key for a DIFFERENT provider doesn't leak into the selected one", () => {
  assert.equal(
    byokWasSent(
      "anthropic", BYOK_IDS,
      {},
      { anthropic: { configured: false }, openrouter: { configured: true } },
    ),
    false,
  );
});
