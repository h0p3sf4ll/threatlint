'use strict';

/**
 * Reasoning effort levels each provider accepts. An empty or missing effort means "use the provider or model default",
 * so nothing is sent. Each provider's levels are the efforts of its descriptor in model-providers.cjs; keep
 * EFFORT_LEVELS in public/app.js in sync with them (tests/ui-shell-invariants.test.cjs compares the
 * #model-effort options with them).
 *
 * - Claude API / Bedrock: output_config.effort (with adaptive thinking so the higher levels take effect)
 * - Claude Code: --effort
 * - Codex CLI: -c model_reasoning_effort=...
 * - Gemini (OpenAI-compatible Chat Completions): reasoning_effort
 * - OpenAI Responses (Daybreak): reasoning.effort; Chat Completions (OpenAI, Copilot, LM Studio): reasoning_effort
 */
const { MODEL_PROVIDERS, modelProvider } = require('./model-providers.cjs');

const EFFORT_LEVELS = Object.freeze(
  Object.fromEntries(MODEL_PROVIDERS.map(provider => [provider, modelProvider(provider).efforts])),
);

/** Returns a valid effort for the provider, '' for the default, or null when the value is not accepted. */
function normalizeEffort(provider, value) {
  if (value === undefined || value === null || value === '') return '';
  if (typeof value !== 'string') return null;
  const effort = value.trim().toLowerCase();
  if (!effort) return '';
  // Own keys only: an inherited name such as 'constructor' is an unknown provider, not a lookup on Object.
  const levels = Object.hasOwn(EFFORT_LEVELS, provider) ? EFFORT_LEVELS[provider] : [];
  return levels.includes(effort) ? effort : null;
}

module.exports = { EFFORT_LEVELS, normalizeEffort };
