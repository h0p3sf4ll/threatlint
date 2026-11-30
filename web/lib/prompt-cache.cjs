'use strict';

/**
 * Prompt-cache breakpoints for Claude Messages requests. Pure functions: they never mutate their input,
 * so the history a tool loop keeps stays exactly what the model returned (thinking blocks included).
 *
 * The cache prefix renders tools, then system, then messages. One breakpoint on the system block caches the
 * tools and the system prompt together; a second on the last block of the newest user message caches the
 * conversation so far. That is two of the four breakpoints a request may carry, with the default 5-minute TTL.
 * Only block-level markers are used: Bedrock's legacy Messages endpoint rejects top-level automatic caching.
 * Never use these on OpenAI-compatible, Codex, Copilot or LM Studio requests.
 */

/** What model-catalog's anthropicBaseUrl returns when no gateway (ANTHROPIC_BASE_URL) is configured. */
const DIRECT_ANTHROPIC_API = 'https://api.anthropic.com';

const ephemeral = () => ({ type: 'ephemeral' });

/** The system prompt as one cached text block, its text byte-for-byte unchanged. Empty text is returned as is. */
function cachedSystem(text) {
  if (typeof text !== 'string' || !text) return text;
  return [{ type: 'text', text, cache_control: ephemeral() }];
}

/**
 * Whether a block has content a marker may sit on. The API rejects cache_control on an empty text block, and a
 * silent Bash command or a Read past the end of a file returns '', so an empty tool result is treated the same:
 * a text block with empty text, and a tool result whose content is missing, '', or a list of only empty blocks.
 */
function hasContent(block) {
  if (!block || typeof block !== 'object') return false;
  if (block.type === 'text') return typeof block.text === 'string' && block.text !== '';
  if (block.type !== 'tool_result') return true;
  const { content } = block;
  if (typeof content === 'string') return content !== '';
  return Array.isArray(content) && content.some(hasContent);
}

/**
 * A new message array whose newest user message is a copy with cache_control on its last non-empty block (a
 * string content becomes one text block). Every other message, and every other block, is the same reference.
 * When the last message is not a user message or has no non-empty block, the copy carries no marker.
 */
function withConversationBreakpoint(messages) {
  const result = [...messages];
  const last = result.at(-1);
  if (!last || last.role !== 'user') return result;
  const { content } = last;
  if (typeof content === 'string') {
    if (!content) return result;
    result[result.length - 1] = {
      ...last,
      content: [{ type: 'text', text: content, cache_control: ephemeral() }],
    };
  } else if (Array.isArray(content)) {
    const index = content.findLastIndex(hasContent);
    if (index < 0) return result;
    const marked = [...content];
    marked[index] = { ...content[index], cache_control: ephemeral() };
    result[result.length - 1] = { ...last, content: marked };
  }
  return result;
}

/**
 * Whether a first-turn HTTP 400 may be retried once without cache_control: on Bedrock, and on any base URL that
 * is not the direct Anthropic API (a gateway, or no baseUrl, where the SDK may still pick ANTHROPIC_BASE_URL).
 * The same comparison model-catalog uses to name a gateway.
 */
function cacheFallbackAllowed({ baseUrl, bedrock = false } = {}) {
  return Boolean(bedrock) || baseUrl !== DIRECT_ANTHROPIC_API;
}

module.exports = {
  DIRECT_ANTHROPIC_API,
  cachedSystem,
  withConversationBreakpoint,
  cacheFallbackAllowed,
};
