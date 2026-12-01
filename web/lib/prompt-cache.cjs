'use strict';

/**
 * Prompt-cache breakpoints for Claude Messages requests. Pure functions: they never mutate their input,
 * so the history a tool loop keeps stays exactly what the model returned (thinking blocks included).
 *
 * The cache prefix renders tools, then system, then messages. One breakpoint on the system block caches the
 * tools and the system prompt together; a second on the last non-empty block of the newest user message caches
 * the conversation so far. That is two of the four breakpoints a request may carry, with the default 5-minute TTL.
 * A user message is spelled the same way on every turn (a non-empty string as one text block), so with
 * cache_control removed each request's messages start with the previous request's messages, unchanged.
 * Only block-level markers are used: Bedrock's legacy Messages endpoint rejects top-level automatic caching.
 * Never use these on OpenAI-compatible, Codex, Copilot or LM Studio requests.
 *
 * src/threatlint/claude_api.py holds the Python twins of these helpers: _cached_system, _has_content,
 * _as_text_block_message, _cached_messages and _cache_fallback_allowed. Change both sides together.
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

/** A user message whose content is a non-empty string, as a copy holding one text block; any other message as is. */
function asTextBlockMessage(message) {
  const { role, content } = message ?? {};
  if (role !== 'user' || typeof content !== 'string' || !content) return message;
  return { ...message, content: [{ type: 'text', text: content }] };
}

/**
 * The messages of a cached request, as a new array: every user message whose content is a non-empty string is a
 * copy holding one text block, and the newest user message is a copy with cache_control on its last non-empty
 * block. Every other message, and every other block, is the same reference; an empty string stays a string.
 * When the last message is not a user message or has no non-empty block, nothing carries a marker.
 */
function cachedMessages(messages) {
  const result = messages.map(asTextBlockMessage);
  const last = result.at(-1);
  if (!last || last.role !== 'user' || !Array.isArray(last.content)) return result;
  const index = last.content.findLastIndex(hasContent);
  if (index < 0) return result;
  const marked = [...last.content];
  marked[index] = { ...last.content[index], cache_control: ephemeral() };
  result[result.length - 1] = { ...last, content: marked };
  return result;
}

/**
 * Whether a first-turn HTTP 400 or 422 may be retried once without cache_control: on Bedrock, and on any base URL
 * that is not the direct Anthropic API (a gateway, or no baseUrl, where the SDK may still pick ANTHROPIC_BASE_URL).
 * The same comparison model-catalog uses to name a gateway.
 */
function cacheFallbackAllowed({ baseUrl, bedrock = false } = {}) {
  return Boolean(bedrock) || baseUrl !== DIRECT_ANTHROPIC_API;
}

module.exports = {
  DIRECT_ANTHROPIC_API,
  cachedSystem,
  cachedMessages,
  cacheFallbackAllowed,
};
