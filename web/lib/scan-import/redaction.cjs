'use strict';

/**
 * Redaction of untrusted scan evidence: secret values in text, credential headers in raw HTTP messages,
 * and user-supplied supporting evidence are reduced to a length and a character class before any
 * report, prompt, ticket or sandbox event sees them. It stays beside the scan-report import it was
 * written for and requires only clip from the shared vocabulary, so the runtime sandbox and ticket
 * ingestion load it without the rest of the import.
 */

const { clip } = require('./vocabulary.cjs');

// ── Redaction ────────────────────────────────────────────────────────────────

function charClass(value) {
  if (/^\d+$/.test(value)) return 'digits';
  if (/^[0-9a-f]+$/i.test(value)) return 'hex';
  if (/^[A-Za-z0-9]+$/.test(value)) return 'alphanumeric';
  if (/^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]*$/.test(value)) return 'JWT-like';
  if (/^[A-Za-z0-9+/]+=*$/.test(value)) return 'base64';
  if (/^[A-Za-z0-9_-]+=*$/.test(value)) return 'base64url';
  return 'mixed printable';
}
/** A secret is kept only as its length and character class. */
const describeSecret = value => {
  const text = String(value ?? '').trim();
  return text ? `<redacted: ${text.length} chars, ${charClass(text)}>` : '<redacted: empty>';
};

// Port of dast.py redact_text, keeping the key name and describing the value instead of dropping it.
const SECRET_VALUES = [
  [
    /-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?(?:-----END [A-Z ]*PRIVATE KEY-----|$)/g,
    () => '<redacted private key>',
  ],
  [
    /\b(Bearer|Basic|Token)\s+([A-Za-z0-9._~+/=-]{8,})/g,
    (_m, scheme, value) => `${scheme} ${describeSecret(value)}`,
  ],
  [
    /\b(password|passwd|pwd|secret|token|api[_-]?key|access[_-]?key|client[_-]?secret|auth)("?\s*[:=]\s*"?)([^\s"'&<,;]{3,})/gi,
    (_m, key, sep, value) => `${key}${sep}${describeSecret(value)}`,
  ],
  [
    /\b([a-z][a-z0-9+.-]*:\/\/[^:/\s@]+:)([^@\s/]+)@/gi,
    (_m, prefix, value) => `${prefix}${describeSecret(value)}@`,
  ],
  [
    /\b(?:sk-[\w-]{12,}|ghp_[\w]{20,}|github_pat_[\w]{20,}|AKIA[0-9A-Z]{16}|AIza[0-9A-Za-z_-]{35}|xox[abprs]-[\w-]{10,})/g,
    match => describeSecret(match),
  ],
];
function redactText(text) {
  let result = String(text ?? '');
  for (const [pattern, replace] of SECRET_VALUES) result = result.replace(pattern, replace);
  return result;
}

const SENSITIVE_HEADER =
  /^(?:proxy-)?authorization$|^x-api-key$|^x-auth-token$|^x-(?:csrf|xsrf)-token$|token|secret|session|api-?key/i;
function redactHeader(name, value) {
  if (/^set-cookie$/i.test(name)) {
    const [pair, ...flags] = value.split(';');
    const eq = pair.indexOf('=');
    return `${name}: ${eq < 0 ? describeSecret(pair) : `${pair.slice(0, eq).trim()}=${describeSecret(pair.slice(eq + 1))}`}${flags.length ? `;${flags.join(';')}` : ''}`;
  }
  if (/^cookie$/i.test(name))
    return `${name}: ${value
      .split(';')
      .map(part => {
        const eq = part.indexOf('=');
        return eq < 0
          ? describeSecret(part)
          : `${part.slice(0, eq).trim()}=${describeSecret(part.slice(eq + 1))}`;
      })
      .join('; ')}`;
  if (/^(?:proxy-)?authorization$/i.test(name)) {
    const space = value.indexOf(' ');
    return `${name}: ${space > 0 ? `${value.slice(0, space)} ${describeSecret(value.slice(space + 1))}` : describeSecret(value)}`;
  }
  if (SENSITIVE_HEADER.test(name)) return `${name}: ${describeSecret(value)}`;
  return `${name}: ${redactText(value)}`;
}

/** Splits a raw HTTP message into its start line, headers, and body. */
function splitHttp(raw) {
  const text = String(raw ?? '').replaceAll('\r\n', '\n');
  const blank = text.indexOf('\n\n');
  const head = blank < 0 ? text : text.slice(0, blank);
  const lines = head.split('\n');
  const headers = [];
  for (const line of lines.slice(1)) {
    const colon = line.indexOf(':');
    if (colon > 0) headers.push([line.slice(0, colon).trim(), line.slice(colon + 1).trim()]);
  }
  return {
    start: lines[0] || '',
    headers,
    body: blank < 0 ? '' : text.slice(blank + 2),
    looksHttp: /^(?:[A-Z]+ \S+ HTTP\/|HTTP\/\d)/.test(lines[0] || ''),
  };
}

/** Raw request/response with Authorization, Cookie, Set-Cookie (and token-like) values reduced to name, length, class. */
function redactHttp(raw, limit) {
  const message = splitHttp(raw);
  if (!message.looksHttp) return clip(redactText(raw), limit);
  const head = [
    redactText(message.start),
    ...message.headers.map(([name, value]) => redactHeader(name, value)),
  ].join('\n');
  return clip(`${head}${message.body ? `\n\n${redactText(message.body)}` : ''}`, limit);
}

function redactEvidenceText(text) {
  return redactText(
    String(text || '').replace(/^([\w-]+):[ \t]*(.+)$/gm, (line, name, value) =>
      /^(?:cookie|set-cookie)$/i.test(name) || SENSITIVE_HEADER.test(name)
        ? redactHeader(name, value)
        : line,
    ),
  );
}

module.exports = { describeSecret, redactText, splitHttp, redactHttp, redactEvidenceText };
