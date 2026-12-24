'use strict';

/**
 * Credential redaction of a review report against the checkout it was written from. A model is told never to
 * print a secret; redactSecrets removes any credential-like value from the flagged file, its directory and the
 * finding's evidence that appears in the report anyway. The AVIT review and the DefectDojo/SonarQube review batches
 * use it. src/threatlint/avit_redaction.py is the headless runner's copy of these rules, and
 * web/tests/fixtures/checkout-redaction-cases.json holds the cases both must redact identically.
 */

const fs = require('node:fs');
const path = require('node:path');

// Provider token shapes, wherever they appear: OpenAI, GitHub and AWS keys, an Okta API token (00 and 40 more
// characters) and a JWT, which is what an Okta OAuth access token is.
const KNOWN_TOKENS =
  /\b(?:sk-[A-Za-z0-9_-]{16,}|ghp_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|AKIA[A-Z0-9]{16})\b|\b00(?=[A-Za-z0-9_-]{0,39}[A-Za-z])[A-Za-z0-9_-]{40}(?![A-Za-z0-9_-])|\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}/g;
// A run of token characters that is not a JWT's first part, since the two dotted parts do not follow it.
const NO_JWT =
  /(?<![A-Za-z0-9_-])[A-Za-z0-9_-]{11,}(?![A-Za-z0-9_-])(?!\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,})/g;
// Source in these languages names a variable with an unquoted value; elsewhere (XML, YAML, .properties, .env, shell)
// an unquoted value is the literal itself.
const CODE_FILE =
  /\.(?:[cm]?[jt]sx?|pyi?|java|kts?|scala|groovy|cs|vb|go|rs|rb|php|swift|dart|c|cc|cpp|cxx|h|hpp|m|mm)$/i;
// A key, element or attribute name that holds a credential. (?<![a-z])pass(?![a-z]) is DB_PASS, not bypass.
const CREDENTIAL_NAME =
  '(?:password|passwd|passphrase|(?<![a-z])pass(?![a-z])|pwd|secret|token|api[_-]?key|access[_-]?key' +
  '|private[_-]?key|credential|authorization)';
const CREDENTIAL = new RegExp(CREDENTIAL_NAME, 'i');
// A credential-named key anywhere in a line, then its value: password: x, "client_secret": "x", ?password=x&,
// Password=x; in a connection string, password="x" as an XML attribute.
const NAMED_VALUE = new RegExp(
  '(?<![\\w.-])[\\w.-]{0,64}' +
    CREDENTIAL_NAME +
    '[\\w.-]{0,64}["\']?\\s*(?::=|={1,3}|:)\\s*(?:"([^"\\r\\n]*)"|\'([^\'\\r\\n]*)\'|([^\\s"\'#,;&<>]+))',
  'gi',
);
// The credential after an HTTP authorization scheme: Authorization: Bearer <token>, SSWS <Okta API token>.
const AUTH_SCHEME = /\b(?:bearer|basic|ssws)[ \t]+([A-Za-z0-9._~+/=-]{8,})/gi;
// Attributes start with whitespace, so a tag name and its attributes never overlap, and an attribute name is
// tried once per word: a long word run after "<" cannot make a pattern backtrack quadratically.
const XML_ELEMENT = /<([A-Za-z_][\w.:-]*)((?:\s[^<>]*)?)>([^<]*)<\/\1\s*>/g;
const XML_TAG = /<[A-Za-z_][\w.:-]*((?:\s[^<>]*?)?)\/?>/g;
const XML_ATTRIBUTE = /(?<![\w.:-])[\d.:-]*([A-Za-z_][\w.:-]*)\s*=\s*(?:"([^"]*)"|'([^']*)')/g;
const NAME_ATTRIBUTES = new Set(['name', 'key', 'id', 'property', 'param']);
// A JMeter HTTP argument or header: the credential's name and its value are sibling properties of one elementProp.
const JMETER_BLOCK =
  /<elementProp\b([^<>]*)>((?:(?!<elementProp\b|<\/elementProp>)[\s\S])*)<\/elementProp>/g;
const JMETER_PROPERTY = /<stringProp\s+name="[^"]*\.(name|value)"\s*>([^<]*)<\/stringProp>/g;
// A reference to a credential, not the credential: ${VAR}, {{ var }}, $(VAR), %(var)s, $VAR, %VAR%, a YAML tag.
const REFERENCE =
  /[\s/\\<>`]|\$\{|\{\{|\}\}|\$\(|%\(|%\{|\[REDACTED\]|^\$[A-Za-z_][A-Za-z0-9_]*$|^%[A-Za-z_][A-Za-z0-9_]*%$|^!/;

/** The XML entities a JMeter plan or other XML file writes around a value; the report may quote either form. */
function unescapeXml(text) {
  return text
    .replaceAll('&quot;', '"')
    .replaceAll('&apos;', "'")
    .replaceAll('&lt;', '<')
    .replaceAll('&gt;', '>')
    .replaceAll('&#34;', '"')
    .replaceAll('&#39;', "'")
    .replaceAll('&amp;', '&');
}

/** A named credential's value: six or more characters with a letter and a digit or symbol, not a reference. */
const plausible = value =>
  value.length >= 6 &&
  /[A-Za-z]/.test(value) &&
  /[^A-Za-z_.-]/.test(value) &&
  !REFERENCE.test(value);

/** Any value of 16 or more characters with a letter and a digit and no path separator or space. */
const long = value =>
  value.length >= 16 && /[0-9]/.test(value) && /[A-Za-z]/.test(value) && !/[\s/]/.test(value);

/** Whether a tag's name, key, id, property or param attribute names a credential. */
const named = attributes =>
  [...attributes.matchAll(XML_ATTRIBUTE)].some(
    ([, name, double, single]) =>
      NAME_ATTRIBUTES.has(name.toLowerCase()) && CREDENTIAL.test(double || single || ''),
  );

/**
 * The known tokens in the text. The JWT part of the pattern would try each "eyJ" of a long run up to the run's end,
 * so one that cannot start a JWT is made another letter for the search.
 */
const knownTokens = source =>
  [...source.replace(NO_JWT, run => run.replaceAll('eyJ', 'eyK')).matchAll(KNOWN_TOKENS)].map(
    match => source.slice(match.index, match.index + match[0].length),
  );

/** Whether an index of line is inside a string; the indexes asked for ascend, so the line is read once. */
function stringTest(line) {
  const open = { '"': false, "'": false, '`': false };
  let read = 0;
  return index => {
    for (; read < index; read++)
      if (Object.hasOwn(open, line[read])) open[line[read]] = !open[line[read]];
    return Object.values(open).includes(true);
  };
}

/** Credentials in authorization headers, credential-named keys, and XML elements and attributes. */
function structuredCandidates(line, code) {
  const found = [...line.matchAll(AUTH_SCHEME)]
    .map(match => match[1])
    .filter(value => /[A-Za-z]/.test(value) && /[0-9+/=]/.test(value));
  const inString = stringTest(line);
  for (const match of line.matchAll(NAMED_VALUE)) {
    let value;
    if (match[1] !== undefined || match[2] !== undefined) value = match[1] ?? match[2];
    else if (!code || inString(match.index)) value = match[3];
    else continue; // an unquoted name in source code is a variable or an expression
    if (plausible(value)) found.push(value);
  }
  for (const [, tag, attributes, content] of line.matchAll(XML_ELEMENT)) {
    const text = content.trim();
    if (CREDENTIAL.test(tag) || named(attributes)) {
      if (plausible(text)) found.push(text);
    } else if (!code && long(text)) found.push(text);
  }
  for (const [, attributes] of line.matchAll(XML_TAG)) {
    const isNamed = named(attributes);
    for (const [, name, double, single] of attributes.matchAll(XML_ATTRIBUTE)) {
      const value = double || single || '';
      if (isNamed && name.toLowerCase() === 'value' && plausible(value)) found.push(value);
      else if (!code && long(value)) found.push(value);
    }
  }
  return found;
}

/** The values of JMeter arguments and headers whose elementProp or name property names a credential. */
function jmeterValues(source) {
  const found = [];
  for (const [, attributes, body] of source.matchAll(JMETER_BLOCK)) {
    const properties = [...body.matchAll(JMETER_PROPERTY)].map(([, kind, text]) => [kind, text]);
    if (
      named(attributes) ||
      properties.some(([kind, text]) => kind === 'name' && CREDENTIAL.test(text))
    )
      for (const [kind, text] of properties)
        if (kind === 'value' && plausible(text.trim())) found.push(text.trim());
  }
  return found;
}

// A JS template can contain both a credential literal and a computed signature.
// Inspect its literal parts. Ambiguous or multiline syntax uses the existing assignment matcher.
function templateLiteralParts(line) {
  const template = /^\s*(?:(?:const|let|var)\s+)?["']?[\w.-]+["']?\s*[:=]\s*`([^`\\]*)`/.exec(line);
  if (!template) return null;
  const interpolation = /\$\{(?:[^{}"']|"[^"]*"|'[^']*')*\}/g;
  const parts = template[1].split(interpolation);
  if (parts.some(part => part.includes('${'))) return null;
  for (const [expression] of template[1].matchAll(interpolation)) {
    for (const literal of expression.matchAll(/"([^"]*)"|'([^']*)'/g))
      parts.push(literal[1] ?? literal[2]);
  }
  return parts;
}

// An unquoted Python call such as uuid.uuid4().hex[:8] is executable source.
// Limit this exception to call chains with no arguments and optional numeric indexing/slicing.
// Each space inside the brackets has one place to match, so a long run of slices cannot backtrack.
const COMPUTED_PYTHON_ASSIGNMENT =
  /^\s*(?:[A-Za-z_]\w*\.)*[A-Za-z_]\w*\s*=\s*(?:[A-Za-z_]\w*\.)*[A-Za-z_]\w*\(\s*\)(?:\.[A-Za-z_]\w*(?:\(\s*\))?|\[\s*(?:-?\d+\s*(?::\s*(?:-?\d+\s*)?)?|:\s*(?:-?\d+\s*)?)\])*\s*(?:#.*)?$/;
const PYTHON_CALL_ASSIGNMENT = /^\s*(\w+)\s*=\s*(?:[A-Za-z_]\w*\.)*[A-Za-z_]\w*\(/;
const PYTHON_CREDENTIAL_NAME = /secret|password|passwd|token|api_?key|credential/i;

/** Credential-like values in one file's text; file (its name) tells source code from data. */
function credentialValues(source, file) {
  const javascript = /\.[cm]?[jt]sx?$/i.test(file);
  const pythonSource = /\.pyi?$/i.test(file);
  const code = CODE_FILE.test(file);
  const values = new Set(knownTokens(source));
  for (const line of source.split(/\r?\n/)) {
    for (const variant of new Set([line, unescapeXml(line)]))
      for (const value of structuredCandidates(variant, code)) values.add(value);
    if (pythonSource && line.length <= 4096 && COMPUTED_PYTHON_ASSIGNMENT.test(line)) continue;
    const parts = javascript ? templateLiteralParts(line) : null;
    const candidates = parts
      ? parts.flatMap(part => part.match(/[^"'\s#,]{16,}/g) || [])
      : [line.match(/^\s*(?:#\s*)?["']?[\w.-]+["']?\s*[:=]\s*["']?([^"'\s#,]{16,})/)?.[1]];
    if (pythonSource && PYTHON_CREDENTIAL_NAME.test(PYTHON_CALL_ASSIGNMENT.exec(line)?.[1] ?? '')) {
      for (const literal of line.matchAll(/"([^"\\\n]{16,})"|'([^'\\\n]{16,})'/g))
        candidates.push(literal[1] || literal[2]);
    }
    for (const value of candidates) {
      if (value && /\d/.test(value) && /[A-Za-z]/.test(value) && !value.includes('/'))
        values.add(value);
    }
  }
  for (const variant of new Set([source, unescapeXml(source)]))
    for (const value of jmeterValues(variant)) values.add(value);
  return values;
}

/**
 * Replace any credential-like value from the flagged file, its directory, or the finding's evidence (the AVIT
 * attachment the reviewer was given) that appears in the report. The agent is told never to print secrets; this is
 * the enforcement.
 */
function redactSecrets(markdown, repo, filePath, evidence = '') {
  const target = filePath ? path.join(repo, filePath) : '';
  const files = new Set();
  if (target && fs.existsSync(target)) {
    files.add(target);
    for (const name of fs.readdirSync(path.dirname(target))) {
      const file = path.join(path.dirname(target), name);
      try {
        if (fs.statSync(file).isFile() && fs.statSync(file).size < 1024 * 1024) files.add(file);
      } catch {
        /* skip */
      }
    }
  }
  const values = new Set(evidence ? credentialValues(evidence, filePath || '') : []);
  for (const file of files)
    for (const value of credentialValues(fs.readFileSync(file, 'utf8'), file)) values.add(value);
  let redacted = markdown,
    count = 0;
  for (const value of [...values].sort((a, b) => b.length - a.length)) {
    if (redacted.includes(value)) {
      redacted = redacted.split(value).join('[REDACTED]');
      count++;
    }
  }
  return { markdown: redacted, count };
}

module.exports = { redactSecrets, credentialValues };
