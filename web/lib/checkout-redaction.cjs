'use strict';

/**
 * Credential redaction of a review report against the checkout it was written from. A model is told never to
 * print a secret; redactSecrets removes any credential-like value from the flagged file and its directory that
 * appears in the report anyway. The AVIT review and the DefectDojo/SonarQube review batches use it.
 */

const fs = require('node:fs');
const path = require('node:path');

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
const COMPUTED_PYTHON_ASSIGNMENT =
  /^\s*(?:[A-Za-z_]\w*\.)*[A-Za-z_]\w*\s*=\s*(?:[A-Za-z_]\w*\.)*[A-Za-z_]\w*\(\s*\)(?:\.[A-Za-z_]\w*(?:\(\s*\))?|\[\s*(?:-?\d+|(?:-?\d+)?\s*:\s*(?:-?\d+)?)\s*\])*\s*(?:#.*)?$/;
const PYTHON_CREDENTIAL_CALL =
  /^\s*\w*(?:secret|password|passwd|token|api_?key|credential)\w*\s*=\s*(?:[A-Za-z_]\w*\.)*[A-Za-z_]\w*\(/i;

/**
 * Replace any long, credential-like value from the flagged file (and its directory) that appears in the
 * report. The agent is told never to print secrets; this is the enforcement.
 */
function redactSecrets(markdown, repo, filePath) {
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
  const values = new Set();
  for (const file of files) {
    const javascript = /\.[cm]?[jt]sx?$/i.test(file);
    const pythonSource = /\.pyi?$/i.test(file);
    for (const line of fs.readFileSync(file, 'utf8').split(/\r?\n/)) {
      for (const token of line.match(
        /\b(?:sk-[A-Za-z0-9_-]{16,}|ghp_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|AKIA[A-Z0-9]{16})\b/g,
      ) || [])
        values.add(token);
      if (pythonSource && line.length <= 4096 && COMPUTED_PYTHON_ASSIGNMENT.test(line)) continue;
      const parts = javascript ? templateLiteralParts(line) : null;
      const candidates = parts
        ? parts.flatMap(part => part.match(/[^"'\s#,]{16,}/g) || [])
        : [line.match(/^\s*#?\s*["']?[\w.-]+["']?\s*[:=]\s*["']?([^"'\s#,]{16,})/)?.[1]];
      if (pythonSource && PYTHON_CREDENTIAL_CALL.test(line)) {
        for (const literal of line.matchAll(/"([^"\\\n]{16,})"|'([^'\\\n]{16,})'/g))
          candidates.push(literal[1] || literal[2]);
      }
      for (const value of candidates) {
        if (value && /\d/.test(value) && /[A-Za-z]/.test(value) && !value.includes('/'))
          values.add(value);
      }
    }
  }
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

module.exports = { redactSecrets };
