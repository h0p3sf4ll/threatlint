'use strict';

/**
 * Parsers for code-level findings, each built through codeFinding: DefectDojo, SonarQube, ticket exports,
 * Semgrep, Trivy, the SARIF family (plain SARIF, CodeSonar, Datadog SAIST and OWASP ABAP), the ABAP
 * scanner's XLSX and the scanner-neutral PDF. sarifSource and the probes detect() uses for DefectDojo
 * and SonarQube live here beside the parsers that read the same shapes.
 */

const crypto = require('node:crypto');
const { sourceEntry } = require('../scan-sources.cjs');
const {
  SEVERITIES,
  fail,
  clip,
  checkPath,
  norm,
  stripTags,
  cweOf,
  dateOf,
  savedWithin,
} = require('./vocabulary.cjs');
const { redactText, redactEvidenceText } = require('./redaction.cjs');
const abapChecks = require('../abap-checks.cjs');

const sample = rows =>
  Array.isArray(rows)
    ? rows.find(item => item && typeof item === 'object' && !Array.isArray(item))
    : null;
/** DefectDojo API v2 findings: {count, results: [...]} from /api/v2/findings/, or the results list itself. */
function dojoList(value) {
  const rows = Array.isArray(value)
    ? value
    : value && typeof value === 'object' && Array.isArray(value.results)
      ? value.results
      : null;
  const first = sample(rows);
  if (!first)
    return Array.isArray(value?.results) && 'count' in value && !rows.length ? rows : null;
  return typeof first.id === 'number' &&
    typeof first.title === 'string' &&
    first.severity !== undefined &&
    ['false_p', 'vuln_id_from_tool', 'numerical_severity', 'found_by', 'is_mitigated'].some(
      key => first[key] !== undefined,
    )
    ? rows
    : null;
}
/** SonarQube /api/issues/search or /api/hotspots/search JSON. */
function sonarLists(value) {
  if (!value || typeof value !== 'object' || Array.isArray(value)) return null;
  const issues = Array.isArray(value.issues) ? value.issues : null,
    hotspots = Array.isArray(value.hotspots) ? value.hotspots : null;
  if (!issues && !hotspots) return null;
  const issue = sample(issues),
    hotspot = sample(hotspots);
  const issueShape =
    issue &&
    typeof issue.key === 'string' &&
    issue.rule !== undefined &&
    issue.component !== undefined;
  const hotspotShape =
    hotspot &&
    typeof hotspot.key === 'string' &&
    hotspot.component !== undefined &&
    (hotspot.vulnerabilityProbability !== undefined ||
      hotspot.securityCategory !== undefined ||
      hotspot.ruleKey !== undefined);
  if (issueShape || hotspotShape)
    return { issues: issueShape ? issues : [], hotspots: hotspotShape ? hotspots : [] };
  return !issue && !hotspot && (value.paging || value.total !== undefined)
    ? { issues: [], hotspots: [] }
    : null;
}

// ── DefectDojo and SonarQube (code-level findings) ──────────────────────────

const DOJO_SEVERITY = {
  critical: 'CRITICAL',
  high: 'HIGH',
  medium: 'MEDIUM',
  low: 'LOW',
  info: 'INFO',
  informational: 'INFO',
};
const SONAR_SEVERITY = {
  blocker: 'CRITICAL',
  critical: 'HIGH',
  high: 'HIGH',
  major: 'MEDIUM',
  medium: 'MEDIUM',
  minor: 'LOW',
  low: 'LOW',
  info: 'INFO',
};
const lineOf = value => (/^\d{1,9}$/.test(String(value ?? '')) ? String(Number(value)) : '');
// Characters kept of a description or remediation.
const MAX_PROSE = 3000;
const cleaned = value => redactText(stripTags(value));
const cleanPath = file =>
  redactText(String(file || ''))
    .replace(/[\n;]/g, ' ')
    .slice(0, 600);

/** A parser whose findings share a file cleans its path once, and passes it as filePath. */
function codeFinding({
  originalId,
  rule,
  title,
  severity,
  scannerSeverity,
  description,
  remediation,
  cwe,
  file,
  filePath = cleanPath(file),
  line,
  classification = {},
  scanner = '',
  tuning = null,
}) {
  const lineText = lineOf(line);
  return {
    scanner,
    tuning,
    originalId: String(originalId).slice(0, 160),
    rule: redactText(String(rule || 'finding')).slice(0, 200),
    title: cleaned(title || rule || originalId).slice(0, 200),
    severity,
    scannerSeverity: String(scannerSeverity || 'not stated').slice(0, 40),
    certainty: '',
    confirmed: false,
    url: '',
    method: '',
    parameter: '',
    request: '',
    response: '',
    passive: [],
    cwe: cweOf(cwe),
    owasp: '',
    masvs: '',
    classification: Object.fromEntries(
      Object.entries(classification)
        .filter(([, value]) => value != null && String(value).trim())
        .slice(0, 20)
        .map(([key, value]) => [key.slice(0, 40), redactText(String(value)).slice(0, 200)]),
    ),
    remediation: clip(cleaned(remediation), MAX_PROSE),
    description: clip(cleaned(description), MAX_PROSE),
    files: filePath ? [{ path: filePath, lines: lineText ? [lineText] : [] }] : [],
    location: filePath ? `${filePath}${lineText ? `:${lineText}` : ''}` : 'not recorded',
  };
}

const PDF_SEVERITY = {
  ...DOJO_SEVERITY,
  information: 'INFO',
  note: 'INFO',
  moderate: 'MEDIUM',
  warning: 'MEDIUM',
  blocker: 'CRITICAL',
  major: 'MEDIUM',
  minor: 'LOW',
};
const pdfMetadata = (value, limit) => cleaned(value).replace(/[\n;]/g, ' ').slice(0, limit);

function genericFromPdf({ target, scanDate, findings }, kept = savedWithin()) {
  return {
    target: pdfMetadata(target, 200),
    host: '',
    scanDate: dateOf(scanDate),
    findings: findings.map(raw => {
      const page = `PDF page ${raw.page}`;
      const scannerSeverity = pdfMetadata(raw.severity, 40);
      const severityKey = norm(scannerSeverity.split('(')[0]);
      const [, file, embeddedLine] = /^(.*?):(\d{1,9})$/.exec(raw.file || '') || [];
      const id = pdfMetadata(raw.id, 120) || `PDF-${raw.page}-${raw.row}`;
      const finding = codeFinding({
        originalId: id,
        rule: raw.id ? id : raw.title,
        title: raw.title,
        scannerSeverity,
        severity: Object.hasOwn(PDF_SEVERITY, severityKey) ? PDF_SEVERITY[severityKey] : 'INFO',
        cwe: /^(?:CWE[ -]?)?(\d{1,5})\b/i.exec(raw.cwe || '')?.[1],
        file: pdfMetadata(file || raw.file, 600),
        line: raw.line || embeddedLine,
      });
      finding.description = clip(
        redactEvidenceText(
          [
            `Source: ${page}`,
            raw.description,
            raw.impact && `Impact:\n${raw.impact}`,
            raw.evidence && `Evidence:\n${raw.evidence}`,
          ]
            .filter(Boolean)
            .join('\n\n'),
        ),
        3000,
      );
      finding.remediation = clip(redactEvidenceText(raw.remediation), 3000);
      if (!finding.files.length) finding.location = pdfMetadata(raw.location, 600) || page;
      return kept(finding);
    }),
  };
}

function parseDojo(document, kept = savedWithin()) {
  const rows = dojoList(document) || [];
  const findings = rows
    .filter(item => item && typeof item === 'object' && Number.isInteger(item.id))
    .map(item =>
      kept(
        codeFinding({
          originalId: `DOJO-${item.id}`,
          scanner: item.scanner || item.test?.test_type_name || 'unknown (DefectDojo import)',
          rule:
            item.vuln_id_from_tool ||
            (Array.isArray(item.vulnerability_ids) &&
              item.vulnerability_ids[0]?.vulnerability_id) ||
            (item.cwe ? `CWE-${item.cwe}` : item.title),
          title: item.title,
          severity: DOJO_SEVERITY[norm(item.severity)] || 'INFO',
          scannerSeverity: item.severity,
          description: item.description,
          remediation: item.mitigation,
          cwe: item.cwe ? String(item.cwe) : '',
          file: item.file_path || item.sast_source_file_path,
          line: item.line || item.sast_source_line,
          classification: {
            component: [item.component_name, item.component_version].filter(Boolean).join(' '),
            active: item.active,
            verified: item.verified,
            false_p: item.false_p,
            test: item.test,
          },
        }),
      ),
    );
  const products = [
    ...new Set(
      rows.map(item => item?.product_name || item?.test?.engagement?.product?.name).filter(Boolean),
    ),
  ];
  const target =
    products.length === 1
      ? String(products[0]).slice(0, 200)
      : `${findings.length} DefectDojo finding${findings.length === 1 ? '' : 's'}`;
  const dates = rows
    .map(item => dateOf(item?.date))
    .filter(Boolean)
    .sort();
  return { target, host: '', scanDate: dates.at(-1) || '', findings };
}

function parseSonar(document, kept = savedWithin()) {
  const { issues, hotspots } = sonarLists(document) || { issues: [], hotspots: [] };
  const paths = new Map(
    (Array.isArray(document.components) ? document.components : [])
      .filter(item => item?.key)
      .map(item => [String(item.key), cleanPath(item.path)]),
  );
  const pathOf = component =>
    component && typeof component === 'object'
      ? cleanPath(component.path)
      : paths.get(String(component || '')) ||
        cleanPath(
          String(component || '')
            .split(':')
            .slice(1)
            .join(':'),
        );
  const projects = new Set();
  const findings = [];
  for (const issue of issues) {
    if (!issue || typeof issue.key !== 'string' || !/^[A-Za-z0-9_-]{6,64}$/.test(issue.key))
      continue;
    projects.add(String(issue.project || String(issue.component || '').split(':')[0]));
    const severity =
      issue.severity || (Array.isArray(issue.impacts) ? issue.impacts[0]?.severity : '');
    findings.push(
      kept(
        codeFinding({
          originalId: `SONAR-${issue.key}`,
          scanner: 'sonarqube',
          rule: issue.rule,
          title: issue.message,
          severity: SONAR_SEVERITY[norm(severity)] || 'INFO',
          scannerSeverity: [severity, issue.type].filter(Boolean).join(' '),
          description: issue.message,
          filePath: pathOf(issue.component),
          line: issue.line || issue.textRange?.startLine,
          classification: {
            type: issue.type,
            status: issue.status,
            branch: issue.branch,
            tags: Array.isArray(issue.tags) ? issue.tags.join(', ') : '',
          },
        }),
      ),
    );
  }
  for (const hotspot of hotspots) {
    if (!hotspot || typeof hotspot.key !== 'string' || !/^[A-Za-z0-9_-]{6,64}$/.test(hotspot.key))
      continue;
    projects.add(
      String(
        hotspot.project?.key ||
          hotspot.project ||
          String(hotspot.component?.key || hotspot.component || '').split(':')[0],
      ),
    );
    const rule =
      typeof hotspot.rule === 'object' && hotspot.rule
        ? hotspot.rule.key
        : hotspot.ruleKey || hotspot.rule;
    findings.push(
      kept(
        codeFinding({
          originalId: `SONAR-HOTSPOT-${hotspot.key}`,
          scanner: 'sonarqube',
          rule: rule || hotspot.securityCategory,
          title: hotspot.message,
          severity: SONAR_SEVERITY[norm(hotspot.vulnerabilityProbability)] || 'MEDIUM',
          scannerSeverity: `${hotspot.vulnerabilityProbability || 'not stated'} probability security hotspot`,
          description: hotspot.message,
          filePath: pathOf(hotspot.component),
          line: hotspot.line || hotspot.textRange?.startLine,
          classification: {
            securityCategory: hotspot.securityCategory,
            status: hotspot.status,
            branch: hotspot.branch,
          },
        }),
      ),
    );
  }
  const named = [...projects].filter(Boolean);
  return {
    target:
      named.length === 1
        ? named[0].slice(0, 200)
        : `${findings.length} SonarQube finding${findings.length === 1 ? '' : 's'}`,
    host: '',
    scanDate: '',
    findings,
  };
}

function parseTickets(document, kept = savedWithin()) {
  return {
    target: redactText(document.target || 'Tracker tickets'),
    host: '',
    scanDate: '',
    findings: document.threatlintFindings.map(item =>
      kept({
        ...codeFinding({
          originalId: item.id,
          rule: item.rule,
          title: item.title,
          severity: SEVERITIES.includes(item.severity) ? item.severity : 'MEDIUM',
          scannerSeverity: item.severity,
          description: item.description,
          file: item.file,
          line: item.line,
        }),
        scanner: item.scanner || 'unknown',
        tracker: document.tracker,
      }),
    ),
  };
}
function parseSemgrep(document, kept = savedWithin()) {
  return {
    target: document.paths?.scanned?.[0] || 'Semgrep scan',
    host: '',
    scanDate: '',
    findings: document.results.map((item, index) =>
      kept({
        ...codeFinding({
          originalId: item.extra?.fingerprint || `SEMGREP-${index + 1}`,
          rule: item.check_id,
          title: item.extra?.message,
          description: item.extra?.message,
          severity:
            { ERROR: 'HIGH', WARNING: 'MEDIUM', INFO: 'LOW' }[item.extra?.severity] || 'MEDIUM',
          scannerSeverity: item.extra?.severity,
          cwe: item.extra?.metadata?.cwe?.[0],
          file: item.path,
          line: item.start?.line,
        }),
        scanner: 'semgrep',
        tuning: {
          scanner: 'semgrep',
          rule: item.check_id,
          path: item.path,
          line: item.start?.line,
        },
      }),
    ),
  };
}
function parseTrivy(document, kept = savedWithin()) {
  const findings = [];
  for (const result of document.Results) {
    const file = checkPath(result.Target);
    const filePath = cleanPath(file);
    for (const [list, kind] of [
      ['Vulnerabilities', 'vulnerabilities'],
      ['Misconfigurations', 'misconfigurations'],
      ['Secrets', 'secrets'],
      ['Licenses', 'licenses'],
    ]) {
      for (const item of result[list] || []) {
        const rule = item.VulnerabilityID || item.ID || item.RuleID || item.Name;
        const line = item.StartLine || item.CauseMetadata?.StartLine;
        findings.push(
          kept({
            ...codeFinding({
              originalId: `${rule}; ${file}; ${item.PkgName || line || ''}`,
              rule,
              title: item.Title || `${rule}: ${item.PkgName || file}`,
              severity: SEVERITIES.includes(item.Severity) ? item.Severity : 'MEDIUM',
              scannerSeverity: item.Severity,
              description: item.Description || item.Message || item.Title,
              remediation: item.FixedVersion
                ? `Upgrade ${item.PkgName} to ${item.FixedVersion}`
                : item.Resolution,
              filePath,
              line,
            }),
            scanner: 'trivy',
            tuning: {
              scanner: 'trivy',
              kind,
              rule,
              path: file,
              ...(item.PkgIdentifier?.PURL ? { purl: item.PkgIdentifier.PURL } : {}),
            },
          }),
        );
      }
    }
  }
  return {
    target: document.ArtifactName || 'Trivy scan',
    host: '',
    scanDate: dateOf(document.CreatedAt),
    findings,
  };
}
/** CodeSonar and Datadog SAIST publish SARIF; their driver name says which, so each keeps its own label and tuning path. */
function sarifSource(document) {
  const names = document.runs
    .map(
      run =>
        String(run?.tool?.driver?.name || '') + ' ' + String(run?.tool?.driver?.organization || ''),
    )
    .join(' ')
    .toLowerCase();
  if (/codesonar|grammatech|codesecure/.test(names)) return 'codesonar';
  if (/saist|datadog/.test(names)) return 'datadog-saist';
  if (/owasp abap|abap code scanner/.test(names)) return 'owasp-abap';
  return 'sarif';
}
const SARIF_LEVEL = { error: 'HIGH', warning: 'MEDIUM', note: 'LOW', none: 'INFO' };
/** GitHub-style security-severity (0-10) wins over level, which most SAST tools set to "warning" for everything. */
function sarifSeverity(item, rule, ruleScore) {
  const score = Number(item.properties?.['security-severity'] ?? ruleScore);
  if (Number.isFinite(score) && score > 0)
    return score >= 9 ? 'CRITICAL' : score >= 7 ? 'HIGH' : score >= 4 ? 'MEDIUM' : 'LOW';
  return SARIF_LEVEL[item.level || rule?.defaultConfiguration?.level] || 'MEDIUM';
}
const sarifCwe = (...tagLists) =>
  tagLists
    .flat()
    .map(tag => String(tag || '').match(/CWE[-: /]*(\d{1,5})/i)?.[1])
    .find(Boolean);
/** A short, untrusted scanner opinion (AI validation, rank, confidence) kept as classification, never as a verdict. */
function sarifSignals(item, rule, source) {
  const [own, shared] = [item.properties || {}, rule?.properties || {}];
  const pick = names =>
    names
      .map(name => (Object.hasOwn(own, name) ? own : shared)[name])
      .find(
        value => value != null && typeof value !== 'object' && !(String(value).length > MAX_PROSE),
      );
  const signals = {
    precision: pick(['precision']),
    confidence: pick(['confidence', 'aiConfidence', 'ai_confidence']),
    scannerVerdict: pick([
      'verdict',
      'aiVerdict',
      'ai_verdict',
      'validation',
      'validationResult',
      'validation_result',
      'is_true_positive',
      'isTruePositive',
    ]),
    kind: item.kind,
    baseline: item.baselineState,
    suppressed: item.suppressions?.length ? 'suppressed in source tool' : undefined,
  };
  if (source === 'codesonar')
    Object.assign(signals, {
      rank: pick(['rank', 'score', 'warningRank']),
      warningClass: pick(['warningClass', 'class', 'category']),
      significance: pick(['significance']),
      priority: pick(['priority']),
      state: pick(['state', 'warningState']),
    });
  return signals;
}
const MAX_RULE_ID = 1000;
/** `text` clean with the separator after it, exactly as when more text followed there. */
const cleanedBefore = (separator, text) => cleaned(`${text}${separator}\0`).slice(0, -1);
/** A text of a rule: a long one is cleaned here, once, and each result uses only its start and its lengths. */
function ruleText(value, separator) {
  const raw = String(value ?? '');
  if (raw.length <= MAX_PROSE) return raw;
  const text = cleanedBefore(separator, raw);
  return { start: text.slice(0, MAX_PROSE), length: text.length, last: text.trimEnd().length };
}
const isLong = parts => parts.some(part => typeof part !== 'string');
/** The parts as one clean text, with a long ruleText among them, cut as clip() cuts a whole text. */
function withRuleText(parts, separator, limit) {
  let text = '',
    length = 0;
  parts.forEach((part, index) => {
    const last = index === parts.length - 1;
    if (typeof part === 'string') {
      const own = last ? cleaned(part) : cleanedBefore(separator, part);
      part = { start: own, length: own.length, last: own.length };
    }
    text += part.start;
    length += last ? part.last : part.length;
  });
  return length > limit
    ? `${text.slice(0, limit)}\n… [${length - limit} characters truncated]`
    : text.trimEnd();
}
/** What all results of one rule share, read once: its texts can be long, and its results many. */
function sarifRule(rule) {
  if (String(rule?.id ?? '').length > MAX_RULE_ID)
    fail(`A rule ID in the report has more than ${MAX_RULE_ID} characters`);
  return {
    name: ruleText(rule?.shortDescription?.text, ': '),
    description: ruleText(rule?.fullDescription?.text, '\n\n'),
    remediation: clip(cleaned(rule?.help?.text), MAX_PROSE),
    score: Number(rule?.properties?.['security-severity']),
    taggedCwe: sarifCwe(rule?.properties?.tags || []),
    relatedCwe: sarifCwe(rule?.relationships?.map(r => r.target?.id) || []),
  };
}
function parseSarif(document, source = sarifSource(document), kept = savedWithin()) {
  const findings = [];
  for (const run of document.runs) {
    const driver = run.tool?.driver || {};
    const rules = new Map(
      [...(driver.rules || []), ...(run.tool?.extensions || []).flatMap(ext => ext.rules || [])]
        .filter(rule => rule?.id)
        .map(rule => [rule.id, rule]),
    );
    const scanner = source === 'sarif' ? String(driver.name || 'unknown').toLowerCase() : source;
    const read = new Map();
    for (const item of run.results || []) {
      // A result the producer suppressed (accepted, or no status given) is not a finding to review, as in code scanning.
      if ((item.suppressions || []).some(entry => !entry?.status || entry.status === 'accepted'))
        continue;
      const loc = item.locations?.[0]?.physicalLocation;
      const rule =
        rules.get(item.ruleId) ||
        (Number.isInteger(item.ruleIndex) ? driver.rules?.[item.ruleIndex] : undefined);
      const ruleId = item.ruleId || rule?.id;
      if (!read.has(rule)) read.set(rule, sarifRule(rule));
      const shared = read.get(rule);
      const fingerprint = Object.values(item.partialFingerprints || item.fingerprints || {}).find(
        value => typeof value === 'string',
      );
      const flow = (item.codeFlows?.[0]?.threadFlows?.[0]?.locations || [])
        .map(step => step.location?.physicalLocation)
        .filter(Boolean)
        .slice(0, 12)
        .map(step => `${step.artifactLocation?.uri || '?'}:${step.region?.startLine || '?'}`)
        .join(' → ');
      const message = String(item.message?.text || '');
      const explained = rule?.fullDescription?.text && rule.fullDescription.text !== message;
      const description = [
        message,
        explained ? shared.description : '',
        flow ? `Data flow reported by the scanner: ${flow}` : '',
      ].filter(Boolean);
      const title =
        rule?.shortDescription?.text && source !== 'sarif' ? [shared.name, message] : [message];
      const finding = {
        ...codeFinding({
          originalId: fingerprint
            ? `${ruleId}-${fingerprint}`.slice(0, 160)
            : `${ruleId}-${findings.length + 1}`,
          rule: ruleId,
          title: isLong(title) ? '' : title.join(': '),
          severity: sarifSeverity(item, rule, shared.score),
          scannerSeverity:
            item.properties?.['security-severity'] ??
            item.level ??
            rule?.defaultConfiguration?.level,
          cwe: shared.taggedCwe || sarifCwe(item.properties?.tags || []) || shared.relatedCwe,
          description: isLong(description) ? '' : description.join('\n\n'),
          file: loc?.artifactLocation?.uri,
          line: loc?.region?.startLine,
          classification: source === 'sarif' ? {} : sarifSignals(item, rule, source),
        }),
        ...(isLong(title) ? { title: withRuleText(title, ': ', 200).slice(0, 200) } : {}),
        ...(isLong(description)
          ? { description: withRuleText(description, '\n\n', MAX_PROSE) }
          : {}),
        remediation: shared.remediation,
        scanner,
        ...(source === 'sarif'
          ? {}
          : {
              tuning: {
                scanner: source,
                rule: ruleId,
                path: loc?.artifactLocation?.uri,
                line: loc?.region?.startLine,
              },
            }),
      };
      findings.push(kept(finding));
    }
  }
  const target = sourceEntry(source)?.sarifTarget || 'SARIF results';
  return {
    target,
    host: '',
    scanDate: dateOf(document.runs[0]?.invocations?.[0]?.endTimeUtc || ''),
    findings,
  };
}

const ABAP_SEVERITY = {
  Critical: 'CRITICAL',
  High: 'HIGH',
  Medium: 'MEDIUM',
  Low: 'LOW',
  Info: 'INFO',
};
// UTF-8 bytes of all findings together as JSON. The saved report and the history repeat a finding's path, title and
// line, which many rows can share. 45,000 ordinary rows, the most a workbook can hold, take about 46 MB.
const MAX_FINDINGS_SIZE = 64 * 1024 * 1024;
/** The ABAP scanner's Message is the matched source line: literals from secret checks are removed before anything else sees it. */
function parseAbapXlsx(rows, kept = savedWithin(), limit = MAX_FINDINGS_SIZE) {
  const findings = [];
  let size = 0;
  for (const row of rows.slice(1)) {
    const [severity, title, file, line, message] = [...row, '', '', '', '', '']
      .slice(0, 5)
      .map(value => String(value).trim());
    if (!title && !file) continue;
    const check = abapChecks.checkForTitle(title);
    const meta = abapChecks.CHECKS[check];
    let snippet = message.replace(/\s+/g, ' ').slice(0, 500);
    if (abapChecks.SECRET_CHECKS.has(check))
      snippet = snippet
        .replace(/'[^']*'|`[^`]*`|"[^"]*"/g, "'[REDACTED]'")
        .replace(/\b\d{3}-?\d{2}-?\d{4}\b/g, '[REDACTED]');
    const path = file.replaceAll('\\', '/');
    const lineNumber = /^\d{1,9}(?:\.0)?$/.test(line) ? Math.trunc(Number(line)) : undefined;
    const finding = {
      ...codeFinding({
        originalId: `${check}; ${path}:${lineNumber || ''}`,
        rule: check,
        title,
        severity: ABAP_SEVERITY[severity] || ABAP_SEVERITY[meta?.[1]] || 'MEDIUM',
        scannerSeverity: severity,
        cwe: meta?.[3] ? `CWE-${meta[3]}` : undefined,
        description: `${title}${meta ? ` (${meta[2]})` : ''}. Matched line: ${snippet || 'not recorded'}`,
        file: path,
        line: lineNumber,
        classification: { check, vulnerabilityType: meta?.[2] },
      }),
      scanner: 'owasp-abap',
      tuning: {
        scanner: 'owasp-abap',
        rule: check,
        path,
        line: lineNumber,
        fingerprint: crypto
          .createHash('sha256')
          .update(`${check}\0${message.replace(/\s+/g, ' ').trim().toLowerCase()}`)
          .digest('hex')
          .slice(0, 32),
      },
    };
    findings.push(kept(finding));
    size += Buffer.byteLength(JSON.stringify(finding));
    if (size > limit)
      fail(
        'The findings of this report hold too much text to save. Scan the folders of the export separately.',
      );
  }
  return { target: 'OWASP ABAP Code Scanner report', host: '', scanDate: '', findings };
}

module.exports = {
  dojoList,
  sonarLists,
  genericFromPdf,
  parseDojo,
  parseSonar,
  parseTickets,
  parseSemgrep,
  parseTrivy,
  sarifSource,
  parseSarif,
  parseAbapXlsx,
};
