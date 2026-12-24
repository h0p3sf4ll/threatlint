'use strict';

/**
 * Parsers for the dynamic and mobile scanners: Invicti (XML, JSON and PDF) and MobSF (JSON and PDF).
 * Each finding keeps its recorded request and response with credentials redacted, and Invicti
 * findings carry the Workbench passive observations of the recorded response. The probes detect()
 * uses to recognise these exports live here beside the parsers that read the same shapes.
 */

const { analyzeResponse } = require('../runtime.cjs');
const {
  clip,
  checkPath,
  norm,
  stripTags,
  cweOf,
  dateOf,
  savedWithin,
} = require('./vocabulary.cjs');
const { describeSecret, redactText, splitHttp, redactHttp } = require('./redaction.cjs');
const { descendants, child, textOf } = require('../xml.cjs');

const REQUEST_LIMIT = 3000;
const RESPONSE_LIMIT = 4000;

/** Workbench passive checks (RT-*) on the scanner's recorded response: hardening observations, not verdicts. */
function passiveObservations(rawResponse, url) {
  const message = splitHttp(rawResponse);
  if (!message.looksHttp) return [];
  let target;
  try {
    target = new URL(url);
  } catch {
    return [];
  }
  const headers = {};
  for (const [name, value] of message.headers) {
    const key = name.toLowerCase();
    if (key === 'set-cookie') headers[key] = [...(headers[key] || []), value];
    else headers[key] = value;
  }
  const statusCode = Number(/^HTTP\/[\d.]+\s+(\d{3})/.exec(message.start)?.[1]) || 0;
  try {
    return analyzeResponse(
      { path: target.pathname, statusCode, identity: 'scanner' },
      { headers, body: message.body.slice(0, 200_000) },
      { target },
    ).map(item => ({
      rule: item.rule,
      severity: item.severity,
      title: redactText(item.title).slice(0, 200),
    }));
  } catch {
    return [];
  }
}

/** Case/punctuation-insensitive property lookup for JSON exports whose key style varies by product version. */
function get(object, ...names) {
  if (!object || typeof object !== 'object') return undefined;
  const wanted = names.map(norm);
  for (const key of Object.keys(object)) if (wanted.includes(norm(key))) return object[key];
  return undefined;
}

const isMobsf = value =>
  value &&
  typeof value === 'object' &&
  !Array.isArray(value) &&
  (value.app_name !== undefined ||
    value.package_name !== undefined ||
    value.bundle_id !== undefined) &&
  [
    'code_analysis',
    'manifest_analysis',
    'binary_analysis',
    'permissions',
    'network_security',
    'certificate_analysis',
    'secrets',
    'ats_analysis',
  ].some(key => value[key] !== undefined);

function invictiList(value) {
  if (!value || typeof value !== 'object' || Array.isArray(value)) return null;
  const list = get(value, 'Vulnerabilities', 'List', 'Issues');
  if (!Array.isArray(list)) return null;
  const sample = list.find(item => item && typeof item === 'object');
  if (!sample)
    return /invicti|netsparker/i.test(
      JSON.stringify(get(value, 'Generator', 'Generated', 'Product') ?? ''),
    ) || get(value, 'Target')
      ? list
      : null;
  return get(sample, 'Severity') !== undefined &&
    (get(sample, 'Url') !== undefined ||
      get(sample, 'HttpRequest') !== undefined ||
      get(sample, 'LookupId') !== undefined)
    ? list
    : null;
}

// ── Normalisation ────────────────────────────────────────────────────────────

const INVICTI_SEVERITY = {
  critical: 'CRITICAL',
  high: 'HIGH',
  medium: 'MEDIUM',
  low: 'LOW',
  information: 'INFO',
  informational: 'INFO',
  info: 'INFO',
  bestpractice: 'INFO',
};
const MOBSF_SEVERITY = {
  high: 'HIGH',
  warning: 'MEDIUM',
  medium: 'MEDIUM',
  info: 'INFO',
  secure: 'INFO',
  good: 'INFO',
  low: 'LOW',
  dangerous: 'LOW',
};
const hostOf = url => {
  try {
    return new URL(url).host;
  } catch {
    return String(url || '')
      .replace(/^\w+:\/\//, '')
      .split('/')[0];
  }
};

function invictiFinding({
  id,
  name,
  type,
  severity,
  certainty,
  confirmed,
  url,
  method,
  parameter,
  request,
  response,
  classification,
  remediation,
  description,
}) {
  const rawRequest = String(request ?? ''),
    rawResponse = String(response ?? '');
  const startMethod = /^([A-Z]+) /.exec(rawRequest)?.[1];
  const cwe = cweOf(Object.entries(classification).find(([key]) => norm(key) === 'cwe')?.[1]);
  const owasp =
    Object.entries(classification)
      .filter(([key]) => norm(key).startsWith('owasp'))
      .sort(([a], [b]) => b.localeCompare(a))
      .map(([key, value]) => `${key} ${value}`)[0] || '';
  const certaintyText =
    certainty === '' || certainty == null
      ? ''
      : /^\d+(?:\.\d+)?$/.test(String(certainty))
        ? `${certainty}%`
        : String(certainty);
  return {
    originalId: String(id || '').slice(0, 120),
    rule: String(type || name || 'Invicti finding').slice(0, 200),
    title: stripTags(name || type || 'Invicti finding').slice(0, 200),
    severity: INVICTI_SEVERITY[norm(severity)] || 'INFO',
    scannerSeverity: String(severity || 'not stated').slice(0, 40),
    certainty: certaintyText.slice(0, 40),
    confirmed: /^(?:true|yes|1)$/i.test(String(confirmed ?? '')),
    url: redactText(String(url || '')).slice(0, 2000),
    method: String(method || startMethod || '')
      .toUpperCase()
      .slice(0, 16),
    parameter: String(parameter || '').slice(0, 200),
    request: rawRequest ? redactHttp(rawRequest, REQUEST_LIMIT) : '',
    response: rawResponse ? redactHttp(rawResponse, RESPONSE_LIMIT) : '',
    passive: rawResponse ? passiveObservations(rawResponse, url) : [],
    cwe,
    owasp: owasp.slice(0, 200),
    masvs: '',
    classification: Object.fromEntries(
      Object.entries(classification)
        .slice(0, 20)
        .map(([key, value]) => [key.slice(0, 40), String(value).slice(0, 200)]),
    ),
    remediation: clip(redactText(stripTags(remediation)), 3000),
    description: clip(redactText(stripTags(description)), 3000),
    files: [],
    location: redactText(String(url || 'URL not recorded'))
      .replace(/[\s;]/g, encodeURIComponent)
      .slice(0, 2000),
  };
}

function parseInvictiXml(root, kept = savedWithin()) {
  const target = child(root, 'target');
  const findings = descendants(root, 'vulnerability').map(node => {
    const request = child(node, 'http-request', 'httprequest'),
      response = child(node, 'http-response', 'httpresponse');
    const classification = {};
    for (const item of child(node, 'classification')?.children || [])
      if (item.text.trim()) classification[item.name] = item.text.trim();
    const vulnerable = (child(request, 'parameters')?.children || []).find(item =>
      /^true$/i.test(item.attrs.vulnerable || textOf(item, 'vulnerable')),
    );
    return kept(
      invictiFinding({
        id: textOf(node, 'LookupId', 'lookup-id', 'id', 'issue-id') || node.attrs.id,
        name: textOf(node, 'name', 'title'),
        type: textOf(node, 'type'),
        severity: textOf(node, 'severity'),
        certainty: textOf(node, 'certainty'),
        confirmed: textOf(node, 'confirmed') || node.attrs.confirmed,
        url: textOf(node, 'url'),
        method: textOf(request, 'method'),
        parameter:
          textOf(node, 'vulnerableparameter', 'vulnerable-parameter', 'parameter') ||
          vulnerable?.attrs.name ||
          textOf(vulnerable, 'name'),
        request: textOf(request, 'content') || textOf(node, 'rawrequest', 'raw-request'),
        response: textOf(response, 'content') || textOf(node, 'rawresponse', 'raw-response'),
        classification,
        remediation: textOf(
          node,
          'remedial-procedure',
          'remedial-actions',
          'remedy',
          'remediation',
          'actions-to-take',
        ),
        description: textOf(node, 'description', 'impact'),
      }),
    );
  });
  const url = textOf(target, 'url') || textOf(root, 'url');
  return {
    target: url,
    host: hostOf(url),
    scanDate: dateOf(
      textOf(target, 'initiated', 'scantime', 'scan-date', 'date') || root.attrs.generated,
    ),
    findings,
  };
}

function parseInvictiJson(document, kept = savedWithin()) {
  const target = get(document, 'Target') || {};
  const findings = invictiList(document)
    .filter(item => item && typeof item === 'object')
    .map(item => {
      const request = get(item, 'HttpRequest') || {},
        response = get(item, 'HttpResponse') || {};
      const classification = Object.fromEntries(
        Object.entries(get(item, 'Classification') || {})
          .filter(([, value]) => value != null && typeof value !== 'object' && String(value).trim())
          .map(([key, value]) => [key, String(value)]),
      );
      const parameters = get(request, 'Parameters');
      const vulnerable = Array.isArray(parameters)
        ? parameters.find(param => param && get(param, 'Vulnerable') === true)
        : null;
      const rawRequest =
        typeof request === 'string'
          ? request
          : (get(request, 'Content', 'Raw') ?? get(item, 'RawRequest'));
      const rawResponse =
        typeof response === 'string'
          ? response
          : (get(response, 'Content', 'Raw') ?? get(item, 'RawResponse'));
      return kept(
        invictiFinding({
          id: get(item, 'LookupId', 'Id', 'IssueId'),
          name: get(item, 'Name', 'Title'),
          type: get(item, 'Type'),
          severity: get(item, 'Severity'),
          certainty: get(item, 'Certainty'),
          confirmed: get(item, 'Confirmed', 'IsConfirmed'),
          url: get(item, 'Url'),
          method: get(request, 'Method'),
          parameter:
            get(item, 'VulnerableParameter', 'Parameter') ||
            (vulnerable && get(vulnerable, 'Name')),
          request: rawRequest,
          response: rawResponse,
          classification,
          remediation: get(item, 'RemedialProcedure', 'RemedialActions', 'Remedy', 'Remediation'),
          description: get(item, 'Description', 'Impact'),
        }),
      );
    });
  const url = typeof target === 'object' ? get(target, 'Url') || '' : String(target);
  return {
    target: url || get(document, 'TargetUrl', 'WebsiteUrl') || '',
    host: hostOf(url || get(document, 'TargetUrl', 'WebsiteUrl')),
    scanDate: dateOf(
      (typeof target === 'object' && get(target, 'Initiated', 'ScanDate')) ||
        get(document, 'Generated', 'ScanDate', 'InitiatedAt'),
    ),
    findings,
  };
}

function mobsfFinding({
  id,
  title,
  severity,
  description,
  cwe,
  owasp,
  masvs,
  files = [],
  location,
}) {
  const first = files[0];
  return {
    originalId: String(id).slice(0, 160),
    rule: String(id).slice(0, 160),
    title: redactText(stripTags(title || id)).slice(0, 200),
    severity: MOBSF_SEVERITY[norm(severity)] || 'INFO',
    scannerSeverity: String(severity || 'not stated').slice(0, 40),
    certainty: '',
    confirmed: false,
    url: '',
    method: '',
    parameter: '',
    request: '',
    response: '',
    passive: [],
    cwe: cweOf(cwe),
    owasp: redactText(String(owasp || '')).slice(0, 200),
    masvs: redactText(String(masvs || '')).slice(0, 200),
    classification: {},
    remediation: '',
    description: clip(redactText(stripTags(description)), 3000),
    files: files.slice(0, 50),
    location: (
      location ||
      (first ? `${first.path}${first.lines.length ? `:${first.lines[0]}` : ''}` : 'not recorded')
    )
      .replace(/[\n;]/g, ' ')
      .slice(0, 600),
  };
}
const skipped = severity => ['secure', 'good', 'pass', 'passed'].includes(norm(severity));
const listOf = (value, key) =>
  Array.isArray(value) ? value : Array.isArray(value?.[key]) ? value[key] : [];
const slug = value => norm(value).slice(0, 60) || 'item';

function mobsfFiles(files) {
  if (!files || typeof files !== 'object') return [];
  return Object.entries(files).map(([file, lines]) => ({
    path: String(file).slice(0, 400),
    lines: String(lines ?? '')
      .split(/[,\s]+/)
      .filter(line => /^\d+$/.test(line))
      .slice(0, 20),
  }));
}

const MAX_SECRET_KEY = 120;
/**
 * The key and value of a `"key" = "value"` entry, the quotes optional, else ['value', entry]. Without a regular
 * expression for the whole entry, which would try each split of a long run of spaces.
 */
function secretPair(entry) {
  const whole = ['value', entry];
  const at = entry.search(/[:=]/);
  if (at < 1) return whole;
  const name = entry.slice(0, at);
  const quoted = name.trim();
  const key = quoted.replace(/^"/, '').replace(/"$/, '');
  if (key.length > MAX_SECRET_KEY || key.includes('"')) return whole;
  if (!key && (quoted === '""' || quoted === name)) return whole; // no space that could be the key
  const value = entry
    .slice(at + 1)
    .trimStart()
    .replace(/^"/, '')
    .trimEnd()
    .replace(/"$/, '');
  return [key, value];
}

/** One finding per MobSF issue; passing checks ("secure"/"good") are not issues and are left out. */
function parseMobsf(report, kept = savedWithin()) {
  const type = norm(report.app_type || report.file_name?.split('.').pop() || '');
  const platform =
    report.bundle_id !== undefined || ['ipa', 'ios', 'zip'].includes(type)
      ? 'iOS'
      : ['appx', 'windows'].includes(type)
        ? 'Windows'
        : 'Android';
  const findings = [];
  const add = finding => findings.push(kept(mobsfFinding(finding)));
  const code =
    report.code_analysis?.findings && typeof report.code_analysis.findings === 'object'
      ? report.code_analysis.findings
      : report.code_analysis;
  for (const [rule, item] of Object.entries(code && typeof code === 'object' ? code : {})) {
    const meta = item?.metadata || item;
    if (
      !meta ||
      typeof meta !== 'object' ||
      skipped(meta.severity) ||
      (!meta.description && !meta.severity)
    )
      continue;
    add({
      id: rule,
      title: meta.title || meta.description?.split(/[.\n]/)[0] || rule,
      severity: meta.severity,
      description: meta.description,
      cwe: meta.cwe,
      owasp: meta['owasp-mobile'] || meta.owasp,
      masvs: meta.masvs,
      files: mobsfFiles(item.files),
    });
  }
  const manifestFile = platform === 'iOS' ? 'Info.plist' : 'AndroidManifest.xml';
  for (const item of listOf(report.manifest_analysis, 'manifest_findings')) {
    const severity = item?.severity || item?.stat;
    if (!item || typeof item !== 'object' || skipped(severity)) continue;
    const component = Array.isArray(item.component) ? item.component.join(', ') : '';
    add({
      id: `manifest:${item.rule || slug(item.title)}`,
      title: item.title,
      severity,
      description: [item.description || item.desc, component && `Components: ${component}`]
        .filter(Boolean)
        .join('\n'),
      location: manifestFile,
      files: [{ path: manifestFile, lines: [] }],
    });
  }
  const binary = report.binary_analysis;
  if (Array.isArray(binary)) {
    for (const entry of binary) {
      if (!entry || typeof entry !== 'object') continue;
      if (entry.issue || entry.title) {
        if (!skipped(entry.severity || entry.status))
          add({
            id: `binary:${slug(entry.issue || entry.title)}`,
            title: entry.issue || entry.title,
            severity: entry.severity || entry.status,
            description: entry.description,
            cwe: entry.cwe,
            masvs: entry.masvs,
          });
        continue;
      }
      checkPath(entry.name);
      for (const [check, result] of Object.entries(entry)) {
        if (!result || typeof result !== 'object' || !result.severity || skipped(result.severity))
          continue;
        add({
          id: `binary:${check}`,
          title: `${check.replaceAll('_', ' ')} check failed in ${String(entry.name || 'binary')
            .split('/')
            .pop()}`,
          severity: result.severity,
          description: result.description,
          files: entry.name ? [{ path: String(entry.name), lines: [] }] : [],
          location: entry.name ? String(entry.name) : undefined,
        });
      }
    }
  } else if (binary && typeof binary === 'object') {
    for (const [rule, item] of Object.entries(
      binary.findings && typeof binary.findings === 'object' ? binary.findings : {},
    )) {
      if (!item || typeof item !== 'object' || skipped(item.severity || item.status)) continue;
      add({
        id: `binary:${rule}`,
        title: item.issue || item.title || rule,
        severity: item.severity || item.status,
        description: item.description || item.detailed_desc,
        cwe: item.cwe,
        owasp: item['owasp-mobile'],
        masvs: item.masvs,
      });
    }
  }
  for (const [section, key, file] of [
    ['network_security', 'network_findings', 'network_security_config.xml'],
    ['ats_analysis', 'ats_findings', 'Info.plist'],
  ]) {
    for (const item of listOf(report[section], key)) {
      if (!item || typeof item !== 'object' || skipped(item.severity)) continue;
      const scope = Array.isArray(item.scope) ? item.scope.join(', ') : '';
      add({
        id: `${section === 'network_security' ? 'network' : 'ats'}:${slug(item.issue || item.description)}`,
        title: item.issue || item.description?.split(/[.\n]/)[0],
        severity: item.severity || item.status,
        description: [item.description, scope && `Scope: ${scope}`].filter(Boolean).join('\n'),
        location: file,
      });
    }
  }
  for (const [permission, item] of Object.entries(
    report.permissions &&
      typeof report.permissions === 'object' &&
      !Array.isArray(report.permissions)
      ? report.permissions
      : {},
  )) {
    if (norm(item?.status) !== 'dangerous') continue;
    add({
      id: `permission:${permission}`,
      title: `Dangerous permission: ${permission}`,
      severity: 'dangerous',
      description: [item.info, item.description].filter(Boolean).join('\n'),
      location: manifestFile,
      files: [{ path: manifestFile, lines: [] }],
    });
  }
  for (const entry of Array.isArray(report.secrets) ? report.secrets : []) {
    // Only the key name, length, and character class of a secret are kept.
    let key = 'value',
      value = '';
    if (typeof entry === 'string') {
      [key, value] = secretPair(entry);
    } else if (entry && typeof entry === 'object') {
      const pair = Object.entries(entry)[0] || [];
      [key, value] = [pair[0] || 'value', String(pair[1] ?? '')];
    }
    key =
      String(key)
        .trim()
        .replace(/[^\w.-]/g, '_')
        .slice(0, 80) || 'value';
    add({
      id: `secret:${key}`,
      title: `Possible hardcoded secret: ${key}`,
      severity: 'warning',
      cwe: 'CWE-798',
      masvs: 'MSTG-STORAGE-14',
      description: `MobSF matched a secret-like value for key "${key}" (${describeSecret(value).slice(1, -1)}). The value is not stored.`,
      location: 'application resources (key name only)',
    });
  }
  const certificate = report.certificate_analysis;
  for (const item of listOf(certificate, 'certificate_findings')) {
    const [severity, description, title] = Array.isArray(item)
      ? item
      : [item?.severity, item?.description, item?.title];
    if (!severity || skipped(severity)) continue;
    add({
      id: `certificate:${slug(title || description)}`,
      title: title || description,
      severity,
      description,
      location: 'signing certificate',
    });
  }
  const version = report.version_name || report.app_version || report.version || '';
  const identifier = report.package_name || report.bundle_id || '';
  return {
    target: `${report.app_name || identifier || 'Mobile app'}${version ? ` ${version}` : ''}${identifier ? ` (${identifier})` : ''}`,
    app: {
      name: String(report.app_name || identifier || 'Mobile app').slice(0, 120),
      version: String(version).slice(0, 40),
      identifier: String(identifier).slice(0, 200),
      platform,
    },
    scanDate: dateOf(report.timestamp || report.scan_date),
    findings,
  };
}

// ── PDF reports (layout parsed in scan-import-pdf.cjs, normalised here like the exports) ──

/** "Oct. 8, 2024, 5:11 p.m." (MobSF) → "Oct 8, 2024" so dateOf can read it. */
const pdfDate = text =>
  String(text || '').replace(/^([A-Z][a-z]{2,8})\.?\s+(\d{1,2}),\s*(\d{4}).*$/, '$1 $2, $3');

function invictiFromPdf({ target, scanTime, findings }, kept = savedWithin()) {
  return {
    target,
    host: hostOf(target),
    scanDate: dateOf(scanTime),
    findings: findings.map(finding => kept(invictiFinding(finding))),
  };
}

function mobsfFromPdf({ app, scanDate, findings }, kept = savedWithin()) {
  const name = app.name || app.identifier || 'Mobile app';
  return {
    target: `${name}${app.version ? ` ${app.version}` : ''}${app.identifier ? ` (${app.identifier})` : ''}`,
    app: {
      name: name.slice(0, 120),
      version: app.version.slice(0, 40),
      identifier: app.identifier.slice(0, 200),
      platform: app.platform,
    },
    scanDate: dateOf(pdfDate(scanDate)),
    findings: findings.map(finding => kept(mobsfFinding(finding))),
  };
}

module.exports = {
  isMobsf,
  invictiList,
  parseInvictiXml,
  parseInvictiJson,
  parseMobsf,
  invictiFromPdf,
  mobsfFromPdf,
};
