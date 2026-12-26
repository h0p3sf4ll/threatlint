'use strict';

// Writes the endpoint part of docs/http-api.md from web/public/openapi.json, the one description of the
// Workbench's HTTP API, which the API explorer reads too. The text above MARKER is written by hand.
// Before anything can start a program: on Windows, search PATH only, never a working folder.
require('../lib/program-search.cjs');

const fs = require('node:fs');
const path = require('node:path');

const SPEC = path.resolve(__dirname, '../public/openapi.json');
const PAGE = path.resolve(__dirname, '../../docs/http-api.md');
const MARKER =
  '<!-- Generated from web/public/openapi.json by web/scripts/http-api-reference.cjs. Do not edit below this line. -->';
const METHODS = ['get', 'post', 'put', 'patch', 'delete'];

/** Text for a page: code spans as they are, angle brackets outside them as text. */
const prose = text =>
  String(text)
    .split(/(`[^`]*`)/)
    .map((part, index) => (index % 2 ? part : part.replaceAll('<', '&lt;').replaceAll('>', '&gt;')))
    .join('');
const cell = text => prose(text).replace(/\s+/g, ' ').replaceAll('|', '\\|');
const code = value => `\`${typeof value === 'string' ? value : JSON.stringify(value)}\``;

function type(schema) {
  const variants = schema.anyOf || schema.oneOf;
  if (variants) return [...new Set(variants.map(type))].join(' or ');
  if (Array.isArray(schema.type)) return schema.type.join(' or ');
  if (schema.type === 'array') return `array of ${type(schema.items || {})}`;
  if (schema.const !== undefined) return code(schema.const);
  return schema.type || 'any';
}

/** What a schema allows, in words: the description, the values and the limits. */
function notes(schema, description = schema.description) {
  const values = schema.enum || schema.items?.enum;
  const limits = [
    ['minimum', 'at least'],
    ['maximum', 'at most'],
    ['minLength', 'at least', ' characters'],
    ['maxLength', 'at most', ' characters'],
    ['minItems', 'at least', ' entries'],
    ['maxItems', 'at most', ' entries'],
  ]
    .filter(([key]) => Object.hasOwn(schema, key) && !(key.startsWith('min') && schema[key] < 2))
    .map(([key, label, unit = '']) => `${label} ${schema[key]}${unit}`);
  return (
    [
      description,
      values && `Values: ${values.map(code).join(', ')}.`,
      Object.hasOwn(schema, 'default') && `Default: ${code(schema.default)}.`,
      limits.length && `Limits: ${limits.join(', ')}.`,
    ]
      .filter(Boolean)
      .join(' ') || '—'
  );
}

/** The one value that a field can have, or undefined. */
const only = field => (field.enum?.length === 1 ? field.enum[0] : field.const);

/** How a page names one variant of an object: by its fixed fields, such as `type` set to `bearer`. */
const variantName = ({ properties = {} }) =>
  Object.entries(properties)
    .filter(([, field]) => only(field) !== undefined)
    .map(([name, field]) => `${code(name)} set to ${code(only(field))}`)
    .join(' and ');

/** The fields of an object, or of an array's entries, with those of its variants under one name each. */
function fields(schema) {
  const variants = [...(schema.oneOf || []), ...(schema.anyOf || []), ...(schema.allOf || [])];
  const objects = variants.filter(variant => variant.properties);
  const found = new Map();
  for (const object of [schema, ...objects])
    for (const [name, field] of Object.entries(object.properties || {})) {
      const same = found.get(name) || { uses: [], own: object === schema };
      same.uses.push({ field, object });
      found.set(name, same);
    }
  return [...found].map(([name, { uses, own }]) => {
    const required = ({ object }) => Boolean(object.required?.includes(name));
    if (own) return { name, schema: uses[0].field, required: required(uses[0]) };
    const values = uses.flatMap(({ field }) =>
      Object.hasOwn(field, 'const') ? [field.const] : field.enum || [],
    );
    const fixed = uses.every(({ field }) => Object.hasOwn(field, 'const') || field.enum);
    const names = uses.map(({ object }) => variantName(object)).filter(Boolean);
    const partial = uses.length < objects.length && names.length === uses.length;
    const description = [
      partial && `With ${names.join(', or ')}.`,
      ...new Set(
        uses.map(({ field }) =>
          field.description && only(field) !== undefined
            ? `${code(only(field))}: ${field.description}`
            : field.description,
        ),
      ),
    ];
    return {
      name,
      schema: {
        ...uses[0].field,
        ...(fixed ? { const: undefined, enum: [...new Set(values)] } : {}),
        description: description.filter(Boolean).join(' '),
      },
      required: uses.length === objects.length && uses.every(required),
    };
  });
}

/** A row for each field of a body, and for each field inside it. */
function bodyRows(schema, prefix = '') {
  return fields(schema).flatMap(({ name, schema: field, required }) => [
    row(`${prefix}${name}`, 'body', field, required),
    ...bodyRows(field, `${prefix}${name}.`),
    ...(field.items ? bodyRows(field.items, `${prefix}${name}[].`) : []),
  ]);
}

const row = (name, place, schema, required, description) =>
  `| ${code(name)} | ${place} | ${cell(type(schema))} | ${required ? '**Yes**' : 'No'} | ${cell(notes(schema, description))} |`;

function endpoint(method, address, operation) {
  const lines = [`### \`${method.toUpperCase()} ${address}\``, '', prose(operation.summary), ''];
  if (operation['x-permission'])
    lines.push(
      `**Permission:** \`${operation['x-permission']}\`.${operation['x-uses-credential'] ? ' Uses a saved connection, a sign-in or a key you send.' : ''}`,
      '',
    );
  if (operation.description) lines.push(prose(operation.description), '');
  const [contentType, body] = Object.entries(operation.requestBody?.content || {})[0] || [];
  const rows = [
    ...(operation.parameters || []).map(parameter =>
      row(
        parameter.name,
        parameter.in,
        parameter.schema,
        parameter.required,
        parameter.description,
      ),
    ),
    ...bodyRows(body?.schema || {}),
  ];
  if (rows.length)
    lines.push(
      '| Parameter | In | Type | Required | Notes |',
      '| --- | --- | --- | --- | --- |',
      ...rows,
      '',
    );
  if (body && contentType !== 'application/json')
    lines.push(`Send the body as \`${contentType}\`.`, '');
  if (body?.example !== undefined)
    lines.push('```json', JSON.stringify(body.example, null, 2), '```', '');
  const answers = Object.entries(operation.responses);
  lines.push(
    '| Status | Answer |',
    '| --- | --- |',
    ...answers.map(([status, { description }]) => `| ${status} | ${cell(description)} |`),
    '',
  );
  return lines;
}

function render(spec) {
  const areas = new Map(spec.tags.map(tag => [tag.name, { ...tag, operations: [] }]));
  for (const [address, item] of Object.entries(spec.paths))
    for (const method of METHODS)
      if (item[method])
        areas.get(item[method].tags[0]).operations.push([method, address, item[method]]);
  const anchor = name => name.toLowerCase().replaceAll(' ', '-');
  const lines = [
    MARKER,
    '',
    '## Areas',
    '',
    '| Area | Endpoints |',
    '| --- | --- |',
    ...[...areas.values()].map(
      ({ name, operations }) => `| [${name}](#${anchor(name)}) | ${operations.length} |`,
    ),
    '',
  ];
  for (const { name, description, operations } of areas.values()) {
    lines.push(`## ${name}`, '');
    if (description) lines.push(prose(description), '');
    for (const operation of operations) lines.push(...endpoint(...operation));
  }
  return `${lines.join('\n').trimEnd()}\n`;
}

/** The page as it should be: its own first part, then the endpoints. */
function expected(page, spec) {
  const at = page.indexOf(MARKER);
  if (at === -1) throw new Error(`docs/http-api.md has lost the line "${MARKER}"`);
  return page.slice(0, at) + render(spec);
}

function main() {
  const args = process.argv.slice(2);
  if (args.length > 1 || (args.length && args[0] !== '--check'))
    throw new Error('Usage: node scripts/http-api-reference.cjs [--check]');
  const page = fs.readFileSync(PAGE, 'utf8').replaceAll('\r\n', '\n');
  const next = expected(page, JSON.parse(fs.readFileSync(SPEC, 'utf8')));
  if (args[0] !== '--check') fs.writeFileSync(PAGE, next);
  else if (page !== next)
    throw new Error(
      'HTTP API reference is stale. Run npm --prefix web run docs:api and commit docs/http-api.md.',
    );
  console.log(`docs/http-api.md ${args.length ? 'matches' : 'was written from'} openapi.json.`);
}

if (require.main === module)
  try {
    main();
  } catch (error) {
    console.error(error.message);
    process.exitCode = 1;
  }

module.exports = { METHODS, PAGE, SPEC, expected };
