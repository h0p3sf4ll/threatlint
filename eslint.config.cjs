'use strict';
// ESLint flat config: correctness rules only. Layout belongs to Prettier (.prettierrc.json).
// The tools are installed in web/node_modules, so they are resolved from there.
// Run it with: npm --prefix web run lint
const path = require('node:path');
const { createRequire } = require('node:module');

const requireFromWeb = createRequire(path.join(__dirname, 'web', 'package.json'));
const globals = requireFromWeb('globals');

const RULES = {
  'no-undef': 'error',
  // ignoreRestSiblings: "const { secret, ...safe } = value" is the house idiom for omitting a key.
  'no-unused-vars': ['error', { args: 'none', caughtErrors: 'none', ignoreRestSiblings: true }],
  'no-dupe-keys': 'error',
  'no-unsafe-finally': 'error',
  'no-unreachable': 'error',
  'no-const-assign': 'error',
  'no-self-assign': 'error',
  'no-constant-condition': ['error', { checkLoops: false }],
  'eqeqeq': ['error', 'smart'],
};

// Violations that existed when these rules were adopted. Each entry allows exactly one message
// with this rule and text in this file, so the line may move but a new violation still fails.
// Remove an entry when its code is fixed.
const EXISTING_EXCEPTIONS = [
  // Dead code: an evidence pool is built and never used; link evidence is not checked against it.
  {
    file: 'web/lib/finding-intelligence-graph.cjs',
    rule: 'no-unused-vars',
    message: "'available' is assigned a value but never used.",
  },
  // Dead code: destructured and never read.
  {
    file: 'web/lib/avit-batch.cjs',
    rule: 'no-unused-vars',
    message: "'numbers' is assigned a value but never used.",
  },
  {
    file: 'web/lib/mcp.cjs',
    rule: 'no-unused-vars',
    message: "'reviews' is assigned a value but never used.",
  },
  {
    file: 'web/tests/api.test.cjs',
    rule: 'no-unused-vars',
    message: "'path' is assigned a value but never used.",
  },
  // Intentional: the trailing id wins over any id in inner.attrs.
  {
    file: 'web/lib/design-inputs.cjs',
    rule: 'no-dupe-keys',
    message: "Duplicate key 'id'.",
  },
  // Latent defect: a failed unlink in finally replaces the write error, or fails a good save.
  {
    file: 'web/lib/integration-management.cjs',
    rule: 'no-unsafe-finally',
    message: 'Unsafe usage of ThrowStatement.',
  },
];

function relativeToRoot(filename) {
  return path.relative(__dirname, filename).split(path.sep).join('/');
}

const existingExceptions = {
  meta: { name: 'threatlint-existing-exceptions' },
  supportsAutofix: true,
  preprocess(text) {
    return [text];
  },
  postprocess(messages, filename) {
    const file = relativeToRoot(filename);
    const allowed = EXISTING_EXCEPTIONS.filter(entry => entry.file === file).map(entry => ({
      ...entry,
    }));
    return messages.flat().filter(message => {
      const index = allowed.findIndex(
        entry => entry.rule === message.ruleId && entry.message === message.message,
      );
      if (index === -1) return true;
      allowed.splice(index, 1);
      return false;
    });
  },
};

const SCOPE = [
  'web/**/*.{js,cjs,mjs}',
  'teams-app/**/*.{js,cjs,mjs}',
  'ide/vscode/**/*.{js,cjs,mjs}',
  'docs-site/scripts/**/*.{js,cjs,mjs}',
  '.github/scripts/**/*.{js,cjs,mjs}',
];

module.exports = [
  {
    ignores: [
      '**/node_modules/**',
      // Kept in step with .prettierignore, so both tools see the same files.
      '**/coverage/**',
      '**/fixtures/**',
      '**/golden/**',
      '**/goldens/**',
      '**/__snapshots__/**',
      'web/release/**',
      'web/build-assets/**',
      'web/.web-state/**',
      'docs-site/.docusaurus/**',
      'docs-site/build/**',
      '**/*.min.{js,cjs,mjs}',
    ],
  },
  {
    // Node CommonJS: web/lib, web/tests, web/scripts, web/desktop and the other tool folders.
    files: SCOPE,
    ignores: ['web/public/**'],
    processor: existingExceptions,
    languageOptions: {
      ecmaVersion: 'latest',
      sourceType: 'commonjs',
      globals: { ...globals.node },
    },
    rules: RULES,
  },
  {
    // Classic browser scripts that share state through window.Threatlint* globals.
    files: ['web/public/**/*.js'],
    processor: existingExceptions,
    languageOptions: {
      ecmaVersion: 'latest',
      sourceType: 'script',
      globals: { ...globals.browser },
    },
    rules: RULES,
  },
  {
    // The Management parts. Each registers one factory on window.ThreatlintManagement and gets
    // every page global it uses from management.js by name, so no browser global but window is
    // defined here: no-undef proves each factory's dependency list complete.
    files: ['web/public/management-*.js'],
    languageOptions: {
      globals: {
        ...Object.fromEntries(Object.keys(globals.browser).map(name => [name, 'off'])),
        window: 'readonly',
      },
    },
  },
  {
    // These scripts also export themselves to the Node tests behind a typeof module guard.
    files: [
      'web/public/activity-log.js',
      'web/public/app.js',
      'web/public/platform-controls.js',
      'web/public/poller-pager.js',
    ],
    languageOptions: { globals: { module: 'writable' } },
  },
  {
    // The Workbench shell modules take every page capability from env or from app.js's shell, so
    // no-undef proves each module's dependency list: no browser global but window (for its one
    // registration, which ui-workbench-architecture checks) and CustomEvent, URL and Blob.
    files: ['web/public/workbench-*.js'],
    languageOptions: {
      globals: {
        ...Object.fromEntries(Object.keys(globals.browser).map(name => [name, 'off'])),
        window: 'readonly',
        CustomEvent: 'readonly',
        URL: 'readonly',
        Blob: 'readonly',
      },
    },
  },
  {
    // Node files whose callbacks run in a browser page (Playwright page.evaluate) or a renderer.
    files: [
      'web/tests/**/*-smoke.cjs',
      'web/scripts/build-videos.cjs',
      'web/desktop/splash-preload.cjs',
    ],
    languageOptions: { globals: { ...globals.browser } },
  },
  {
    files: ['**/*.mjs'],
    languageOptions: { sourceType: 'module' },
  },
];
