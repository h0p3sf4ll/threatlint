'use strict';

// Characterization tests for the Sources connect form in web/public/sources-page.js: what each SCM
// provider shows, requires, checks and sends, run from the real browser script against the fake
// DOM. They pin what a refactor of providerChanged and connectSource must preserve.

const assert = require('node:assert/strict');
const { describe, it } = require('node:test');
const {
  DetailEvent,
  createDocument,
  idsFromIndexHtml,
  loadWithKernel,
  response,
  settle,
} = require('./helpers/dom.cjs');
const { router } = require('./helpers/ui-router.cjs');
const { SOURCE_MANAGER_CAPABILITIES } = require('../lib/scm.cjs');
const { loadOperations } = require('./helpers/operations-scripts.cjs');
const { loadCatalog, workbenchSourceProviderIds } = require('./helpers/integration-catalog.cjs');

const IDS = idsFromIndexHtml();
const PROVIDERS = ['github', 'azure-devops', 'bitbucket', 'bitbucket-server', 'gitlab'];
// GitHub Enterprise sessions start from a saved Integrations connection; the Connect source form never offers them.
const WORKBENCH_ONLY = workbenchSourceProviderIds(loadCatalog());
const TOKEN = 'synthetic-token';

const ADO_ORGANIZATION = {
  label: 'Azure DevOps organization',
  placeholder: 'your-organization',
  note: 'Organization name only, not a URL. For example: your-team.',
};
const BITBUCKET_WORKSPACE = {
  label: 'Bitbucket workspace',
  placeholder: 'your-workspace',
  note: 'Workspace ID only, not a URL: the part after bitbucket.org/. For example: your-team.',
};
const GITLAB_GROUP = {
  label: 'GitLab group (optional)',
  placeholder: 'group/subgroup',
  note:
    'A group full path such as acme/platform lists only that group and its subgroups. Leave ' +
    'empty for every project you are a member of.',
};
const DATA_CENTER_URL = {
  label: 'Bitbucket Data Center URL',
  placeholder: 'https://bitbucket.example.com',
  note: 'The https:// address you open Bitbucket at, including any context path such as /bitbucket.',
};
const GITLAB_URL = {
  label: 'GitLab URL (optional)',
  placeholder: 'https://gitlab.com',
  note:
    'Leave empty for gitlab.com. For GitLab Self-Managed or Dedicated, the https:// address you ' +
    'open GitLab at, including any port or relative URL root such as /gitlab.',
};
const DEFAULT_TOKEN_NOTE = 'Use a token with repository read access for this session.';
const GITLAB_TOKEN_NOTE =
  'Use a GitLab personal, group or project access token with the read_api and read_repository ' +
  'scopes, for this session only.';

// What the form shows after each provider is chosen. A hidden field keeps the Azure DevOps or
// Data Center wording.
const FORMS = {
  github: {
    shown: { organization: false, email: false, baseUrl: false },
    required: { organization: false, baseUrl: false },
    organization: ADO_ORGANIZATION,
    baseUrl: DATA_CENTER_URL,
    tokenNote: DEFAULT_TOKEN_NOTE,
  },
  'azure-devops': {
    shown: { organization: true, email: false, baseUrl: false },
    required: { organization: true, baseUrl: false },
    organization: ADO_ORGANIZATION,
    baseUrl: DATA_CENTER_URL,
    tokenNote: DEFAULT_TOKEN_NOTE,
  },
  bitbucket: {
    shown: { organization: true, email: true, baseUrl: false },
    required: { organization: true, baseUrl: false },
    organization: BITBUCKET_WORKSPACE,
    baseUrl: DATA_CENTER_URL,
    tokenNote: DEFAULT_TOKEN_NOTE,
  },
  'bitbucket-server': {
    shown: { organization: false, email: false, baseUrl: true },
    required: { organization: false, baseUrl: true },
    organization: ADO_ORGANIZATION,
    baseUrl: DATA_CENTER_URL,
    tokenNote: DEFAULT_TOKEN_NOTE,
  },
  gitlab: {
    shown: { organization: true, email: false, baseUrl: true },
    required: { organization: false, baseUrl: false },
    organization: GITLAB_GROUP,
    baseUrl: GITLAB_URL,
    tokenNote: GITLAB_TOKEN_NOTE,
  },
};

const EMAIL_LABEL = 'Atlassian account email ';
const EMAIL_LABEL_HINT = 'API tokens only';
const EMAIL_NOTE = 'Leave empty for a workspace, project or repository access token.';
const EMAIL_PLACEHOLDER = 'you@company.com';

/**
 * The email field's label and note have no id, so the fake page gets them as index.html writes
 * them: a label holding a span.subtle hint, and a note paragraph.
 */
function addEmailMarkup(document) {
  const field = document.getElementById('scm-email-field');
  const label = document.createElement('label');
  label.setAttribute('for', 'scm-email');
  const hint = document.createElement('span');
  hint.className = 'subtle';
  hint.textContent = EMAIL_LABEL_HINT;
  label.append(document.createTextNode(EMAIL_LABEL), hint);
  const note = document.createElement('p');
  note.className = 'field-note subtle';
  note.textContent = EMAIL_NOTE;
  field.append(label, note);
  const input = document.getElementById('scm-email');
  input.placeholder = EMAIL_PLACEHOLDER;
  input.required = false;
  return { label, hint, note };
}

/** Loads the Operations scripts on a page built from index.html's ids; Sources is hidden. */
function sourcesPage(options = {}) {
  const document = createDocument({ ids: IDS });
  const node = id => document.getElementById(id);
  node('view-sources').hidden = !options.sourcesVisible;
  node('view-runtime').hidden = true;
  const email = addEmailMarkup(document);
  const requests = [];
  const route = options.route || router([]);
  const fetch = async (url, init = {}) => {
    const request = { url, method: init.method, body: init.body };
    requests.push(request);
    return route(request);
  };
  // sources-page.js and runtime-scan.js order their polls and pages through poller-pager.js,
  // loaded after the kernel as on the page.
  const context = loadWithKernel('poller-pager.js', {
    document,
    window: new EventTarget(),
    fetch,
    CustomEvent: DetailEvent,
    URL,
    URLSearchParams,
    AbortController,
    TextEncoder,
    MutationObserver: class {
      observe() {}
    },
    requestAnimationFrame: () => 0,
    setTimeout: () => 0,
    clearTimeout() {},
  });
  loadOperations(context);
  return { document, node, requests, email };
}

const posts = page => page.requests.filter(request => request.method === 'POST');
const focusedId = page => page.document.activeElement?.id;
const statusOf = page => ({
  text: page.node('scm-status').textContent,
  error: page.node('scm-status').classList.contains('error'),
});

function choose(page, provider) {
  page.node('scm-provider').value = provider;
  page.node('scm-provider').dispatchEvent(new Event('change'));
}

/** Opens the connect form, picks the provider, fills the fields and submits it. */
async function connect(provider, fields = {}) {
  const page = sourcesPage({
    route: router([['/api/scm/connections', response({}, { status: 400 })]]),
  });
  page.node('scm-add-connection').click();
  choose(page, provider);
  const { organization = '', email = '', baseUrl = '', token = TOKEN } = fields;
  page.node('scm-organization').value = organization;
  page.node('scm-email').value = email;
  page.node('scm-base-url').value = baseUrl;
  page.node('scm-token').value = token;
  page.node('scm-connection-form').dispatchEvent(new Event('submit', { cancelable: true }));
  await settle(4);
  return page;
}

function shownForm(page) {
  const { node } = page;
  const words = id => ({
    label: node(`${id}-label`).textContent,
    placeholder: node(id).placeholder,
    note: node(`${id}-note`).textContent,
  });
  return {
    shown: {
      organization: !node('scm-organization-field').hidden,
      email: !node('scm-email-field').hidden,
      baseUrl: !node('scm-base-url-field').hidden,
    },
    enabled: {
      organization: !node('scm-organization').disabled,
      email: !node('scm-email').disabled,
      baseUrl: !node('scm-base-url').disabled,
    },
    required: {
      organization: node('scm-organization').required,
      baseUrl: node('scm-base-url').required,
    },
    organization: words('scm-organization'),
    baseUrl: words('scm-base-url'),
    tokenNote: node('scm-token-note').textContent,
  };
}

function emailMarkup(page) {
  const { label, hint, note } = page.email;
  return {
    children: label.childNodes.map(child => child.nodeType),
    label: label.textContent,
    hint: [hint.parentNode === label, hint.className, hint.textContent],
    note: note.textContent,
    placeholder: page.node('scm-email').placeholder,
    required: page.node('scm-email').required,
  };
}

const EMAIL_AS_WRITTEN = {
  children: [3, 1],
  label: EMAIL_LABEL + EMAIL_LABEL_HINT,
  hint: [true, 'subtle', EMAIL_LABEL_HINT],
  note: EMAIL_NOTE,
  placeholder: EMAIL_PLACEHOLDER,
  required: false,
};

describe('Feature: the connect form shows what each SCM provider needs', () => {
  for (const provider of PROVIDERS) {
    it(
      `Scenario: Given the connect form, when ${provider} is chosen, then its fields are shown, ` +
        'enabled and required as pinned with their exact wording and token note',
      () => {
        const page = sourcesPage();
        page.node('scm-add-connection').click();
        // Start from another provider so every write is observed.
        choose(page, provider === 'gitlab' ? 'github' : 'gitlab');
        choose(page, provider);
        const expected = FORMS[provider];
        assert.deepEqual(shownForm(page), {
          shown: expected.shown,
          enabled: expected.shown,
          required: expected.required,
          organization: expected.organization,
          baseUrl: expected.baseUrl,
          tokenNote: expected.tokenNote,
        });
      },
    );

    it(
      `Scenario: Given the email field as index.html writes it, when ${provider} is chosen, ` +
        'then its label keeps the span.subtle hint and its label, note, placeholder and ' +
        'required are unchanged',
      () => {
        const page = sourcesPage();
        page.node('scm-add-connection').click();
        for (const other of PROVIDERS) choose(page, other);
        choose(page, provider);
        assert.deepEqual(emailMarkup(page), EMAIL_AS_WRITTEN);
      },
    );
  }

  it(
    'Scenario: Given a typed token, when the provider changes, then the token field is cleared ' +
      'each time',
    () => {
      const page = sourcesPage();
      page.node('scm-add-connection').click();
      for (const provider of [...PROVIDERS, 'github']) {
        page.node('scm-token').value = 'typed-before-change';
        choose(page, provider);
        assert.equal(page.node('scm-token').value, '', provider);
      }
    },
  );

  it(
    'Scenario: Given a provider id the form does not know, when it is chosen, then every ' +
      'optional field is hidden and the Azure DevOps, Data Center and default token wording stay',
    () => {
      const page = sourcesPage();
      page.node('scm-add-connection').click();
      choose(page, 'gitlab');
      choose(page, 'foo');
      assert.deepEqual(shownForm(page), {
        shown: { organization: false, email: false, baseUrl: false },
        enabled: { organization: false, email: false, baseUrl: false },
        required: { organization: false, baseUrl: false },
        organization: ADO_ORGANIZATION,
        baseUrl: DATA_CENTER_URL,
        tokenNote: DEFAULT_TOKEN_NOTE,
      });
    },
  );
});

describe('Feature: the connect form checks each field before the token leaves the page', () => {
  const REFUSALS = [
    [
      'azure-devops',
      'an empty organization',
      {},
      'Enter an Azure DevOps organization name, not a URL.',
      'scm-organization',
    ],
    [
      'azure-devops',
      'an organization URL',
      { organization: 'https://dev.azure.com/acme' },
      'Enter an Azure DevOps organization name, not a URL.',
      'scm-organization',
    ],
    [
      'bitbucket',
      'an empty workspace',
      {},
      'Enter the Bitbucket workspace ID (the part after bitbucket.org/), not a URL.',
      'scm-organization',
    ],
    [
      'bitbucket',
      'a workspace URL',
      { organization: 'bitbucket.org/acme' },
      'Enter the Bitbucket workspace ID (the part after bitbucket.org/), not a URL.',
      'scm-organization',
    ],
    [
      'bitbucket',
      'an invalid email',
      { organization: 'acme', email: 'not-an-email' },
      'Enter a valid Atlassian account email, or leave it empty for an access token.',
      'scm-email',
    ],
    [
      'bitbucket',
      'a bad workspace and a bad email',
      { organization: 'https://bitbucket.org/acme', email: 'not-an-email' },
      'Enter the Bitbucket workspace ID (the part after bitbucket.org/), not a URL.',
      'scm-organization',
    ],
    [
      'bitbucket-server',
      'an empty server URL',
      {},
      'Enter the https:// address of your Bitbucket Data Center server.',
      'scm-base-url',
    ],
    [
      'bitbucket-server',
      'an http server URL',
      { baseUrl: 'http://bitbucket.example.com' },
      'Enter the https:// address of your Bitbucket Data Center server.',
      'scm-base-url',
    ],
    [
      'gitlab',
      'a group URL',
      { organization: 'https://gitlab.com/acme' },
      'Enter a GitLab group full path such as acme/platform, not a URL, or leave it empty.',
      'scm-organization',
    ],
    [
      'gitlab',
      'a group with ..',
      { organization: 'acme/..platform' },
      'Enter a GitLab group full path such as acme/platform, not a URL, or leave it empty.',
      'scm-organization',
    ],
    [
      'gitlab',
      'a group longer than 255 characters',
      { organization: `${'a'.repeat(200)}/${'b'.repeat(55)}` },
      'Enter a GitLab group full path such as acme/platform, not a URL, or leave it empty.',
      'scm-organization',
    ],
    [
      'gitlab',
      'a server URL with credentials',
      { baseUrl: 'https://user@gitlab.example.com' },
      'Enter the https:// address of your GitLab server, or leave it empty for gitlab.com.',
      'scm-base-url',
    ],
    [
      'gitlab',
      'a bad group and a bad server URL',
      { organization: 'https://gitlab.com/acme', baseUrl: 'ftp://gitlab.example.com' },
      'Enter a GitLab group full path such as acme/platform, not a URL, or leave it empty.',
      'scm-organization',
    ],
  ];
  for (const [provider, what, fields, message, focus] of REFUSALS) {
    it(
      `Scenario: Given ${provider} with ${what}, when the form is submitted, then the status ` +
        `shows the field's message, focus goes to #${focus} and nothing is sent`,
      async () => {
        const page = await connect(provider, fields);
        assert.deepEqual(statusOf(page), { text: message, error: true });
        assert.equal(focusedId(page), focus);
        assert.deepEqual(posts(page), []);
        assert.equal(page.node('scm-token').value, TOKEN, 'the token stays for a retry');
      },
    );
  }

  it(
    'Scenario: Given a 255-character GitLab group, when the form is submitted, then it is ' +
      'accepted, while one more character is refused',
    async () => {
      const group = `${'a'.repeat(200)}/${'b'.repeat(54)}`;
      const accepted = await connect('gitlab', { organization: group });
      assert.equal(JSON.parse(posts(accepted)[0].body).organization, group);
      const refused = await connect('gitlab', { organization: `${group}b` });
      assert.deepEqual(posts(refused), []);
    },
  );

  it(
    'Scenario: Given an empty token and an invalid field, when the form is submitted, then the ' +
      'token message comes first and focus goes to the token field',
    async () => {
      const page = await connect('azure-devops', { organization: 'not valid!', token: '   ' });
      assert.deepEqual(statusOf(page), { text: 'Enter a repository-read token.', error: true });
      assert.equal(focusedId(page), 'scm-token');
      assert.deepEqual(posts(page), []);
    },
  );

  it(
    'Scenario: Given the connect fieldset is disabled, when the form is submitted, then no ' +
      'status is written and nothing is sent',
    async () => {
      const page = sourcesPage();
      page.node('scm-status').textContent = 'unchanged';
      assert.equal(page.node('scm-connection-fields').disabled, true);
      page.node('scm-provider').value = 'azure-devops';
      page.node('scm-organization').value = 'not valid!';
      page.node('scm-token').value = '';
      page.node('scm-connection-form').dispatchEvent(new Event('submit', { cancelable: true }));
      await settle(4);
      assert.equal(page.node('scm-status').textContent, 'unchanged');
      assert.equal(focusedId(page), undefined);
      assert.deepEqual(posts(page), []);
    },
  );
});

describe('Feature: the connect form sends only the fields the provider uses', () => {
  const BODIES = [
    ['github', { organization: 'stale', email: 'a@b.co', baseUrl: 'https://x.example' }, {}],
    ['azure-devops', { organization: ' acme-org ' }, { organization: 'acme-org' }],
    ['bitbucket', { organization: 'acme' }, { organization: 'acme' }],
    [
      'bitbucket',
      { organization: 'acme', email: ' dev@acme.example ' },
      { organization: 'acme', email: 'dev@acme.example' },
    ],
    [
      'bitbucket-server',
      { organization: 'stale', baseUrl: 'https://bitbucket.acme.example/bitbucket' },
      { baseUrl: 'https://bitbucket.acme.example/bitbucket' },
    ],
    ['gitlab', {}, {}],
    ['gitlab', { organization: 'acme/platform' }, { organization: 'acme/platform' }],
    [
      'gitlab',
      { organization: 'acme', baseUrl: 'https://gitlab.acme.example:8443/gitlab' },
      { organization: 'acme', baseUrl: 'https://gitlab.acme.example:8443/gitlab' },
    ],
    [
      'gitlab',
      { baseUrl: 'https://gitlab.acme.example' },
      { baseUrl: 'https://gitlab.acme.example' },
    ],
  ];
  for (const [provider, fields, extra] of BODIES) {
    it(
      `Scenario: Given ${provider} with ${JSON.stringify(fields)}, when the form is submitted, ` +
        'then one POST carries exactly provider, token and the used non-empty fields, in order',
      async () => {
        const page = await connect(provider, fields);
        const sent = posts(page);
        assert.deepEqual(
          sent.map(request => request.url),
          ['/api/scm/connections'],
        );
        assert.equal(sent[0].body, JSON.stringify({ provider, token: TOKEN, ...extra }));
      },
    );
  }

  it(
    'Scenario: Given an invalid organization typed under Azure DevOps, when GitHub or ' +
      'Bitbucket Data Center is chosen instead, then the stale value is neither checked nor sent',
    async () => {
      for (const [provider, extra] of [
        ['github', {}],
        ['bitbucket-server', { baseUrl: 'https://bitbucket.acme.example' }],
      ]) {
        const page = sourcesPage({
          route: router([['/api/scm/connections', response({}, { status: 400 })]]),
        });
        page.node('scm-add-connection').click();
        choose(page, 'azure-devops');
        page.node('scm-organization').value = 'https://dev.azure.com/not valid';
        choose(page, provider);
        page.node('scm-base-url').value = extra.baseUrl || '';
        page.node('scm-token').value = TOKEN;
        page.node('scm-connection-form').dispatchEvent(new Event('submit', { cancelable: true }));
        await settle(4);
        const bodies = posts(page).map(request => request.body);
        assert.deepEqual(bodies, [JSON.stringify({ provider, token: TOKEN, ...extra })], provider);
      }
    },
  );

  it(
    'Scenario: Given an invalid base URL typed under GitLab, when Azure DevOps is chosen ' +
      'instead, then the stale value is neither checked nor sent',
    async () => {
      const page = sourcesPage({
        route: router([['/api/scm/connections', response({}, { status: 400 })]]),
      });
      page.node('scm-add-connection').click();
      choose(page, 'gitlab');
      page.node('scm-base-url').value = 'ftp://not-valid';
      page.node('scm-email').value = 'not-an-email';
      choose(page, 'azure-devops');
      page.node('scm-organization').value = 'acme';
      page.node('scm-token').value = TOKEN;
      page.node('scm-connection-form').dispatchEvent(new Event('submit', { cancelable: true }));
      await settle(4);
      assert.deepEqual(
        posts(page).map(request => request.body),
        [JSON.stringify({ provider: 'azure-devops', token: TOKEN, organization: 'acme' })],
      );
    },
  );
});

describe('Feature: connection rows and reconnect prefill per SCM provider', () => {
  const listed = connections =>
    sourcesPage({
      sourcesVisible: true,
      route: router([
        ['/api/management/connections', response({ connections: [] })],
        ['/api/scm/connections', response(connections)],
        [/\/repositories\?/, response({ repositories: [], hasMore: false })],
      ]),
    });
  const rows = page =>
    page
      .node('scm-connections')
      .children.map(row => [
        row.querySelector('.scm-connection-select > span').className,
        row.querySelector('.scm-connection-select > span').textContent,
        row.querySelector('strong').textContent,
      ]);

  it(
    'Scenario: Given a live connection for each provider, a GitHub Enterprise one and an unknown ' +
      'one, when they are listed, then each row carries its mark and name, GitHub Enterprise ' +
      'the GitHub mark and its label, and the unknown id shows AZ and Source',
    async () => {
      const page = listed(
        [...PROVIDERS, ...WORKBENCH_ONLY, 'foo'].map((provider, index) => ({
          id: `c${index}`,
          provider,
          account: 'acme',
          ...(WORKBENCH_ONLY.includes(provider) ? { label: 'GitHub Enterprise · acme' } : {}),
        })),
      );
      await settle(10);
      assert.deepEqual(rows(page), [
        ['scm-provider-mark', 'GH', 'GitHub'],
        ['scm-provider-mark azure', 'AZ', 'Azure DevOps'],
        ['scm-provider-mark bitbucket', 'BB', 'Bitbucket Cloud'],
        ['scm-provider-mark bitbucket', 'BD', 'Bitbucket Data Center'],
        ['scm-provider-mark gitlab', 'GL', 'GitLab'],
        ...WORKBENCH_ONLY.map(() => ['scm-provider-mark', 'GH', 'GitHub Enterprise · acme']),
        ['scm-provider-mark azure', 'AZ', 'Source'],
      ]);
    },
  );

  for (const provider of ['constructor', 'toString']) {
    it(
      `Scenario: Given a connection whose provider is ${provider}, when it is listed, then ` +
        'the listing fails as it does today and the load error is shown',
      async () => {
        const page = listed([
          { id: 'c1', provider: 'github', account: 'acme' },
          { id: 'c2', provider, account: 'acme' },
        ]);
        await settle(10);
        assert.deepEqual(statusOf(page), {
          text:
            'Source connections could not be loaded. The local runner may not support source ' +
            'connections yet; use Refresh to retry.',
          error: true,
        });
        assert.deepEqual(rows(page), [['scm-provider-mark', 'GH', 'GitHub']]);
      },
    );
  }

  const PREFILLS = [
    [
      'bitbucket-server',
      'bitbucket.acme.example',
      { organization: '', baseUrl: 'https://bitbucket.acme.example' },
    ],
    ['gitlab', 'gitlab.acme.example', { organization: '', baseUrl: 'https://gitlab.acme.example' }],
    ['gitlab', 'gitlab.com', { organization: '', baseUrl: '' }],
    ['azure-devops', 'acme-org', { organization: 'acme-org', baseUrl: '' }],
    ['bitbucket', 'acme', { organization: 'acme', baseUrl: '' }],
    ['github', 'acme', { organization: '', baseUrl: '' }],
  ];
  for (const [provider, account, expected] of PREFILLS) {
    it(
      `Scenario: Given an unconnected ${provider} source for ${account}, when Reconnect is ` +
        'pressed, then the form opens on that provider with its fields prefilled as pinned',
      async () => {
        const page = listed([{ id: 'r1', provider, account, connected: false }]);
        await settle(10);
        page.node('scm-connections').querySelector('.scm-reconnect').click();
        await settle(2);
        assert.equal(page.node('scm-provider').value, provider);
        assert.deepEqual(
          {
            organization: page.node('scm-organization').value,
            baseUrl: page.node('scm-base-url').value,
          },
          expected,
        );
        assert.deepEqual(shownForm(page).shown, FORMS[provider].shown);
        assert.equal(focusedId(page), 'scm-token');
        assert.equal(
          page.node('scm-status').textContent,
          `Enter a new token to reconnect ${account}.`,
        );
      },
    );
  }
});

// The server publishes each provider's form fields as capability flags. The browser form is a
// separate literal (SOURCE_PROVIDER_FORMS in sources-page.js); this compares the two by value.
describe("Feature: the connect form matches the server's source-provider capabilities", () => {
  const FLAGS = {
    organizationRequired: ['organization', 'required'],
    organizationOptional: ['organization', 'optional'],
    emailOptional: ['email', 'optional'],
    baseUrlRequired: ['baseUrl', 'required'],
    baseUrlOptional: ['baseUrl', 'optional'],
  };
  const NOT_FORM_FIELDS = ['apiOrigin', 'gitOrigin', 'tokenPermissions'];
  const ELEMENTS = {
    organization: 'scm-organization',
    email: 'scm-email',
    baseUrl: 'scm-base-url',
  };

  function modes(id, capability) {
    const result = { organization: null, email: null, baseUrl: null };
    for (const key of Object.keys(capability)) {
      if (Object.hasOwn(FLAGS, key)) {
        const [field, mode] = FLAGS[key];
        assert.equal(result[field], null, `${id}: two flags for ${field}`);
        result[field] = mode;
      } else {
        assert.ok(NOT_FORM_FIELDS.includes(key), `${id}: unknown capability ${key}; map it here`);
      }
    }
    return result;
  }

  it(
    'Scenario: Given the server lists the source providers, when compared with this suite, then ' +
      "the suite covers exactly the server's providers in the same order (the #scm-provider " +
      'options are compared with the catalogue in integration-catalog-drift)',
    () => {
      assert.deepEqual(Object.keys(SOURCE_MANAGER_CAPABILITIES.providers), [
        ...PROVIDERS,
        ...WORKBENCH_ONLY,
      ]);
    },
  );

  // The refusal each provider gives for an invalid value in each field it shows: a reviewed
  // table, so a new provider adds its row and every field it shows must have a check and a message.
  const INVALID = 'not valid!';
  const VALID = {
    organization: 'acme',
    email: 'dev@example.com',
    baseUrl: 'https://scm.example.com',
  };
  const REFUSED = {
    github: {},
    'azure-devops': { organization: 'Enter an Azure DevOps organization name, not a URL.' },
    bitbucket: {
      organization: 'Enter the Bitbucket workspace ID (the part after bitbucket.org/), not a URL.',
      email: 'Enter a valid Atlassian account email, or leave it empty for an access token.',
    },
    'bitbucket-server': {
      baseUrl: 'Enter the https:// address of your Bitbucket Data Center server.',
    },
    gitlab: {
      organization:
        'Enter a GitLab group full path such as acme/platform, not a URL, or leave it empty.',
      baseUrl:
        'Enter the https:// address of your GitLab server, or leave it empty for gitlab.com.',
    },
  };

  for (const [id, capability] of Object.entries(SOURCE_MANAGER_CAPABILITIES.providers).filter(
    ([id]) => PROVIDERS.includes(id),
  )) {
    it(
      `Scenario: Given the ${id} capabilities, when ${id} is chosen, then the form shows and ` +
        'enables exactly the flagged fields and requires the required ones',
      () => {
        const expected = modes(id, capability);
        const page = sourcesPage();
        page.node('scm-add-connection').click();
        choose(page, id);
        const form = shownForm(page);
        for (const [field, mode] of Object.entries(expected)) {
          assert.equal(form.shown[field], mode !== null, `${id}.${field} shown`);
          assert.equal(form.enabled[field], mode !== null, `${id}.${field} enabled`);
          if (field !== 'email') {
            assert.equal(form.required[field], mode === 'required', `${id}.${field} required`);
          }
        }
        assert.equal(page.node('scm-email').required, false, 'email is never required');
      },
    );

    it(
      `Scenario: Given the ${id} capabilities, when only a token is submitted, then a required ` +
        'field is refused with focus on it, and with none the connection is sent',
      async () => {
        const expected = modes(id, capability);
        const page = await connect(id);
        const required = Object.keys(expected).filter(field => expected[field] === 'required');
        if (required.length) {
          assert.equal(focusedId(page), ELEMENTS[required[0]]);
          assert.equal(statusOf(page).error, true);
          assert.deepEqual(posts(page), []);
        } else {
          assert.deepEqual(
            posts(page).map(request => request.body),
            [JSON.stringify({ provider: id, token: TOKEN })],
          );
        }
      },
    );

    it(
      `Scenario: Given the ${id} capabilities, when each field the form shows is filled with ` +
        `'${INVALID}' and the others with valid values, then that field's refusal is shown with ` +
        'focus on it and nothing is sent',
      async () => {
        const expected = modes(id, capability);
        const shown = Object.keys(expected).filter(field => expected[field] !== null);
        assert.ok(Object.hasOwn(REFUSED, id), `${id}: add its refusals to REFUSED`);
        assert.deepEqual(Object.keys(REFUSED[id]).sort(), [...shown].sort(), id);
        for (const field of shown) {
          const values = Object.fromEntries(shown.map(name => [name, VALID[name]]));
          values[field] = INVALID;
          const page = await connect(id, values);
          assert.deepEqual(statusOf(page), { text: REFUSED[id][field], error: true }, field);
          assert.equal(focusedId(page), ELEMENTS[field], field);
          assert.deepEqual(posts(page), [], field);
        }
      },
    );
  }
});
