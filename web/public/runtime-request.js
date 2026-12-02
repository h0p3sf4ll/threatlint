'use strict';

// The Runtime page's request builder, moved verbatim from operations.js: the auth-type table
// (AUTH) and its editors, the checks on the target, token endpoints, paths, assertions, headers,
// cookies, browser state and limits, the auth builders (AUTH_BUILDERS), the additional roles, and
// scanRequest, which turns the form into the checked request body. Credentials stay in the form's
// fields until clearAuthInputs and clearRoleSecrets empty them.
// - Reads at load: window.ThreatlintKernel (el, button) and window.ThreatlintOperationsShared
//   (InputError, status); without the shared helpers it defines nothing, and operations.js names
//   the script that did not load. configureWebAuthentication reads window.ThreatlintProfile
//   (whether the page is hosted) when it is called. $ is this file's own getElementById alias. Its
//   threatlint:context listener is registered when the script is evaluated, as it was in
//   operations.js.
// - Exposes window.ThreatlintRuntimeRequest, frozen { create }. operations.js calls create once,
//   with what this file borrows from the Runtime page, and gets the frozen renderAuthFields,
//   configureWebAuthentication, clearAuthInputs, authorization, browserScope, scanRequest, addRole
//   and clearRoleSecrets; a second call is refused. browserScope is the one place the key a manual
//   browser session is bound to is built (runtime-scan.js's scopeEdited calls it too).
(() => {
  const { el, button } = window.ThreatlintKernel;
  const shared = window.ThreatlintOperationsShared;
  if (!shared) return;
  const { InputError, status } = shared;
  const $ = id => document.getElementById(id);
  // Borrowed from the Runtime page, set once by create(): browser() reads the form's manual
  // browser session, forgetBrowser() drops it, and changed() lets the page sync its controls.
  let browser = null;
  let forgetBrowser = null;
  let changed = null;
  const AUTH = {
    none: { help: 'No credentials are sent. Requests use the anonymous identity.', fields: [] },
    bearer: {
      help: 'The runner sends an Authorization: Bearer header. Use a short-lived, narrowly scoped test token.',
      fields: [
        {
          key: 'token',
          label: 'Bearer token',
          type: 'password',
          placeholder: 'Short-lived access token',
          secret: true,
        },
      ],
    },
    basic: {
      help: 'HTTP Basic encodes, but does not encrypt, credentials. Use HTTPS beyond an approved loopback environment.',
      fields: [
        {
          key: 'username',
          label: 'Username',
          placeholder: 'Dedicated test identity',
          secret: true,
        },
        {
          key: 'password',
          label: 'Password',
          type: 'password',
          placeholder: 'Test identity password',
          secret: true,
        },
      ],
    },
    'api-key': {
      help: 'Prefer header placement. Query placement deliberately puts the key in the target request URL, where target-side logs may record it.',
      fields: [
        { key: 'name', label: 'Key name', placeholder: 'X-API-Key' },
        { key: 'value', label: 'Key value', type: 'password', secret: true },
        {
          key: 'location',
          label: 'Placement',
          options: [
            ['header', 'Header · recommended'],
            ['query', 'Query · may be logged by the target'],
          ],
        },
      ],
    },
    headers: {
      help: 'One JSON object of explicit header names and string values. Do not include transport headers such as Host or Content-Length.',
      fields: [
        {
          key: 'headers',
          label: 'Headers · JSON object',
          textarea: true,
          placeholder: '{"X-Test-Identity":"test-user","X-API-Key":"value"}',
          secret: true,
        },
      ],
    },
    cookie: {
      help: 'An explicit Cookie header for your authorized test identity. Cookie replay is not a browser or an automated login.',
      fields: [
        {
          key: 'cookie',
          label: 'Cookie header',
          textarea: true,
          placeholder: 'session=your-test-session; other=value',
          secret: true,
        },
      ],
    },
    'oauth-client-credentials': {
      help: 'The runner contacts this trusted token endpoint. A client credential represents a service identity, not an end-user role.',
      fields: [
        {
          key: 'tokenUrl',
          label: 'Trusted token endpoint',
          type: 'url',
          placeholder: 'https://identity.example.com/oauth2/token',
        },
        { key: 'clientId', label: 'Client ID', placeholder: 'Dedicated test application' },
        { key: 'clientSecret', label: 'Client secret', type: 'password', secret: true },
        { key: 'scope', label: 'Scope', optional: true, placeholder: 'api.read' },
        {
          key: 'audience',
          label: 'Audience',
          optional: true,
          placeholder: 'https://api.example.com',
        },
      ],
    },
    'oauth-refresh-token': {
      help: 'The runner exchanges this refresh token at the trusted endpoint. Use a dedicated test identity; refresh tokens are sensitive.',
      fields: [
        {
          key: 'tokenUrl',
          label: 'Trusted token endpoint',
          type: 'url',
          placeholder: 'https://identity.example.com/oauth2/token',
        },
        { key: 'clientId', label: 'Client ID' },
        {
          key: 'clientSecret',
          label: 'Client secret',
          type: 'password',
          optional: true,
          secret: true,
        },
        { key: 'refreshToken', label: 'Refresh token', type: 'password', secret: true },
        { key: 'scope', label: 'Scope', optional: true, placeholder: 'api.read' },
      ],
    },
    'oauth-password': {
      help: 'Resource-owner password grant for dedicated test identities only. The runner posts username and password to the trusted token endpoint once.',
      fields: [
        {
          key: 'tokenUrl',
          label: 'Trusted token endpoint',
          type: 'url',
          placeholder: 'https://identity.example.com/oauth2/token',
        },
        { key: 'clientId', label: 'Client ID' },
        {
          key: 'clientSecret',
          label: 'Client secret',
          type: 'password',
          optional: true,
          secret: true,
        },
        { key: 'username', label: 'Username', secret: true },
        { key: 'password', label: 'Password', type: 'password', secret: true },
        { key: 'scope', label: 'Scope', optional: true },
      ],
    },
    'form-login': {
      help: 'The runner POSTs the form once to your login endpoint and replays the session cookie it returns. Use a dedicated test account.',
      fields: [
        {
          key: 'loginUrl',
          label: 'Login endpoint',
          type: 'url',
          placeholder: 'https://staging.example.com/login',
        },
        {
          key: 'usernameField',
          label: 'Username field name',
          optional: true,
          placeholder: 'username',
        },
        {
          key: 'passwordField',
          label: 'Password field name',
          optional: true,
          placeholder: 'password',
        },
        { key: 'username', label: 'Username', secret: true },
        { key: 'password', label: 'Password', type: 'password', secret: true },
      ],
    },
    mtls: {
      help: 'Mutual TLS: the runner presents this client certificate during the TLS handshake. PEM text is held in memory for the scan only.',
      fields: [
        {
          key: 'cert',
          label: 'Client certificate · PEM',
          textarea: true,
          placeholder: '-----BEGIN CERTIFICATE-----',
          secret: true,
          maxLength: 64000,
        },
        {
          key: 'key',
          label: 'Private key · PEM',
          textarea: true,
          placeholder: '-----BEGIN PRIVATE KEY-----',
          secret: true,
          maxLength: 64000,
        },
        {
          key: 'passphrase',
          label: 'Key passphrase',
          type: 'password',
          optional: true,
          secret: true,
        },
      ],
    },
    'browser-state': {
      help: 'Paste browser storage-state JSON. Only its cookies are submitted. Origins and localStorage are discarded, not converted into tokens.',
      fields: [
        {
          key: 'storageState',
          label: 'Browser storage state · JSON',
          textarea: true,
          placeholder:
            '{"cookies":[{"name":"session","value":"…","domain":"staging.example.com","path":"/","secure":true}]}',
          secret: true,
          maxLength: 250000,
        },
      ],
    },
    'browser-session': {
      help: 'Sign in manually in the runner’s own browser, then finish. The resulting cookie session is held by the runner; no SSO password is entered here.',
      fields: [],
    },
  };
  let sourceContext = null;
  document.addEventListener('threatlint:context', event => {
    sourceContext = event.detail;
  });
  // Authentication editors are ephemeral DOM fields, never saved profiles.
  function authFieldId(key) {
    return `runtime-auth-${key}`;
  }
  function authControl(field) {
    if (field.options) {
      const select = el('select');
      for (const [value, caption] of field.options) {
        const option = el('option', '', caption);
        option.value = value;
        select.append(option);
      }
      return select;
    }
    const input = field.textarea ? el('textarea', 'operations-code-input') : el('input');
    if (field.textarea) input.rows = field.key === 'storageState' ? 6 : 4;
    else input.type = field.type || 'text';
    input.placeholder = field.placeholder || '';
    input.maxLength = field.maxLength || (field.textarea ? 32000 : 10000);
    input.spellcheck = false;
    input.setAttribute('autocapitalize', 'off');
    return input;
  }
  function authField(field) {
    const wrapper = el('div', 'operations-field');
    const label = el('label', '', field.label);
    label.htmlFor = authFieldId(field.key);
    if (field.optional) label.append(el('span', 'subtle', 'optional'));
    const input = authControl(field);
    input.id = authFieldId(field.key);
    input.name = `runtimeAuth${field.key}`;
    input.required = !field.optional;
    input.autocomplete = 'off';
    if (field.secret) input.dataset.operationsSecret = 'true';
    input.setAttribute('aria-describedby', 'runtime-auth-help');
    wrapper.append(label, input);
    return wrapper;
  }
  function renderAuthFields() {
    const type = $('runtime-auth-type').value;
    const definition = AUTH[type] || AUTH.none;
    $('runtime-auth-help').textContent = definition.help;
    $('runtime-auth-fields').replaceChildren(...definition.fields.map(authField));
    $('runtime-browser-auth').hidden = type !== 'browser-session';
    if (type === 'none') $('runtime-compare-anonymous').checked = false;
    changed();
  }
  function configureWebAuthentication() {
    if (!window.ThreatlintProfile?.web) return;
    const picker = $('runtime-auth-type');
    const manual = picker.querySelector('option[value="browser-session"]');
    if (manual) {
      manual.disabled = true;
      manual.textContent = 'Manual browser sign-in · desktop only';
    }
    if (picker.value === 'browser-session') picker.value = 'browser-state';
    if (!$('runtime-web-auth-note')) {
      const note = el(
        'p',
        'field-note small subtle',
        'Manual browser sign-in is available in the desktop app. In the web app, use a token, cookie, or imported browser-state cookies for your authorized test session.',
      );
      note.id = 'runtime-web-auth-note';
      picker.after(note);
      picker.setAttribute('aria-describedby', 'runtime-auth-help runtime-web-auth-note');
    }
    renderAuthFields();
  }
  function clearAuthInputs(resetBrowser = true) {
    for (const input of $('runtime-auth-fields').querySelectorAll('input, textarea'))
      input.value = '';
    if (resetBrowser) {
      forgetBrowser();
      $('runtime-browser-status').textContent =
        'Browser session cleared from this form. Runner-held sessions expire separately; close any sign-in window you no longer need.';
    }
  }
  function privateHost(hostname) {
    const host = hostname.replace(/^\[|\]$/g, '').toLowerCase();
    if (host === 'localhost' || host.endsWith('.localhost') || host.endsWith('.local')) return true;
    if (host.includes(':'))
      return host === '::' || host === '::1' || /^(?:f[cd]|fe[89ab]|::ffff:)/i.test(host);
    if (!host.includes('.')) return true;
    const octets = host.split('.').map(Number);
    if (octets.length !== 4 || !octets.every(Number.isInteger)) return false;
    return (
      octets[0] === 0 ||
      octets[0] === 10 ||
      octets[0] === 127 ||
      (octets[0] === 169 && octets[1] === 254) ||
      (octets[0] === 172 && octets[1] >= 16 && octets[1] <= 31) ||
      (octets[0] === 192 && octets[1] === 168) ||
      (octets[0] === 100 && octets[1] >= 64 && octets[1] <= 127)
    );
  }
  function checkedUrl(raw, field, tokenEndpoint = false) {
    let url;
    try {
      url = new URL(raw);
    } catch {
      throw new InputError('Enter a complete HTTP(S) URL.', field);
    }
    if (
      !['http:', 'https:'].includes(url.protocol) ||
      url.username ||
      url.password ||
      url.search ||
      url.hash
    ) {
      throw new InputError(
        'Use an HTTP(S) URL without embedded credentials, query strings, or fragments.',
        field,
      );
    }
    if (privateHost(url.hostname) && !$('runtime-allow-private').checked) {
      throw new InputError(
        'This address requires the explicit private-network / loopback opt-in.',
        'runtime-allow-private',
      );
    }
    if (tokenEndpoint && url.protocol !== 'https:' && !privateHost(url.hostname)) {
      throw new InputError('A remote token endpoint must use HTTPS.', field);
    }
    return url.href;
  }
  function authorization() {
    if (!$('runtime-authorized').checked)
      throw new InputError(
        'Explicitly authorize this target and scope before continuing.',
        'runtime-authorized',
      );
    const sourceMode = $('runtime-source-mode').value === 'source';
    const target = sourceMode
      ? 'http://127.0.0.1'
      : checkedUrl($('runtime-target').value.trim(), 'runtime-target');
    const reason = $('runtime-authorization-reason').value.trim();
    if (!reason)
      throw new InputError(
        'Describe the authorization context for this environment.',
        'runtime-authorization-reason',
      );
    return {
      target,
      authorization: {
        confirmed: true,
        allowPrivate: sourceMode || $('runtime-allow-private').checked,
        reason,
      },
    };
  }
  function browserScope(config) {
    return JSON.stringify([
      config.target,
      config.authorization.allowPrivate,
      config.authorization.reason,
    ]);
  }
  function parseJson(raw, field, message) {
    try {
      return JSON.parse(raw);
    } catch {
      throw new InputError(message, field);
    }
  }
  function originPath(value, field) {
    if (
      typeof value !== 'string' ||
      !value.startsWith('/') ||
      value.startsWith('//') ||
      /[\\?#\s]/.test(value) ||
      hasControl(value) ||
      value.length > 2048 ||
      /%(?:2f|5c|3f|23|0[0-9a-f]|1[0-9a-f]|7f)/i.test(value)
    ) {
      throw new InputError(
        'Use origin-relative paths beginning with /, without query strings, fragments, whitespace, or encoded separators.',
        field,
      );
    }
    const url = new URL(value, 'https://scope.invalid');
    if (url.origin !== 'https://scope.invalid' || url.pathname !== value)
      throw new InputError(
        'Use normalized paths without dot-segment traversal or URL encoding changes.',
        field,
      );
    return value;
  }
  function authValue(key, preserveSpace = false) {
    const value = $(authFieldId(key))?.value || '';
    return preserveSpace ? value : value.trim();
  }
  // Control characters (C0 and DEL) are rejected without embedding them in a regex.
  function hasControl(value) {
    for (const char of value) {
      const code = char.codePointAt(0);
      if (code < 0x20 || code === 0x7f) return true;
    }
    return false;
  }
  // Header and cookie values may contain tabs; only line breaks and NUL are rejected, as before.
  function hasBreakOrNul(value) {
    return value.includes('\r') || value.includes('\n') || value.includes(String.fromCodePoint(0));
  }
  const HEADER_NAME = /^[!#$%&'*+.^_`|~0-9a-z-]+$/i;
  const FORBIDDEN_HEADERS = new Set([
    '__proto__',
    'constructor',
    'prototype',
    'host',
    'connection',
    'content-length',
    'transfer-encoding',
    'proxy-authorization',
    'proxy-connection',
  ]);
  const COOKIE_FIELDS = [
    'name',
    'value',
    'domain',
    'path',
    'expires',
    'httpOnly',
    'secure',
    'sameSite',
    'url',
    'partitionKey',
  ];
  const OAUTH_FIELDS = {
    'oauth-client-credentials': ['clientSecret', 'scope', 'audience'],
    'oauth-refresh-token': ['clientSecret', 'refreshToken', 'scope'],
    'oauth-password': ['clientSecret', 'username', 'password', 'scope'],
  };
  const PRESERVED_SPACE = new Set(['clientSecret', 'refreshToken', 'password']);
  function apiKeyAuth(type) {
    const name = authValue('name'),
      location = authValue('location');
    if (!HEADER_NAME.test(name) || !['header', 'query'].includes(location))
      throw new InputError('Use a valid API key name and placement.', authFieldId('name'));
    return { type, name, value: authValue('value', true), location };
  }
  function cookieAuth(type) {
    const cookie = authValue('cookie');
    if (/[\r\n]/.test(cookie))
      throw new InputError(
        'Enter a single Cookie header without line breaks.',
        authFieldId('cookie'),
      );
    return { type, cookie };
  }
  function validHeader(name, value, seen) {
    const lower = name.toLowerCase();
    return (
      HEADER_NAME.test(name) &&
      typeof value === 'string' &&
      !hasBreakOrNul(value) &&
      !seen.has(lower) &&
      !FORBIDDEN_HEADERS.has(lower)
    );
  }
  function headersAuth(type) {
    const field = authFieldId('headers');
    const headers = parseJson(
      authValue('headers'),
      field,
      'Headers must be a JSON object of header names and string values.',
    );
    const count =
      headers && typeof headers === 'object' && !Array.isArray(headers)
        ? Object.keys(headers).length
        : 0;
    if (count < 1 || count > 30)
      throw new InputError('Provide between 1 and 30 explicit headers in a JSON object.', field);
    const seen = new Set();
    for (const [name, value] of Object.entries(headers)) {
      if (!validHeader(name, value, seen))
        throw new InputError(
          'Use distinct valid header names, string values without line breaks, and no transport or proxy headers.',
          field,
        );
      seen.add(name.toLowerCase());
    }
    return { type, headers };
  }
  function formLoginAuth(type) {
    const result = {
      type,
      loginUrl: checkedUrl(authValue('loginUrl'), authFieldId('loginUrl')),
      username: authValue('username'),
      password: authValue('password', true),
    };
    for (const key of ['usernameField', 'passwordField'])
      if (authValue(key)) result[key] = authValue(key);
    return result;
  }
  function mtlsAuth(type) {
    const result = { type, cert: authValue('cert', true), key: authValue('key', true) };
    if (authValue('passphrase', true)) result.passphrase = authValue('passphrase', true);
    return result;
  }
  function oauthAuth(type) {
    const result = {
      type,
      tokenUrl: checkedUrl(authValue('tokenUrl'), authFieldId('tokenUrl'), true),
      clientId: authValue('clientId'),
    };
    for (const key of OAUTH_FIELDS[type]) {
      const value = authValue(key, PRESERVED_SPACE.has(key));
      if (value) result[key] = value;
    }
    return result;
  }
  function browserCookie(cookie, field) {
    const valid =
      cookie &&
      typeof cookie === 'object' &&
      typeof cookie.name === 'string' &&
      typeof cookie.value === 'string' &&
      !hasBreakOrNul(cookie.name + cookie.value);
    if (!valid)
      throw new InputError(
        'Every browser cookie needs a name and value without control characters.',
        field,
      );
    return Object.fromEntries(
      COOKIE_FIELDS.filter(key => Object.hasOwn(cookie, key)).map(key => [key, cookie[key]]),
    );
  }
  function browserStateAuth(type) {
    const field = authFieldId('storageState');
    const storageState = parseJson(
      authValue('storageState'),
      field,
      'Browser state must be valid JSON with a cookies array.',
    );
    if (!storageState || !Array.isArray(storageState.cookies) || storageState.cookies.length > 200)
      throw new InputError(
        'Browser state must include a cookies array with at most 200 cookies.',
        field,
      );
    return {
      type,
      storageState: { cookies: storageState.cookies.map(cookie => browserCookie(cookie, field)) },
    };
  }
  function browserSessionAuth(type, config) {
    if (!browser()?.ready || browser().scope !== browserScope(config))
      throw new InputError(
        'Finish manual browser sign-in for this exact target and authorization first.',
        'runtime-browser-start',
      );
    return { type, sessionId: browser().id };
  }
  const AUTH_BUILDERS = {
    none: type => ({ type }),
    bearer: type => ({ type, token: authValue('token') }),
    basic: type => ({
      type,
      username: authValue('username'),
      password: authValue('password', true),
    }),
    'api-key': apiKeyAuth,
    cookie: cookieAuth,
    headers: headersAuth,
    'form-login': formLoginAuth,
    mtls: mtlsAuth,
    'oauth-client-credentials': oauthAuth,
    'oauth-refresh-token': oauthAuth,
    'oauth-password': oauthAuth,
    'browser-state': browserStateAuth,
    'browser-session': browserSessionAuth,
  };
  function primaryAuth(config) {
    const type = $('runtime-auth-type').value;
    if (!Object.hasOwn(AUTH, type) || !Object.hasOwn(AUTH_BUILDERS, type))
      throw new InputError('Choose a supported authentication type.', 'runtime-auth-type');
    const missing = AUTH[type].fields.find(
      field => !field.optional && !authValue(field.key, field.key === 'password'),
    );
    if (missing)
      throw new InputError(
        'Complete the required authentication fields.',
        authFieldId(missing.key),
      );
    return AUTH_BUILDERS[type](type, config);
  }
  function scanPaths() {
    const rawPaths = parseJson(
      $('runtime-paths').value,
      'runtime-paths',
      'Paths must be a JSON array, for example ["/", "/api/private"].',
    );
    if (!Array.isArray(rawPaths) || !rawPaths.length || rawPaths.length > 100)
      throw new InputError(
        'Provide between 1 and 100 explicit paths in a JSON array.',
        'runtime-paths',
      );
    return [...new Set(rawPaths.map(path => originPath(path, 'runtime-paths')))];
  }
  const validStatus = code => Number.isInteger(code) && code >= 100 && code <= 599;
  function scanAssertion(assertion, paths) {
    const path = originPath(assertion?.path, 'runtime-assertions');
    const statuses = assertion.expectedAnonymousStatus;
    const valid =
      paths.includes(path) &&
      Array.isArray(statuses) &&
      statuses.length > 0 &&
      statuses.every(validStatus);
    if (!valid)
      throw new InputError(
        'Each assertion needs an in-scope path and an array of numeric HTTP statuses, such as [401,403].',
        'runtime-assertions',
      );
    return { path, expectedAnonymousStatus: [...new Set(statuses)] };
  }
  function scanAssertions(paths) {
    const rawAssertions = $('runtime-assertions').value.trim();
    const parsed = rawAssertions
      ? parseJson(
          rawAssertions,
          'runtime-assertions',
          'Assertions must be a JSON array of paths and expectedAnonymousStatus arrays.',
        )
      : [];
    if (!Array.isArray(parsed) || parsed.length > 100)
      throw new InputError(
        'Assertions must be a JSON array with at most 100 entries.',
        'runtime-assertions',
      );
    return parsed.map(assertion => scanAssertion(assertion, paths));
  }
  const LIMIT_FIELDS = [
    ['maxRequests', 'runtime-max-requests', 1, 100],
    ['timeoutMs', 'runtime-timeout', 500, 30000],
    ['delayMs', 'runtime-delay', 0, 10000],
  ];
  function scanLimits() {
    const limits = {};
    for (const [key, field, min, max] of LIMIT_FIELDS) {
      const value = Number($(field).value);
      if (!Number.isInteger(value) || value < min || value > max)
        throw new InputError(
          'Choose a request budget and timing within the displayed limits.',
          field,
        );
      limits[key] = value;
    }
    return limits;
  }
  function scanRequest() {
    const config = authorization();
    const paths = scanPaths();
    const assertions = scanAssertions(paths);
    const type = $('runtime-auth-type').value;
    const compareAnonymous = type !== 'none' && $('runtime-compare-anonymous').checked;
    if (assertions.length && type !== 'none' && !compareAnonymous)
      throw new InputError(
        'Enable anonymous comparison to evaluate anonymous assertions with a primary authenticated identity.',
        'runtime-compare-anonymous',
      );
    const limits = scanLimits();
    const sourceMode = $('runtime-source-mode').value === 'source';
    let source;
    if (sourceMode) {
      if (!$('runtime-source-build').checked)
        throw new InputError(
          'Authorize building this source in the temporary environment.',
          'runtime-source-build',
        );
      if (!$('runtime-source-workspace').checked && !$('runtime-source-url').value.trim())
        throw new InputError(
          'Supply the source repository link or choose the open workspace.',
          'runtime-source-url',
        );
      if ($('runtime-source-workspace').checked && !sourceContext?.session?.id)
        throw new InputError(
          'Open the source workspace under Review code first.',
          'runtime-source-workspace',
        );
      if (type === 'none' && !$('runtime-source-anonymous').checked)
        throw new InputError(
          'Provide sandbox application credentials, or explicitly choose an anonymous-only scan.',
          'runtime-auth-type',
        );
      source = {
        ...($('runtime-source-workspace').checked
          ? { workspaceId: sourceContext.session.id }
          : {
              url: $('runtime-source-url').value.trim(),
              branch: $('runtime-source-branch').value.trim(),
            }),
        confirmBuild: true,
        anonymousConfirmed: $('runtime-source-anonymous').checked,
      };
    }
    return {
      ...config,
      paths,
      auth: primaryAuth(config),
      roles: roleProfiles(),
      checks: { compareAnonymous },
      assertions,
      limits,
      ...(source ? { source } : {}),
    };
  }
  // Additional roles use simple token-style workflows so each row stays compact.
  const ROLE_TYPES = [
    ['bearer', 'Bearer token'],
    ['basic', 'HTTP Basic'],
    ['cookie', 'Cookie header'],
    ['api-key', 'API key header'],
  ];
  function addRole() {
    const list = $('runtime-roles');
    if (list.children.length >= 4) {
      status('runtime-status', 'Compare at most four additional roles.', 'error');
      return;
    }
    const index = list.children.length;
    const row = el('li', 'runtime-role');
    const label = el('input');
    label.placeholder = 'Role label · e.g. viewer';
    label.maxLength = 60;
    label.setAttribute('aria-label', `Role ${index + 1} label`);
    label.dataset.role = 'label';
    const type = el('select');
    type.setAttribute('aria-label', `Role ${index + 1} authentication`);
    type.dataset.role = 'type';
    for (const [value, caption] of ROLE_TYPES) {
      const option = el('option', '', caption);
      option.value = value;
      type.append(option);
    }
    const secret = el('input');
    secret.type = 'password';
    secret.autocomplete = 'off';
    secret.placeholder = 'token · user:password · cookie · Header=value';
    secret.dataset.role = 'secret';
    secret.dataset.operationsSecret = 'true';
    secret.setAttribute('aria-label', `Role ${index + 1} credential`);
    row.append(
      label,
      type,
      secret,
      button(
        '×',
        'icon-button',
        () => {
          row.remove();
        },
        `Remove role ${index + 1}`,
      ),
    );
    list.append(row);
    label.focus();
  }
  function roleProfiles() {
    return [...$('runtime-roles').children].map((row, index) => {
      const value = field => row.querySelector(`[data-role="${field}"]`).value;
      const label = value('label').trim(),
        type = value('type'),
        secret = value('secret');
      if (!label || !secret) throw new InputError(`Complete role ${index + 1} or remove it.`, null);
      if (type === 'bearer') return { label, auth: { type, token: secret.trim() } };
      if (type === 'cookie') return { label, auth: { type, cookie: secret.trim() } };
      if (type === 'basic') {
        const colon = secret.indexOf(':');
        if (colon < 1)
          throw new InputError(`Role ${index + 1}: use user:password for HTTP Basic.`, null);
        return {
          label,
          auth: { type, username: secret.slice(0, colon), password: secret.slice(colon + 1) },
        };
      }
      const equals = secret.indexOf('=');
      if (equals < 1)
        throw new InputError(`Role ${index + 1}: use Header-Name=value for an API key.`, null);
      return {
        label,
        auth: {
          type: 'api-key',
          name: secret.slice(0, equals).trim(),
          value: secret.slice(equals + 1),
          location: 'header',
        },
      };
    });
  }
  function clearRoleSecrets() {
    for (const input of $('runtime-roles').querySelectorAll('[data-role="secret"]'))
      input.value = '';
  }
  let created = false;
  function create(seams) {
    if (created) throw new Error('runtime-request.js is already created.');
    created = true;
    ({ browser, forgetBrowser, changed } = seams);
    return Object.freeze({
      renderAuthFields,
      configureWebAuthentication,
      clearAuthInputs,
      authorization,
      browserScope,
      scanRequest,
      addRole,
      clearRoleSecrets,
    });
  }
  window.ThreatlintRuntimeRequest = Object.freeze({ create });
})();
