'use strict';

// What the Sources and Runtime pages share. Each helper is defined only here, moved verbatim from
// operations.js:
// - SOURCE_ERRORS: the fixed client sentence for each catalogued SCM error code;
// - InputError: a refusal of form input that names the field to focus;
// - status(id, message, type): writes a status line and its error or busy class;
// - localError(error, id, fallback): shows an InputError (and focuses its field), or the fallback;
// - api(path, options): the Operations transport (the profile's fetch, resolved at each call;
//   no-store, same-origin, no redirect, no referrer), which swaps a catalogued error's message for
//   its SOURCE_ERRORS sentence and keeps every other failure generic;
// - idOf, text and redactText: the untrusted-text helpers; redactText (with SECRET_LABELS, its
//   private list) is the only credential redaction in the browser.
// They are exposed as one frozen namespace, window.ThreatlintOperationsShared, which the other
// Operations scripts bind when they load. $ is this file's own getElementById alias, as in every
// page script. At load this file reads no other script's namespace; api reads
// window.ThreatlintProfile (its fetch) at each call.
(() => {
  const $ = id => document.getElementById(id);
  const SOURCE_ERRORS = {
    SCM_BRANCH_MOVED:
      'The branch changed during checkout. Select it again to pin its latest commit; no workspace was opened.',
    SCM_GIT_NOT_FOUND: 'Git could not be found. Install Git and restart Threatlint.',
    SCM_GIT_TLS_FAILED:
      'Git could not verify the source server certificate. Configure the trusted certificate chain for Git and retry.',
    SCM_GIT_NETWORK_FAILED:
      'Git could not reach the source server. Check network or proxy access and retry.',
    SCM_AUTHORIZATION_FAILED:
      'The source rejected access. Check this account’s repository-read permissions and saved credential.',
    SCM_TIMEOUT:
      'The source operation timed out. Check connectivity and retry; large repositories may need more time.',
    SCM_CONNECTION_NOT_FOUND:
      'The source session expired or was disconnected. Refresh Connected accounts and select the repository again.',
    SCM_CREDENTIALS_REFRESHED:
      'The saved source credentials were refreshed. Refresh Connected accounts and select the repository and branch again.',
    SCM_SAVED_CREDENTIAL_UNAVAILABLE:
      'The saved GitHub App credential could not be refreshed. Retry or check GitHub App settings.',
    SCM_BRANCH_NOT_FOUND:
      'The selected branch is no longer available. Reload its branch list and select it again.',
    SCM_CHECKOUT_FAILED:
      'Git could not complete the checkout. Check repository access, Git configuration, and local disk space.',
    SCM_INVALID_HOST:
      'Use the https:// base URL of your Bitbucket Data Center or GitLab Self-Managed server, without credentials, query or fragment.',
    SCM_PRIVATE_HOST:
      'This server resolves to a private network address, which this deployment does not allow. Use a publicly reachable URL or the desktop app.',
  };
  class InputError extends Error {
    constructor(message, field) {
      super(message);
      this.field = field;
    }
  }
  function status(id, message, type = '') {
    const node = $(id);
    node.textContent = message;
    node.classList.toggle('error', type === 'error');
    node.classList.toggle('busy', type === 'busy');
  }
  function localError(error, id, fallback) {
    status(id, error instanceof InputError ? error.message : fallback, 'error');
    if (error instanceof InputError && error.field) $(error.field)?.focus();
  }
  async function api(path, { method = 'GET', body, signal } = {}) {
    // No credentials in URLs, storage, logs, or error messages. Do not follow a redirect with a secret-bearing body.
    const response = await (window.ThreatlintProfile?.fetch || fetch)(path, {
      method,
      signal,
      cache: 'no-store',
      credentials: 'same-origin',
      redirect: 'error',
      referrerPolicy: 'no-referrer',
      headers: {
        Accept: 'application/json',
        ...(body === undefined ? {} : { 'Content-Type': 'application/json' }),
      },
      ...(body === undefined ? {} : { body: JSON.stringify(body) }),
    });
    if (!response.ok) {
      const error = new Error('The local runner could not complete this operation.');
      error.status = response.status;
      const failure = await response.json().catch(() => null);
      if (Object.hasOwn(SOURCE_ERRORS, failure?.code)) {
        error.code = failure.code;
        error.message = SOURCE_ERRORS[failure.code];
      }
      throw error;
    }
    if (response.status === 204) return null;
    return response.json();
  }
  function idOf(value) {
    return (typeof value === 'string' || typeof value === 'number') && String(value).length <= 2000
      ? String(value)
      : '';
  }
  function text(value, fallback = '') {
    return typeof value === 'string' || typeof value === 'number' ? String(value) : fallback;
  }
  // Credential-bearing labels, each a simple pattern so redaction stays readable and fast.
  const SECRET_LABELS = [
    /\b(proxy-authorization|authorization)\s*[:=]\s*[^\r\n,}]+/gi,
    /\b(set-cookie|cookie)\s*[:=]\s*[^\r\n,}]+/gi,
    /\b(password)\s*[:=]\s*[^\r\n,}]+/gi,
    /\b(client[_-]?secret)\s*[:=]\s*[^\r\n,}]+/gi,
    /\b(access[_-]?token|refresh[_-]?token)\s*[:=]\s*[^\r\n,}]+/gi,
    /\b(api[_-]?key)\s*[:=]\s*[^\r\n,}]+/gi,
  ];
  function redactText(value) {
    let result = text(value)
      .slice(0, 32000)
      .replace(/\b(Bearer|Basic)\s+[\w.~+/=-]+/gi, '$1 [redacted]');
    for (const pattern of SECRET_LABELS) result = result.replace(pattern, '$1: [redacted]');
    return result.replace(/https?:\/\/[^\s<>"']+/gi, raw => {
      try {
        const url = new URL(raw);
        url.username = '';
        url.password = '';
        url.search = '';
        url.hash = '';
        return url.href;
      } catch {
        return '[redacted URL]';
      }
    });
  }
  window.ThreatlintOperationsShared = Object.freeze({
    SOURCE_ERRORS,
    InputError,
    status,
    localError,
    api,
    idOf,
    text,
    redactText,
  });
})();
