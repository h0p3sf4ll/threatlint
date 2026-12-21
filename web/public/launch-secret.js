'use strict';

// The per-launch secret in a browser tab under `npm start` (web/lib/launch-secret.cjs). Every API
// request, download and the WebSocket must carry the secret this launch of the Workbench made. The
// link `npm start` prints holds a one-time token in its fragment (#launch=…): this script, the first
// on the page, takes it out of the address bar at once, exchanges it once (POST /api/launch) for the
// secret and keeps the secret in this tab's sessionStorage. ThreatlintProfile.url and .fetch add the
// secret to what they build; the fetch wrapper, a link listener and window.open below add it to
// everything else, and the socket URL goes through withLaunch. The desktop presents the secret as a
// cookie, so there this script does nothing at all. `npm start` answers only a loopback host name
// (http.cjs), so on any other host, the web portal, it does nothing either; a portal served on a
// loopback name never holds a secret, so there it adds nothing, and web-profile.js disables it once
// it knows.
(() => {
  const STORAGE_KEY = 'threatlint.launch';
  const HEADER = 'X-Threatlint-Launch';
  // Secrets and one-time tokens are 32 random bytes in base64url.
  const VALUE = /^[A-Za-z0-9_-]{43}$/;
  const LOOPBACK_HOSTS = new Set(['127.0.0.1', 'localhost', '[::1]']);
  // A small API read that needs the secret: it tells whether this tab's secret still works.
  const PROBE = '/api/access';
  const MESSAGES = Object.freeze({
    required:
      'Open the link printed where you started Threatlint (npm start), or choose Copy launch link in a Threatlint tab that is already open. This page cannot reach the Workbench without it.',
    used: 'This launch link was already used or has expired. Press Enter where you started Threatlint for a new one, or choose Copy launch link in an open Threatlint tab.',
    copied: 'Launch link copied. It works once.',
  });

  const desktop = Boolean(window.threatlintDesktop);
  const loopback = LOOPBACK_HOSTS.has(String(location.hostname || '').toLowerCase());
  const nativeFetch = typeof window.fetch === 'function' ? window.fetch.bind(window) : null;
  let secret = null;
  let disabled = desktop || !loopback;
  // Why this tab cannot reach the Workbench ('required' or 'used'), once an answer has said so.
  let blocked = null;
  let panel = null;
  // The launch link's exchange while it is under way: until it ends, a refusal of a request sent
  // without a secret says nothing about this tab.
  let exchanging = null;

  function readStored() {
    try {
      const value = window.sessionStorage.getItem(STORAGE_KEY);
      return typeof value === 'string' && VALUE.test(value) ? value : null;
    } catch {
      return null;
    }
  }
  function remember(value) {
    secret = value;
    try {
      window.sessionStorage.setItem(STORAGE_KEY, value);
    } catch {
      /* this tab keeps it in memory */
    }
  }
  function forget() {
    secret = null;
    try {
      window.sessionStorage.removeItem(STORAGE_KEY);
    } catch {
      /* nothing was stored */
    }
  }

  /** The URL as a URL object resolved against the page, or null. */
  function resolve(url) {
    try {
      return new URL(typeof url === 'string' ? url : url?.url || String(url), location.href);
    } catch {
      return null;
    }
  }
  /** The paths the Workbench refuses to answer without the secret (lower-cased, as the server reads them). */
  function protectedPath(pathname) {
    const lower = String(pathname).toLowerCase();
    return (
      lower === '/api' ||
      lower === '/internal' ||
      lower.startsWith('/api/') ||
      lower.startsWith('/internal/')
    );
  }

  /**
   * The URL with launch=<secret> added: a same-origin URL of a protected path (a navigation, a
   * download or window.open, which cannot carry a header), or this Workbench's WebSocket. Any other
   * URL, and every URL while no secret is held, comes back as it was given.
   */
  function withLaunch(url) {
    if (disabled || !secret) return url;
    const target = resolve(url);
    if (!target) return url;
    const socketOrigin = `${location.protocol === 'https:' ? 'wss:' : 'ws:'}//${location.host}`;
    const socket =
      (target.protocol === 'ws:' || target.protocol === 'wss:') &&
      `${target.protocol}//${target.host}` === socketOrigin;
    if (!socket && (target.origin !== location.origin || !protectedPath(target.pathname)))
      return url;
    target.searchParams.set('launch', secret);
    return socket ? target.href : `${target.pathname}${target.search}${target.hash}`;
  }

  /**
   * The fetch options with the X-Threatlint-Launch header added, for a same-origin request the
   * server reads it on: a protected path, or any method but GET and HEAD (as the server's rule).
   * Otherwise, a static file or another origin, the options as given.
   */
  function withHeader(url, options) {
    if (disabled || !secret) return options;
    const target = resolve(url);
    if (!target || target.origin !== location.origin) return options;
    const requested = typeof url === 'object' ? url?.method : undefined;
    const method = String(options?.method ?? requested ?? 'GET').toUpperCase();
    if (!protectedPath(target.pathname) && (method === 'GET' || method === 'HEAD')) return options;
    const headers = new Headers(
      options?.headers ?? (typeof url === 'object' && url?.headers ? url.headers : undefined),
    );
    headers.set(HEADER, secret);
    return { ...options, headers };
  }

  /** Covers the page with the message that says how to get a launch link (once, and 'used' stays). */
  function block(kind) {
    if (disabled) return;
    if (blocked === 'used' && kind === 'required') return;
    blocked = kind;
    const show = () => {
      // A launch link's secret may have arrived before the page was parsed.
      if (!document.body || !blocked) return;
      if (!panel) {
        // A block of its own (a fixed overlay), so no whitespace at the end of body renders beside it.
        const overlay = document.createElement('div');
        overlay.className = 'launch-required';
        overlay.setAttribute('role', 'alert');
        overlay.append(document.createElement('p'));
        document.body.append(overlay);
        panel = overlay;
        // The page behind cannot be reached by keyboard or pointer while it cannot work. Each element
        // made inert here is marked, to give back if a launch link arrives after all; one the page
        // made inert itself stays so.
        for (const child of document.body.children)
          if (child !== panel && !child.inert) {
            child.inert = true;
            child.threatlintLaunchInert = true;
          }
      }
      panel.firstChild.textContent = MESSAGES[blocked];
    };
    if (document.readyState === 'loading')
      document.addEventListener('DOMContentLoaded', show, { once: true });
    else show();
  }

  /** The secret arrived after all: the message goes and the page behind it works again. */
  function unblock() {
    blocked = null;
    if (!panel) return;
    panel.remove();
    panel = null;
    for (const child of document.body.children)
      if (child.threatlintLaunchInert) {
        child.inert = false;
        child.threatlintLaunchInert = false;
      }
  }

  /** Reads a refusal's code without consuming the caller's body. */
  async function refusalCode(response) {
    if (response?.status !== 403) return '';
    if (!response.headers?.get?.('content-type')?.includes('application/json')) return '';
    try {
      const body = await response.clone().json();
      return typeof body?.code === 'string' ? body.code : '';
    } catch {
      return '';
    }
  }

  /**
   * Same-origin fetches that do not set the header themselves get it here. A 403 that says the secret
   * is missing means this tab never had it, or holds one from an earlier launch: say how to get it.
   */
  async function launchFetch(input, options) {
    // What this request carries: its refusal speaks only for that.
    const carried = secret;
    const response = await nativeFetch(input, withHeader(input, options));
    if (!disabled && (await refusalCode(response)) === 'launch_secret_required') refused(carried);
    return response;
  }

  /**
   * A refusal of a request that carried `carried` (or nothing). It is out of date when this tab has
   * since got another secret, or when the request went without one while a launch link's exchange was
   * still under way; otherwise this tab cannot reach the Workbench.
   */
  function refused(carried) {
    if (carried !== secret || (!carried && exchanging)) return;
    forget();
    block('required');
  }

  /**
   * Takes the one-time token out of the fragment, and the fragment out of the address bar and this
   * history entry, at once. Only launch= is read; a fragment without it is left alone.
   */
  function takeToken() {
    if (disabled) return null;
    const fragment = String(location.hash || '').replace(/^#/, '');
    if (!fragment) return null;
    let token;
    try {
      const fields = new URLSearchParams(fragment);
      if (!fields.has('launch')) return null;
      token = fields.get('launch');
    } catch {
      return null;
    }
    try {
      history.replaceState(history.state, '', `${location.pathname}${location.search}`);
    } catch {
      /* the token is used once below either way */
    }
    return VALUE.test(token || '') ? token : '';
  }

  /** Exchanges the token for the secret. True when this tab now holds a secret from it. */
  async function exchange(token) {
    const run = exchangeOnce(token);
    exchanging = run;
    try {
      return await run;
    } finally {
      if (exchanging === run) exchanging = null;
    }
  }
  async function exchangeOnce(token) {
    let response;
    try {
      response = await nativeFetch('/api/launch', {
        method: 'POST',
        headers: { 'X-Threatlint-Launch-Token': token },
        cache: 'no-store',
        credentials: 'same-origin',
      });
    } catch {
      return false;
    }
    if (response.ok) {
      let answer = null;
      try {
        answer = await response.json();
      } catch {
        answer = null;
      }
      if (typeof answer?.secret !== 'string' || !VALUE.test(answer.secret)) return false;
      remember(answer.secret);
      unblock();
      return true;
    }
    // A tab that still holds a secret keeps working; one without says the link is spent.
    if ((await refusalCode(response)) === 'launch_token_used' && !secret) block('used');
    return false;
  }

  /**
   * Whether this tab can still reach the Workbench, asked when its WebSocket closed without opening: a
   * browser does not say why an upgrade failed, and an `npm start` started again has a new secret. A
   * refusal shows the message (launchFetch). True on the desktop and in the web portal, and while the
   * Workbench does not answer at all (it may be starting again).
   */
  async function check() {
    if (disabled) return true;
    if (blocked) return false;
    try {
      await launchFetch(PROBE, { cache: 'no-store', credentials: 'same-origin' });
    } catch {
      /* not answering: the caller tries again later */
    }
    return !blocked;
  }

  /** Copy launch link: a new one-time link for another tab, to the clipboard. */
  async function copyLink(status) {
    status.textContent = '';
    try {
      const response = await launchFetch('/api/launch/link', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: '{}',
      });
      const answer = await response.json().catch(() => null);
      if (!response.ok || typeof answer?.link !== 'string') {
        status.textContent = typeof answer?.error === 'string' ? answer.error : '';
        return;
      }
      try {
        await navigator.clipboard.writeText(answer.link);
        status.textContent = MESSAGES.copied;
      } catch {
        // No clipboard (permission refused): the link itself, to copy by hand.
        status.textContent = answer.link;
      }
    } catch {
      status.textContent = '';
    }
  }

  function offerCopy() {
    const button = document.getElementById('copy-launch-link');
    const status = document.getElementById('copy-launch-link-status');
    if (!button || !status || disabled || !secret) return;
    button.hidden = false;
    button.addEventListener('click', () => {
      button.disabled = true;
      void copyLink(status).finally(() => {
        button.disabled = false;
      });
    });
  }

  /** A link the page wrote without the secret (a static href, or one built before it arrived). */
  function addToLink(event) {
    if (disabled || !secret) return;
    const anchor = event.target?.closest?.('a[href]');
    if (!anchor) return;
    const href = anchor.getAttribute('href');
    const next = withLaunch(href);
    if (next !== href) anchor.setAttribute('href', next);
  }

  let ready = Promise.resolve();
  if (!disabled && nativeFetch) {
    secret = readStored();
    window.fetch = function fetch(input, options) {
      return launchFetch(input, options);
    };
    const nativeOpen = typeof window.open === 'function' ? window.open : null;
    if (nativeOpen)
      window.open = function open(url, ...rest) {
        return nativeOpen.call(window, url === undefined ? url : withLaunch(url), ...rest);
      };
    for (const type of ['click', 'auxclick', 'contextmenu'])
      document.addEventListener(type, addToLink, true);
    const token = takeToken();
    ready = (token ? exchange(token) : Promise.resolve(false)).then(
      () => {
        offerCopy();
      },
      () => {},
    );
    // A launch link pasted into this tab only changes the fragment: exchange it, then start again.
    window.addEventListener('hashchange', () => {
      if (disabled) return;
      const next = takeToken();
      if (next)
        void exchange(next).then(changed => {
          if (changed) location.reload();
        });
    });
  }

  window.ThreatlintLaunch = Object.freeze({
    /** Settles once a launch link's token is exchanged; never rejects. */
    ready,
    /** Why this tab cannot reach the Workbench, with the message to show, or null. */
    get blocked() {
      return blocked && !disabled ? { reason: blocked, message: MESSAGES[blocked] } : null;
    },
    withLaunch,
    withHeader,
    check,
    /** The web portal: it signs in its own way, so nothing is added, kept or shown. */
    disable() {
      disabled = true;
      secret = null;
      unblock();
    },
  });
})();
