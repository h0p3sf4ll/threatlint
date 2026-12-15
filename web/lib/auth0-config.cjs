'use strict';

const DEFAULTS = Object.freeze({
  domain: 'threatlint.us.auth0.com',
  clientId: 'eysUAb8yPNapU4TXqRHpIfhSX4xC4Qqy',
  audience: 'https://threatlint.dev/api',
});
// anonymous is not an Auth0 connection: the gateway itself opens a temporary personal workspace.
const PROVIDERS = new Set(['github', 'gitlab', 'apple', 'sso', 'anonymous']);
function auth0Configuration(origin, options = {}, env = process.env) {
  const domain = options.domain || env.AUTH0_DOMAIN || DEFAULTS.domain;
  const clientId = options.clientId || env.AUTH0_CLIENT_ID || DEFAULTS.clientId;
  const audience = options.audience || env.AUTH0_AUDIENCE || DEFAULTS.audience;
  if (
    typeof domain !== 'string' ||
    domain.length > 253 ||
    !/^(?:[a-z0-9](?:[a-z0-9-]*[a-z0-9])?\.)+[a-z]{2,63}$/i.test(domain)
  )
    throw new Error('AUTH0_DOMAIN must be a hostname without a scheme or path');
  if (typeof clientId !== 'string' || !/^[A-Za-z0-9_-]{1,128}$/.test(clientId))
    throw new Error('Invalid AUTH0_CLIENT_ID');
  if (
    typeof audience !== 'string' ||
    !audience ||
    audience.length > 2048 ||
    /[\x00-\x20\x7f]/.test(audience)
  )
    throw new Error('Invalid AUTH0_AUDIENCE');
  const connections = {
    gitlab: env.AUTH0_GITLAB_CONNECTION || 'gitlab',
    apple: env.AUTH0_APPLE_CONNECTION || 'apple',
    github: env.AUTH0_GITHUB_CONNECTION || 'github',
  };
  for (const value of Object.values(connections))
    if (!/^[A-Za-z0-9._-]{1,128}$/.test(value))
      throw new Error('Invalid Auth0 social connection name');
  const requestedProviders = options.enabledProviders ?? env.AUTH0_ENABLED_PROVIDERS ?? 'gitlab';
  const enabledProviders = Array.isArray(requestedProviders)
    ? [...requestedProviders]
    : typeof requestedProviders === 'string' && requestedProviders.length <= 128
      ? requestedProviders.split(',').map(value => value.trim())
      : [];
  if (enabledProviders.includes('google'))
    throw new Error(
      'Google sign-in was removed: replace google with gitlab in AUTH0_ENABLED_PROVIDERS',
    );
  if (
    !enabledProviders.length ||
    enabledProviders.some(value => !PROVIDERS.has(value)) ||
    new Set(enabledProviders).size !== enabledProviders.length
  ) {
    throw new Error(
      'AUTH0_ENABLED_PROVIDERS must list configured providers: github, gitlab, apple, sso, anonymous',
    );
  }
  return {
    provider: 'auth0',
    domain: domain.toLowerCase(),
    clientId,
    audience,
    redirectUri: `${origin.origin}/`,
    connections,
    enabledProviders,
  };
}

// Explicitly reject database/passwordless/anonymous and machine identities, even when enabled in the tenant.
// GitLab signs in through an Auth0 custom social connection, so its subjects are oauth2|<connection>|<id>.
const STRATEGIES = new Set(['apple', 'github', 'waad', 'ad', 'adfs', 'samlp', 'oidc', 'oauth2']);
// Strategies whose sign-in was removed. Saved users, members and journals that carry them still load,
// and administrators can still remove them, but they never sign in or gain access again.
const RETIRED_STRATEGIES = new Set(['google-oauth2']);
function strategyOf(subject) {
  if (typeof subject !== 'string' || subject.length > 1024 || /[\x00-\x20\x7f]/.test(subject))
    return null;
  const split = subject.indexOf('|');
  return split > 0 && split < subject.length - 1 ? subject.slice(0, split) : null;
}
/** A federated subject that may sign in and be granted access now. */
function permittedSubject(subject) {
  return STRATEGIES.has(strategyOf(subject));
}
/** A permitted subject, or one from a retired strategy that saved data may still hold. */
function recordedSubject(subject) {
  const strategy = strategyOf(subject);
  return STRATEGIES.has(strategy) || RETIRED_STRATEGIES.has(strategy);
}
module.exports = { auth0Configuration, permittedSubject, recordedSubject, DEFAULTS };
