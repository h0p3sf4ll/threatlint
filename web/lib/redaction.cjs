'use strict';

/**
 * Redaction of source-control tokens from text that may reach a user: a child's stderr, an error, a
 * progress line. The *-Shell fleet and every CLI run given the Workbench's source-control hand-off
 * (scm-handoff.cjs) feed it the tokens they handed over.
 */

/**
 * Remove every token (and every encoding a source sends of it) from text that may reach a user. credentials are
 * the { token, email } pairs whose '<email>:<token>' Basic form a source sends (Bitbucket Cloud API tokens).
 */
function redactor(tokens, credentials = []) {
  const basic = (user, token) => Buffer.from(`${user}:${token}`).toString('base64');
  const secrets = [
    ...tokens.flatMap(token => [
      token,
      encodeURIComponent(token),
      basic('', token),
      basic('x-access-token', token),
      // Matches only when basic('', token) is under the 8-character floor (a token of 2 UTF-8 bytes or fewer):
      // 'oauth2' is 6 bytes, so this form ends with basic('', token), which is replaced first.
      basic('oauth2', token),
    ]),
    // After the forms above, so every replacement they made before stays exactly as it was.
    ...tokens.flatMap(token => [
      encodeURIComponent(token).replace(
        /[!'()*]/g,
        char => `%${char.codePointAt(0).toString(16).toUpperCase()}`,
      ),
      // Matches only when basic('', token) is under the 8-character floor (a token of 2 UTF-8 bytes or fewer):
      // 'x-token-auth' is 12 bytes, so this form ends with basic('', token), which is replaced first.
      basic('x-token-auth', token),
      basic('x-bitbucket-api-token-auth', token),
    ]),
    ...credentials
      .filter(item => item.token && item.email)
      .map(item => basic(item.email, item.token)),
  ].filter(secret => secret && secret.length >= 8);
  return text => {
    let value = String(text ?? '');
    for (const secret of secrets) value = value.split(secret).join('[REDACTED]');
    return value.replace(
      /\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|sk-[A-Za-z0-9_-]{16,})\b/g,
      '[REDACTED]',
    );
  };
}

module.exports = { redactor };
