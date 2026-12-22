'use strict';

/** The login of a company-managed GitHub account (Enterprise Managed Users). */
const MANAGED = 'mona-cat_octo';
/** Names GitHub gives no account: every GitHub owner check refuses them. */
const NOT_LOGINS = Object.freeze([
  '_octo',
  'octo_',
  'a_b_c',
  '-octo',
  'a'.repeat(40),
  `${'a'.repeat(35)}_octo`,
  'mona/cat',
  'mona.cat',
  'mona cat',
  'mona\u0000cat',
  'octocat\n',
]);

module.exports = { MANAGED, NOT_LOGINS };
