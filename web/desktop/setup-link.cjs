'use strict';

/** The threatlint://setup?c=… link in a command line, or null. Only the first well-formed one counts. */
const LINK = /^threatlint:\/\/setup\?(?:[^\s&]*&)*c=[A-Za-z0-9_-]{8,8192}(?:&[^\s]*)?$/i;

function findSetupLink(argv = []) {
  return argv.find(arg => typeof arg === 'string' && arg.length < 9000 && LINK.test(arg)) || null;
}

module.exports = { findSetupLink };
