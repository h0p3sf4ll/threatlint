'use strict';

/**
 * Tokens kept at rest by a desktop sign-in (lib/shared-library/session.cjs, lib/organization-sign-in/
 * session.cjs): sealed with the secretBox Electron passes in (the operating system's keychain through
 * safeStorage), or kept plain in a 0600 file when there is none (npm start, or no usable keychain).
 *
 *   secretBoxOf(value)             the box when it has encrypt(text) -> base64 and decrypt(base64) ->
 *                                  text | { text, reEncrypt }, else null
 *   protectionOf(box)              'safeStorage' with a box, 'file' without
 *   readable(protection, box)      whether a stored record of that protection can be read here: a
 *                                  'safeStorage' record is never read (or rewritten) without a box, so
 *                                  a sealed file is never downgraded to a plain one
 *   sealTokens(box, plain)         { protection, tokens }: each named token sealed (or kept plain), in
 *                                  order; throws a TypeError when the box answers no ciphertext
 *   openTokens(box, protection, stored)
 *                                  { tokens, reEncrypt }: each named token opened, in order; reEncrypt
 *                                  when the box's key has rotated (the caller seals them again). An
 *                                  empty token stays empty. Throws when the box cannot open one, or
 *                                  when the record is not readable here.
 *
 * Callers own the file, its version and what an unreadable record means to the person.
 */

const PROTECTIONS = Object.freeze(['safeStorage', 'file']);

function secretBoxOf(value) {
  return value && typeof value.encrypt === 'function' && typeof value.decrypt === 'function'
    ? value
    : null;
}

function protectionOf(box) {
  return box ? 'safeStorage' : 'file';
}

function readable(protection, box) {
  return protection === 'file' || (protection === 'safeStorage' && Boolean(box));
}

/** text decrypted by the box; a box may answer { text, reEncrypt } when its key has rotated. */
async function opened(box, ciphertext) {
  const answer = await box.decrypt(ciphertext);
  if (typeof answer === 'string') return { text: answer, reEncrypt: false };
  if (typeof answer?.text === 'string')
    return { text: answer.text, reEncrypt: answer.reEncrypt === true };
  throw new TypeError('The secret box answered no text');
}

async function sealTokens(box, plain) {
  const tokens = {};
  for (const [name, value] of Object.entries(plain)) {
    tokens[name] = box && value ? await box.encrypt(value) : value;
    if (typeof tokens[name] !== 'string')
      throw new TypeError('The secret box answered no ciphertext');
  }
  return { protection: protectionOf(box), tokens };
}

async function openTokens(box, protection, stored) {
  if (!readable(protection, box)) throw new TypeError('The saved tokens cannot be read here');
  if (protection === 'file') return { tokens: { ...stored }, reEncrypt: false };
  const tokens = {};
  let reEncrypt = false;
  for (const [name, value] of Object.entries(stored)) {
    if (!value) {
      tokens[name] = '';
      continue;
    }
    const answer = await opened(box, value);
    tokens[name] = answer.text;
    reEncrypt ||= answer.reEncrypt;
  }
  return { tokens, reEncrypt };
}

module.exports = { PROTECTIONS, secretBoxOf, protectionOf, readable, sealTokens, openTokens };
