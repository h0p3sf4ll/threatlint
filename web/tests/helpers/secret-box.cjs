'use strict';

/**
 * A secretBox like the one Electron's main process passes the Workbench (desktop/main.cjs): it
 * "encrypts" reversibly and records its use. Shared by the tests of lib/sealed-tokens.cjs and of the
 * sign-ins that keep tokens with it (shared-library-session, organization-sign-in-session).
 *
 * - broken: decryption fails (another computer's keychain);
 * - rotate: decryption answers { text, reEncrypt: true } (the keychain's key has rotated);
 * - gate: a promise each encryption waits for (a slow safeStorage); waiting counts them.
 */
function fakeBox() {
  const box = {
    encrypted: [],
    decrypted: [],
    broken: false,
    rotate: false,
    gate: null,
    waiting: 0,
    async encrypt(text) {
      box.encrypted.push(text);
      if (box.gate) {
        box.waiting++;
        await box.gate;
      }
      return Buffer.from(`sealed:${text}`).toString('base64');
    },
    async decrypt(base64) {
      const text = Buffer.from(base64, 'base64').toString();
      if (box.broken || !text.startsWith('sealed:')) throw new Error('cannot decrypt');
      box.decrypted.push(text.slice(7));
      return box.rotate ? { text: text.slice(7), reEncrypt: true } : text.slice(7);
    },
  };
  return box;
}

module.exports = { fakeBox };
