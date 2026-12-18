'use strict';

/**
 * The gateway's outbound email: one Resend adapter (POST https://api.resend.com/emails with a Bearer
 * API key) and the invitation message it sends. createMailer returns null when no mail setting is
 * given and throws at startup when only some are, as createAuth0Management does. The API key stays in
 * this module: it is never logged, never put in an error and never reaches the browser or a profile
 * worker. Every send failure is the same 503 with code invitation_email_unavailable. A send may carry
 * an idempotency key, so the provider never delivers the same send twice.
 *
 * invitationMessage is pure, so tests pin the subject and both bodies. Names are cleaned before use
 * (NFC, no control, bidirectional or zero-width characters, collapsed spaces, capped), an organization
 * name that looks like a web or email address (checked after NFKC folding, so fullwidth and
 * ideographic dots and at signs count, as do IPv4 addresses) is refused, and an inviter name that does
 * is replaced by "An administrator of {organization}", so a mail client never turns chosen text into
 * a link. The caller passes the inviter's email address only when it is verified.
 * Headers go only through the provider's JSON API; no raw mail header is ever built.
 */
const RESEND_URL = 'https://api.resend.com/emails';
const DEFAULT_FROM = 'Threatlint <support@threatlint.dev>';
const SUPPORT = 'support@threatlint.dev';
const EMAIL = /^[^\s@\x00-\x1f\x7f]+@[^\s@\x00-\x1f\x7f]+\.[^\s@\x00-\x1f\x7f]+$/;
// A web address, an email address, a bare domain or an IPv4 address, in any case.
const URL_LIKE = /https?:|www\.|@|[a-z0-9-]+\.[a-z]{2,}|\b\d{1,3}(?:\.\d{1,3}){3}\b/i;
// Dots NFKC leaves alone: ideographic, halfwidth ideographic and small full stops.
const OTHER_DOTS = /[\u3002\uff61\ufe52]/g;
// Bidirectional controls and zero-width characters, written as escapes.
const INVISIBLE = /[\u00ad\u061c\u180e\u200b-\u200f\u202a-\u202e\u2060-\u2064\u2066-\u206f\ufeff]/g;
const ROLE_PHRASES = Object.freeze({
  viewer: 'a viewer',
  analyst: 'an analyst',
  administrator: 'an administrator',
});
const MONTHS = Object.freeze([
  'January',
  'February',
  'March',
  'April',
  'May',
  'June',
  'July',
  'August',
  'September',
  'October',
  'November',
  'December',
]);
const MAX_BODY = 256 * 1024;
const MAX_RESPONSE = 64 * 1024;

function unavailable() {
  return Object.assign(new Error('The invitation email could not be sent. Try again later.'), {
    status: 503,
    code: 'invitation_email_unavailable',
  });
}
function fail(message, status = 400) {
  return Object.assign(new Error(message), { status });
}
/** NFC, no control, bidirectional or zero-width characters, single spaces, at most max characters. */
function cleanName(value, max) {
  if (typeof value !== 'string') return '';
  const text = value
    .normalize('NFC')
    .replace(INVISIBLE, '')
    .replace(/[\x00-\x1f\x7f-\x9f]/g, ' ')
    .replace(/\s+/g, ' ')
    .trim();
  return Array.from(text).slice(0, max).join('').trim();
}
/** Whether a cleaned name looks like a web or email address once fullwidth and other dots are folded. */
function urlLike(value) {
  return URL_LIKE.test(value.normalize('NFKC').replace(OTHER_DOTS, '.'));
}
function emailAddress(value) {
  if (typeof value !== 'string') return '';
  const email = value.trim().toLowerCase();
  return email.length <= 254 && EMAIL.test(email) ? email : '';
}
function escapeHtml(value) {
  return String(value).replace(
    /[&<>"']/g,
    character =>
      ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[character],
  );
}
/** "25 December 2026, 14:00 UTC". */
function expiryText(value) {
  const time = value instanceof Date ? value.getTime() : value;
  if (!Number.isSafeInteger(time)) throw new TypeError('An invitation expiry time is required');
  const date = new Date(time);
  const pad = number => String(number).padStart(2, '0');
  return `${date.getUTCDate()} ${MONTHS[date.getUTCMonth()]} ${date.getUTCFullYear()}, ${pad(date.getUTCHours())}:${pad(date.getUTCMinutes())} UTC`;
}
function invitationUrl(value) {
  let url;
  try {
    url = new URL(value);
  } catch {
    throw new TypeError('An invitation link is required');
  }
  if (
    typeof value !== 'string' ||
    value.length > 2048 ||
    /[\s\x00-\x1f\x7f]/.test(value) ||
    url.username ||
    url.password ||
    !(
      url.protocol === 'https:' ||
      (url.protocol === 'http:' && ['127.0.0.1', 'localhost', '[::1]'].includes(url.hostname))
    )
  )
    throw new TypeError('An invitation link is required');
  return value;
}

/** The subject, plain text and HTML of an invitation email. Throws 409 for a URL-like organization name. */
function invitationMessage({ organization, inviter, role, url, email, expiresAt } = {}) {
  const name = cleanName(organization, 120);
  if (!name) throw fail('Name the organization before sending invitations', 409);
  if (urlLike(name))
    throw fail(
      "Rename the organization before sending invitations: names that look like web or email addresses can't appear in invitation emails.",
      409,
    );
  const phrase = Object.hasOwn(ROLE_PHRASES, role) ? ROLE_PHRASES[role] : null;
  if (!phrase) throw fail('Choose a valid role');
  const to = emailAddress(email);
  if (!to) throw fail('Enter an exact email address');
  const link = invitationUrl(url);
  const expires = expiryText(expiresAt);
  const inviterName = cleanName(inviter?.name, 80),
    inviterEmail = emailAddress(inviter?.email);
  const named = inviterName && inviterEmail && !urlLike(inviterName);
  const inviterLine = named ? `${inviterName} (${inviterEmail}) ` : `An administrator of ${name} `;
  const paragraphs = [
    `${inviterLine}invited you to join the ${name} organization in Threatlint as ${phrase}.`,
    "Sign in with GitHub, Apple or your organization's single sign-on. You don't need a password, and you won't be asked to create an organization of your own.",
    `This invitation was sent to ${to}. If you sign in with an account that uses a different email address (for example, the email on your GitHub account), an administrator of ${name} will confirm that account before you get access.`,
    `This invitation expires on ${expires} and can be used once. If it has expired, ask your administrator to send a new one.`,
    "If you weren't expecting this invitation, you can ignore this email. Nothing happens unless you accept it.",
  ];
  const text = [
    'Hello,',
    '',
    paragraphs[0],
    '',
    'Accept the invitation:',
    link,
    '',
    ...paragraphs.slice(1).flatMap(paragraph => [paragraph, '']),
    'Threatlint Support',
    SUPPORT,
    '',
  ].join('\n');
  const p = 'margin:0 0 16px;font-size:15px;line-height:1.5;color:#1f2933';
  const html = [
    '<!DOCTYPE html>',
    '<html lang="en">',
    '<head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>Threatlint invitation</title></head>',
    '<body style="margin:0;padding:24px;background:#ffffff;font-family:Arial,Helvetica,sans-serif">',
    `<p style="margin:0 0 24px;font-size:20px;font-weight:bold;color:#1f2933">Threatlint</p>`,
    `<p style="${p}">Hello,</p>`,
    `<p style="${p}">${escapeHtml(paragraphs[0])}</p>`,
    `<p style="margin:0 0 16px"><a href="${escapeHtml(link)}" style="display:inline-block;padding:10px 18px;background:#1f5fbf;color:#ffffff;text-decoration:none;border-radius:4px;font-size:15px">Accept invitation</a></p>`,
    `<p style="${p}">Or copy this link into your browser:<br>${escapeHtml(link)}</p>`,
    ...paragraphs.slice(1).map(paragraph => `<p style="${p}">${escapeHtml(paragraph)}</p>`),
    `<p style="${p}">Threatlint Support<br>${SUPPORT}</p>`,
    '</body>',
    '</html>',
    '',
  ].join('\n');
  return Object.freeze({ subject: `Threatlint: Invitation to join ${name}`, text, html });
}

/** A From or Reply-To value: "address" or "Name <address>", with no line break. */
function sender(value, name) {
  if (typeof value !== 'string' || value.length > 320 || /[\x00-\x1f\x7f]/.test(value))
    throw new Error(`${name} must be an email address or "Name <address>"`);
  const trimmed = value.trim();
  const match = /^([^<>"@]{1,80}) <([^<>\s]+)>$/.exec(trimmed);
  if (!emailAddress(match ? match[2] : trimmed) || (match && !match[1].trim()))
    throw new Error(`${name} must be an email address or "Name <address>"`);
  return trimmed;
}

/** Server-only Resend transport. Null when unconfigured; throws when only part of it is configured. */
function createMailer({
  apiKey = process.env.THREATLINT_MAIL_API_KEY,
  from = process.env.THREATLINT_MAIL_FROM,
  replyTo = process.env.THREATLINT_MAIL_REPLY_TO,
  transport = fetch,
  signal,
} = {}) {
  const given = value => value !== undefined && value !== '';
  if (!given(apiKey) && !given(from) && !given(replyTo)) return null;
  if (
    typeof apiKey !== 'string' ||
    !apiKey ||
    apiKey.length > 4096 ||
    /[\s\x00-\x1f\x7f]/.test(apiKey)
  )
    throw new Error(
      'Set THREATLINT_MAIL_API_KEY to send email, or leave THREATLINT_MAIL_FROM and THREATLINT_MAIL_REPLY_TO unset',
    );
  const sendFrom = sender(given(from) ? from : DEFAULT_FROM, 'THREATLINT_MAIL_FROM');
  const sendReplyTo = given(replyTo) ? sender(replyTo, 'THREATLINT_MAIL_REPLY_TO') : null;
  let inFlight = 0;
  async function decode(response) {
    if (!response.body) return null;
    const reader = response.body.getReader();
    let bytes = 0;
    const chunks = [];
    try {
      for (;;) {
        const part = await reader.read();
        if (part.done) break;
        bytes += part.value.length;
        if (bytes > MAX_RESPONSE) {
          await reader.cancel();
          throw unavailable();
        }
        chunks.push(Buffer.from(part.value));
      }
    } finally {
      reader.releaseLock();
    }
    const text = Buffer.concat(chunks).toString('utf8');
    return text ? JSON.parse(text) : null;
  }
  async function send({ to, subject, text, html, idempotencyKey } = {}) {
    const recipient = emailAddress(to);
    if (
      (idempotencyKey !== undefined &&
        (typeof idempotencyKey !== 'string' || !/^[A-Za-z0-9_-]{1,256}$/.test(idempotencyKey))) ||
      !recipient ||
      typeof subject !== 'string' ||
      !subject ||
      subject.length > 998 ||
      /[\x00-\x1f\x7f]/.test(subject) ||
      typeof text !== 'string' ||
      typeof html !== 'string' ||
      text.length > MAX_BODY ||
      html.length > MAX_BODY
    )
      throw new TypeError('An email needs one recipient, a one-line subject and both bodies');
    if (inFlight >= 8) throw Object.assign(unavailable(), { retryAfter: 30 });
    inFlight++;
    try {
      const response = await transport(RESEND_URL, {
        method: 'POST',
        headers: {
          Authorization: `Bearer ${apiKey}`,
          'Content-Type': 'application/json',
          'User-Agent': 'Threatlint',
          ...(idempotencyKey ? { 'Idempotency-Key': idempotencyKey } : {}),
        },
        body: JSON.stringify({
          from: sendFrom,
          to: [recipient],
          subject,
          text,
          html,
          ...(sendReplyTo ? { reply_to: sendReplyTo } : {}),
        }),
        redirect: 'error',
        signal: AbortSignal.any([AbortSignal.timeout(10_000), ...(signal ? [signal] : [])]),
      });
      const data = await decode(response);
      if (!response.ok || typeof data?.id !== 'string' || !/^[A-Za-z0-9_-]{1,128}$/.test(data.id))
        throw unavailable();
      return { id: data.id };
    } catch {
      // A fresh error: nothing from the provider, the request or the key reaches the caller.
      throw unavailable();
    } finally {
      inFlight--;
    }
  }
  return Object.freeze({ from: sendFrom, send });
}

module.exports = { createMailer, invitationMessage, unavailable, RESEND_URL, ROLE_PHRASES };
