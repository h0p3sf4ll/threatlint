'use strict';

// The organizations of a team library: the header's menu, the one dialog (an invitation, the
// choice of an organization, a new one, and whether this computer shares its reports), the notices
// about lost access and the open share question, and the page's own checks of the membership. Only
// on a desktop signed in with GitHub to a project with organizations: the status then holds
// `organization` (lib/shared-library/organizations.cjs says what is in it), and nothing here shows
// without it. shared-library.js owns the status and hands it over through
// window.ThreatlintSharedLibrary; this script keeps no copy of it. Every name comes from other
// people and is written as text.
//
// A step that changes the open organization ends with a reload, so no page ever shows one
// organization's reports under another's name. A reload nobody asked for happens only when the
// status names another open organization (or none), or another person, than this page was loaded
// with. A reload would stop a review that runs in this window, so it waits until the review ends.
(() => {
  const { el, button, toast } = window.ThreatlintKernel;
  const $ = id => document.getElementById(id);
  const ROLES = Object.freeze({
    administrator: 'Administrator',
    analyst: 'Analyst',
    viewer: 'Viewer',
  });
  // The dialog's parts, each an element organization-<part> of index.html; one shows at a time.
  const PARTS = ['invitation', 'choose', 'create', 'share'];
  // The status is read again when the window takes the focus and the last sync is older than this.
  const STALE_MS = 5 * 60 * 1000;
  // How often the membership of the open organization is confirmed while the page is visible.
  const CHECK_MS = 60 * 1000;
  const NAME_MAX = 80;
  // Control and invisible characters, which the local server refuses in a name (organizations.cjs).
  const HIDDEN = /[\p{Cc}\p{Cf}\u2028\u2029]/u;
  // The share question opens by itself once per window for each organization: the last one asked.
  const ASKED = 'threatlint.organization-share-asked';
  // Set while a page whose first read of the status failed has loaded again for it: once is enough.
  const AGAIN = 'threatlint.organization-loaded-again';
  const NOTHING_NEW =
    'Nothing new yet. If someone invited your GitHub username, sign in with GitHub again to pick it up.';
  const UNREACHABLE = 'The team library cannot be reached right now. Try again in a few minutes.';
  const FAILED = 'The team library did not answer. Try again.';
  const SAVING = 'Saving your answer…';

  let library = null;
  // What this page was loaded with (web-profile.js): the open organization, or null, and the
  // person's GitHub account number. unread: that read failed, so the page shows no organization.
  let loaded = null;
  let loadedPerson = '';
  let unread = false;
  let busy = false;
  let reloading = false;
  // A review runs in this window (the shell's threatlint:context), and a reload waits for its end.
  let reviewing = false;
  let held = false;
  let refreshing = false;
  let checkTimer;
  // The dialog: its part, the invitation it shows, whether it has opened by itself on this page,
  // and what its list was built from (an unchanged list keeps its buttons, and their focus).
  let part = '';
  let invited = '';
  let openedItself = false;
  // A page that was loaded signed out loads again once a sign-in ends: nothing opens on it before.
  let signedInHere = false;
  let listed = '';
  let bannerClosed = false;
  // The attempt to create an organization: the same request for the same name, so trying again
  // after a lost answer never makes a second one.
  let attempt = { name: '', request: '' };

  const text = value => (typeof value === 'string' ? value.trim() : '');
  const whole = value => (Number.isInteger(value) && value >= 0 ? value : 0);
  const status = () => library?.status() || null;
  /** The status's organization of a signed-in person, or null: then nothing here shows. */
  function block() {
    const value = status();
    const organization = value?.organization;
    return value?.state === 'signed_in' && organization && typeof organization === 'object'
      ? organization
      : null;
  }
  const active = (value = block()) => (text(value?.active?.id) ? value.active : null);
  const entries = (value = block()) =>
    (Array.isArray(value?.list) ? value.list : []).filter(entry => text(entry?.id));
  const invitations = () => entries().filter(entry => entry.accepted !== true);
  const nameOf = entry => text(entry?.name) || 'this organization';
  const roleOf = entry => (Object.hasOwn(ROLES, entry?.role) ? ROLES[entry.role] : 'Member');
  const canAnswer = value => ['ask', 'on', 'off'].includes(value?.sharing);

  /** "1 December 2026", in the reader's own format, or ''. */
  function dayOf(value) {
    const date = new Date(text(value));
    return text(value) && !Number.isNaN(date.getTime())
      ? date.toLocaleDateString(undefined, { day: 'numeric', month: 'long', year: 'numeric' })
      : '';
  }

  /** Loads the page again: now, or when the review that runs in this window has ended. */
  function reload() {
    if (reloading) return;
    if (reviewing) {
      held = true;
      library.closeDialog(dialog());
      renderNotices();
      return;
    }
    reloading = true;
    library.reload();
  }

  /** The shell's state: the end of a review is what a held reload waits for. */
  function followReview(event) {
    reviewing = event.detail?.running === true;
    if (reviewing || !held) return;
    held = false;
    reload();
  }

  /**
   * The one rule for a reload nobody asked for: the status names another open organization (or
   * none), or another person, than this page was loaded with. The page then loads with those, so it
   * never repeats for the same difference. Signed out in another window is none; while a sign-in is
   * in progress nothing is decided.
   */
  function followStatus() {
    if (busy || reloading || held) return;
    const signedOut = ['signed_out', 'not_member'].includes(status()?.state);
    if (!block() && !signedOut) return;
    const person = block() ? String(status().person?.githubId ?? '') : '';
    const same =
      (active()?.id ?? null) === loaded && (!person || !loadedPerson || person === loadedPerson);
    // A page that could not read its status may fail to again, so it loads again only once.
    if (!same && (!unread || firstTry())) reload();
  }
  function firstTry() {
    try {
      if (windowStore().getItem(AGAIN)) return false;
      windowStore().setItem(AGAIN, '1');
      return true;
    } catch {
      return false;
    }
  }

  function forgetTry() {
    try {
      windowStore().removeItem(AGAIN);
    } catch {
      // Without a window store there was no mark.
    }
  }

  // ── The header's menu ──────────────────────────────────────────────────────────────────────────

  function renderHeader() {
    const value = block();
    const control = $('organization-menu-button');
    // The whole item, so that a header without organizations is as it was.
    $('organization-header').hidden = !value;
    if (!value) {
      closeMenu();
      return;
    }
    const open = active(value);
    const name = open ? nameOf(open) : 'No organization';
    const offline = value.state === 'offline' ? ' (offline)' : '';
    const label = `${name}${offline}`;
    if (control.dataset.label === label) return;
    control.dataset.label = label;
    const caret = el('span', 'organization-menu-caret', ' ▾');
    caret.setAttribute('aria-hidden', 'true');
    // Only the name is shortened when there is little room, never what follows it.
    control.replaceChildren(
      el('span', 'organization-menu-name', name),
      el('span', 'organization-menu-offline', offline),
      caret,
    );
    control.setAttribute('aria-label', open ? `Organization: ${label}` : label);
    control.title = open ? `${label} · ${roleOf(open)}` : label;
  }

  const menuItems = () => [...$('organization-menu').querySelectorAll('button')];

  /** One line of the menu. A choice closes the menu and gives the focus back before it acts. */
  function menuItem(label, action, role = 'menuitem') {
    const item = button(label, 'organization-menu-item', () => {
      closeMenu(true);
      void action();
    });
    item.setAttribute('role', role);
    item.tabIndex = -1;
    return item;
  }

  function separator() {
    const line = el('span', 'organization-menu-separator');
    line.setAttribute('role', 'separator');
    return line;
  }

  function buildMenu() {
    const value = block();
    const open = active(value);
    const items = [];
    for (const entry of entries(value)) {
      const accepted = entry.accepted === true;
      const item = menuItem(
        '',
        () => (accepted ? switchTo(entry) : showInvitation(entry.id)),
        accepted ? 'menuitemradio' : 'menuitem',
      );
      item.append(
        el('span', 'organization-menu-name', nameOf(entry)),
        el('span', 'organization-menu-note', accepted ? roleOf(entry) : 'Invitation'),
      );
      if (accepted) item.setAttribute('aria-checked', String(entry.id === open?.id));
      items.push(item);
    }
    if (items.length) items.push(separator());
    if (value.canCreate === true)
      items.push(menuItem('Create organization…', () => showPart('create')));
    items.push(menuItem('Check for invitations…', checkFromMenu));
    if (open && canAnswer(value))
      items.push(menuItem('Share reports from this computer…', () => showPart('share')));
    if (open) items.push(menuItem(`Leave ${nameOf(open)}…`, () => leave(open)));
    items.push(separator(), menuItem('Sign out', signOut));
    $('organization-menu').replaceChildren(...items);
  }

  function openMenu(last = false) {
    if (busy || !block()) return;
    buildMenu();
    $('organization-menu').hidden = false;
    $('organization-menu-button').setAttribute('aria-expanded', 'true');
    menuItems()
      .at(last ? -1 : 0)
      ?.focus();
  }

  function closeMenu(refocus = false) {
    const menu = $('organization-menu');
    if (menu.hidden) return;
    menu.hidden = true;
    $('organization-menu-button').setAttribute('aria-expanded', 'false');
    if (refocus) $('organization-menu-button').focus();
  }

  function menuKey(event) {
    const items = menuItems();
    const at = items.indexOf(document.activeElement);
    const moves = {
      ArrowDown: (at + 1) % items.length,
      ArrowUp: (at <= 0 ? items.length : at) - 1,
      Home: 0,
      End: items.length - 1,
    };
    if (Object.hasOwn(moves, event.key)) {
      event.preventDefault();
      items[moves[event.key]]?.focus();
    } else if (event.key === 'Escape') {
      event.preventDefault();
      closeMenu(true);
    } else if (event.key === 'Tab') closeMenu();
  }

  // ── The dialog ─────────────────────────────────────────────────────────────────────────────────

  const dialog = () => $('organization-dialog');

  function setTitle(title) {
    $('organization-title').textContent = title;
  }
  function say(message, signInAgain = false) {
    $('organization-message').textContent = message;
    $('organization-sign-in-again').hidden = !signInAgain;
  }

  /** The part a person without an open organization goes on with, or ''. */
  function nextPart() {
    if (invitations().length) return 'invitation';
    if (entries().length) return 'choose';
    return block()?.canCreate === true ? 'create' : '';
  }

  // What a screen reader says after the title when the dialog opens on a part.
  const ABOUT = {
    invitation: 'organization-invitation-text',
    share: 'organization-share-text',
  };

  /**
   * Shows one part of the dialog (none: only its title and message, or the error), and opens it. The
   * title takes the focus: never a button that joins or shares, nor the name field unless the person
   * asked for that part, since the dialog also opens by itself (byItself) and a key meant for the
   * page would press the one or fill in the other.
   */
  function showPart(name, { title = '', error = '', keep = false, byItself = false } = {}) {
    if (!block() || reloading) return;
    part = name;
    listed = '';
    if (!keep) {
      say('');
      $('organization-error').textContent = error;
    }
    if (title) setTitle(title);
    renderPart();
    const about = ABOUT[part] || (error ? 'organization-error' : '');
    if (about) dialog().setAttribute('aria-describedby', about);
    else dialog().removeAttribute('aria-describedby');
    library.openDialog(dialog());
    $(part === 'create' && !byItself ? 'organization-name' : 'organization-title').focus();
  }

  function showInvitation(id, options) {
    invited = id;
    showPart('invitation', options);
  }

  /** The invitation to show: the one asked for, else the one that came last. */
  function invitation() {
    const open = invitations();
    return (
      open.find(entry => entry.id === invited) ||
      open.toSorted((a, b) => text(b.addedAt).localeCompare(text(a.addedAt)))[0] ||
      null
    );
  }

  /** Writes the part from the status. The person's own input and focus stay. */
  function renderPart() {
    const value = block();
    for (const name of PARTS) $(`organization-${name}`).hidden = name !== part;
    const open = active(value);
    // "Not now" is an answer (no organization, reports stay here). With one open, or with nothing to
    // answer, the button only closes the dialog. The share question has its own "do not share".
    const answered = open || (value.notNow === true && part !== 'invitation');
    $('organization-not-now').textContent =
      ['invitation', 'choose', 'create'].includes(part) && !answered ? 'Not now' : 'Close';
    if (part === 'invitation') renderInvitation();
    else if (part === 'choose') renderChoose(value, open);
    else if (part === 'create') setTitle('Create your organization');
    else if (part === 'share') renderShare(value, open);
  }

  function renderInvitation() {
    const entry = invitation();
    if (!entry) return;
    invited = entry.id;
    const name = nameOf(entry);
    const by = text(entry.addedBy?.login)
      ? `@${text(entry.addedBy.login)}`
      : text(entry.addedBy?.githubId)
        ? `GitHub account ${text(entry.addedBy.githubId)}`
        : '';
    const created = dayOf(entry.createdAt);
    const slug = text(entry.slug);
    setTitle(`Join ${name}?`);
    $('organization-invitation-text').replaceChildren(
      ...(by ? [el('strong', '', by), ' added you to '] : ['You were added to ']),
      el('strong', '', name),
      ` as ${roleOf(entry)}.`,
      created ? ` ${name} was created on ${created}${slug ? ` (${slug})` : ''}.` : '',
    );
    $('organization-invitation-create').hidden = block().canCreate !== true;
    $('organization-invitation-others').hidden = entries().length < 2;
  }

  function renderChoose(value, open) {
    setTitle('Choose your organization');
    const list = entries(value);
    const built = JSON.stringify([open?.id, list]);
    if (built === listed) return;
    listed = built;
    $('organization-list').replaceChildren(
      ...list.map(entry => {
        const accepted = entry.accepted === true;
        const choice = button('', 'button secondary organization-choice', () =>
          accepted ? switchTo(entry) : showInvitation(entry.id),
        );
        const note = accepted
          ? `${roleOf(entry)}${entry.id === open?.id ? ' · open now' : ''}`
          : 'Invitation';
        choice.append(
          el('span', 'organization-choice-name', nameOf(entry)),
          el('span', 'organization-choice-note', note),
        );
        return choice;
      }),
    );
  }

  /** The share question, or, once it was answered, the answer in force and what can change. */
  function renderShare(value, open) {
    if (!open) return;
    const name = nameOf(open);
    const project = text(status()?.project);
    const earlier = whole(value.earlier);
    const on = value.sharing === 'on';
    const off = value.sharing === 'off';
    setTitle(on ? `Sharing reports with ${name}` : `Share reports with ${name}?`);
    $('organization-share-text').replaceChildren(
      off ? 'Reports from this computer are not shared now. ' : '',
      on
        ? 'New reports from this computer are shared now with everyone in '
        : 'Reports of the work you start on this computer from now on can be shared with everyone in ',
      el('strong', '', name),
      '.',
      project ? ` They are stored in the Supabase project ${project}.` : '',
      on ? ' If you stop, reports shared before stay there.' : '',
    );
    const restricted = status()?.restricted === true;
    $('organization-share-restricted').hidden = !restricted;
    $('organization-share-new').hidden = on;
    $('organization-share-earlier').hidden = restricted || !earlier;
    $('organization-share-earlier').textContent =
      `${on ? 'Also share' : 'Share new reports and'} the ${earlier === 1 ? 'earlier one' : `${earlier} earlier ones`}`;
    $('organization-share-none').hidden = off;
    $('organization-share-none').textContent = on
      ? 'Stop sharing from this computer'
      : 'Do not share from this computer';
  }

  /** The open dialog after a new status: what it shows may have ended meanwhile. */
  function followPart() {
    if (!dialog().open || busy) return;
    if (!block()) {
      library.closeDialog(dialog());
      return;
    }
    const gone =
      (part === 'invitation' && !invitations().some(entry => entry.id === invited)) ||
      (part === 'choose' && !entries().length) ||
      (part === 'create' && block().canCreate !== true) ||
      (part === 'share' && !(active() && canAnswer(block())));
    if (!gone) {
      renderPart();
      return;
    }
    const next = active() ? '' : nextPart();
    if (next) showPart(next, { keep: true, byItself: true });
    else library.closeDialog(dialog());
  }

  /**
   * Opens the dialog by itself, once on this page: on the screen the status names, or on the share
   * question of an organization this window has not asked about yet. Never over another dialog.
   */
  function openItself() {
    const value = block();
    if (!value || busy || reloading || held || openedItself || !signedInHere) return;
    const share = Boolean(active(value)) && value.sharing === 'ask' && !askedBefore(value);
    const screen = ['invitation', 'choose', 'create'].includes(value.screen) ? value.screen : '';
    if (!share && !screen) return;
    if (document.querySelector('dialog[open]')) return;
    openedItself = true;
    if (share) {
      rememberAsked(value);
      showPart('share');
    } else showPart(screen, { byItself: true });
  }
  const windowStore = () => window.ThreatlintProfile?.sessionStorage || window.sessionStorage;
  function askedBefore(value) {
    try {
      return windowStore().getItem(ASKED) === value.active.id;
    } catch {
      return false;
    }
  }
  function rememberAsked(value) {
    try {
      windowStore().setItem(ASKED, value.active.id);
    } catch {
      // Without a window store the question opens once on each page.
    }
  }

  // ── Notices: the page and Settings ─────────────────────────────────────────────────────────────

  function write(id, message) {
    if ($(id).textContent !== message) $(id).textContent = message;
  }

  function renderNotices() {
    const value = block();
    const open = active(value);
    const gone = value?.lost && !open ? value.lost : null;
    const next = nextPart();
    const lost = gone
      ? `You no longer have access to ${nameOf(gone)}. Reports saved on this computer are unchanged.${next ? '' : ` To get access again, ask an administrator of ${nameOf(gone)}.`}`
      : '';
    // Written after it shows, so a screen reader hears it.
    $('organization-lost').hidden = !gone;
    write('organization-lost-text', lost);
    $('organization-lost-choose').hidden = !next;
    $('organization-lost-not-now').textContent = next ? 'Not now' : 'Close';
    $('organization-lost-choose').textContent = entries().length
      ? 'Choose another organization'
      : 'Create an organization';

    $('organization-held').hidden = !held;
    write('organization-held-text', held ? heldLine(open) : '');

    const ask = Boolean(open) && value.sharing === 'ask';
    $('organization-share-banner').hidden = !ask || bannerClosed;
    write(
      'organization-share-banner-text',
      ask
        ? `Choose whether to share the reports you save on this computer with ${nameOf(open)}.`
        : '',
    );

    const waiting = whole(value?.waiting);
    const stranded = whole(value?.stranded);
    $('shared-library-organization').hidden = !value;
    write('shared-library-lost', lost);
    $('shared-library-waiting').hidden = !waiting;
    write(
      'shared-library-waiting',
      waiting === 1
        ? '1 report made for your other organizations waits until you switch back to it.'
        : `${waiting} reports made for your other organizations wait until you switch back to them.`,
    );
    $('shared-library-stranded').hidden = !stranded;
    write(
      'shared-library-stranded',
      stranded === 1
        ? '1 report made for an organization you are no longer in, or for another project, stays on this computer and cannot be shared.'
        : `${stranded} reports made for an organization you are no longer in, or for another project, stay on this computer and cannot be shared.`,
    );
    const choose = Boolean(value) && !open && Boolean(next);
    const sharing = Boolean(open) && canAnswer(value);
    $('shared-library-organization-actions').hidden = !choose && !sharing;
    $('shared-library-choose-organization').hidden = !choose;
    $('shared-library-choose-organization').textContent = entries().length
      ? 'Choose an organization…'
      : 'Create an organization…';
    $('shared-library-choose-sharing').hidden = !sharing;
    $('shared-library-choose-sharing').textContent = ask ? 'Choose…' : 'Change…';
  }

  /** Why the page will load again, while it waits for the review. */
  function heldLine(open) {
    const now = !block()
      ? 'You are signed out now. '
      : (open?.id ?? null) === loaded
        ? ''
        : open
          ? `${nameOf(open)} is open now. `
          : 'No organization is open now. ';
    return `${now}A review is running in this window, so the page loads again when the review ends.`;
  }

  // ── Steps ──────────────────────────────────────────────────────────────────────────────────────

  /** Every button here, while a step runs. */
  function setBusy(value) {
    busy = value;
    for (const control of [
      ...dialog().querySelectorAll('button'),
      ...['organization-menu-button', 'organization-lost-choose', 'organization-lost-not-now'].map(
        $,
      ),
      ...['organization-share-banner-choose', 'organization-share-banner-dismiss'].map($),
      ...['shared-library-choose-organization', 'shared-library-choose-sharing'].map($),
    ])
      control.disabled = value;
  }

  /**
   * One step, one request: a second click while it runs does nothing. doing is said while it runs:
   * in the dialog, else as a toast. work() answers whether the page loads again (then the buttons
   * stay off, unless a review holds the reload). A refusal is said in the dialog, which opens for it
   * when the step came from elsewhere, and the status is read again: the step may have worked, or
   * another window changed something.
   */
  async function step(doing, work, { title = '', field = '' } = {}) {
    if (busy || reloading || !block()) return;
    const from = document.activeElement;
    setBusy(true);
    $('organization-error').textContent = '';
    if (dialog().open) {
      say(doing);
      keepFocus();
    } else toast(doing);
    let refusal = '';
    try {
      if (await work()) {
        reload();
        if (reloading) return;
      }
    } catch (error) {
      refusal = text(error?.message) || FAILED;
      await library.api('/api/shared-library').catch(() => null);
    }
    setBusy(false);
    if ($('organization-message').textContent === doing) say('');
    if (dialog().open) keepFocus();
    // Turning the button off dropped the focus from it; the dialog gives it back when it closes.
    else if (!document.activeElement || document.activeElement === document.body) from?.focus?.();
    followStatus();
    if (reloading) return;
    if (!block()) {
      update();
      return;
    }
    if (refusal) {
      if (!dialog().open) showPart('', { title: title || 'That did not work', error: refusal });
      else {
        followPart();
        $('organization-error').textContent = refusal;
      }
      if (field && dialog().open) $(field).focus();
    } else followPart();
    renderNotices();
  }

  /** The open dialog's title takes the focus when a button that was turned off had it. */
  function keepFocus() {
    const at = document.activeElement;
    if (!at || at.disabled || !dialog().contains(at)) $('organization-title').focus();
  }

  const send = (name, body) => library.api(`/api/shared-library/organizations/${name}`, body);

  function switchTo(entry) {
    if (entry.id === active()?.id) {
      library.closeDialog(dialog());
      return undefined;
    }
    return step(
      `Opening ${nameOf(entry)}…`,
      async () => {
        await send('open', { organization: entry.id });
        return true;
      },
      { title: `${nameOf(entry)} was not opened` },
    );
  }

  function accept() {
    const entry = invitation();
    if (!entry) return undefined;
    return step(`Joining ${nameOf(entry)}…`, async () => {
      await send('accept', { organization: entry.id });
      return true;
    });
  }

  function decline() {
    const entry = invitation();
    if (
      !entry ||
      busy ||
      !window.confirm(
        `Decline the invitation to ${nameOf(entry)}? To join later, someone there has to add you again.`,
      )
    )
      return undefined;
    return step(`Declining the invitation to ${nameOf(entry)}…`, async () => {
      await send('decline', { organization: entry.id });
      return false;
    });
  }

  function leave(entry) {
    if (
      busy ||
      !window.confirm(
        `Leave ${nameOf(entry)}? Reports you shared stay there, and count towards your limit. Delete those you do not want there first. Reports saved on this computer stay here.`,
      )
    )
      return undefined;
    return step(
      `Leaving ${nameOf(entry)}…`,
      async () => {
        await send('leave', { organization: entry.id });
        return true;
      },
      { title: `You did not leave ${nameOf(entry)}` },
    );
  }

  function create() {
    const name = $('organization-name').value.trim();
    const wrong = !name
      ? 'Enter a name for your organization.'
      : [...name].length > NAME_MAX
        ? `Use a name of at most ${NAME_MAX} characters.`
        : HIDDEN.test(name)
          ? 'This name contains a character that cannot be used: an invisible one, or an emoji made of several joined ones. Use letters, numbers and simple emoji.'
          : '';
    if (wrong) {
      $('organization-error').textContent = wrong;
      $('organization-name').focus();
      return undefined;
    }
    if (attempt.name !== name) attempt = { name, request: window.crypto.randomUUID() };
    return step(
      `Creating ${name}…`,
      async () => {
        await send('create', { ...attempt });
        return true;
      },
      { field: 'organization-name' },
    );
  }

  function answerShare(share, earlier = false) {
    const open = active();
    if (!open) return undefined;
    return step(SAVING, async () => {
      await send('share', { organization: open.id, share, earlier });
      return true;
    });
  }

  /** "Not now": no organization, until the person opens one. */
  function notNow() {
    return step(
      SAVING,
      async () => {
        await send('not-now', {});
        return true;
      },
      { title: 'Your answer was not saved' },
    );
  }

  /** The dialog's own Not now or Close. */
  function leaveDialog() {
    if ($('organization-not-now').textContent === 'Not now') return notNow();
    library.closeDialog(dialog());
    return undefined;
  }

  function signOut() {
    return step(
      'Signing out…',
      async () => {
        await library.api('/api/shared-library/sign-out', {});
        return true;
      },
      { title: 'You are still signed in' },
    );
  }

  /**
   * Asks for invitations again and shows one, else says that there is none, but only when the
   * project was asked now: the local server asks it at most every 5 minutes. An invitation by
   * username is found only by a new GitHub sign-in, which also asks now, so that is offered.
   */
  function check() {
    const clicked = Date.now();
    return step('Checking for invitations…', async () => {
      await send('refresh', {});
      const found = invitations().toSorted((a, b) =>
        text(b.addedAt).localeCompare(text(a.addedAt)),
      )[0];
      if (found) {
        invited = found.id;
        part = 'invitation';
      } else if (block()?.state === 'offline') say(UNREACHABLE);
      else if (block()?.syncedAt >= clicked) say(NOTHING_NEW, true);
      else say(notAsked(block()?.syncedAt), true);
      return false;
    });
  }
  function notAsked(at) {
    const last = new Date(at).toLocaleTimeString(undefined, { hour: 'numeric', minute: '2-digit' });
    return `Your invitations were last read at ${last}, and they are read at most every 5 minutes. Try again in a few minutes, or sign in with GitHub again to check now.`;
  }
  function checkFromMenu() {
    showPart('', { title: 'Check for invitations' });
    return check();
  }

  // ── Checks the page makes by itself ────────────────────────────────────────────────────────────

  /**
   * One refresh at a time. One that fails changes nothing: the next one tries again. One that is
   * refused (409: signed out, or no organizations any more) is news about this page: the status
   * says what is true now, and followStatus() acts on it.
   */
  async function refresh(body) {
    if (busy || reloading || refreshing || !block()) return;
    refreshing = true;
    try {
      await send('refresh', body);
    } catch (error) {
      // The local server says itself when the project cannot be reached (the status is offline).
      if (error?.status === 409) await library.api('/api/shared-library').catch(() => null);
    } finally {
      refreshing = false;
    }
  }

  function isStale() {
    const at = block()?.syncedAt;
    const age = Date.now() - at;
    return !Number.isFinite(at) || at <= 0 || age < 0 || age > STALE_MS;
  }

  /** Confirms the membership every minute, only while the page is visible and one is open. */
  function scheduleCheck() {
    if (document.hidden || !active() || reloading) {
      clearTimeout(checkTimer);
      checkTimer = undefined;
      return;
    }
    checkTimer ??= setTimeout(async () => {
      checkTimer = undefined;
      if (!document.hidden && active()) await refresh({ check: true });
      scheduleCheck();
    }, CHECK_MS);
  }

  /** Everything shown here, from the status shared-library.js shows. */
  function update() {
    renderHeader();
    renderNotices();
    followStatus();
    scheduleCheck();
    if (reloading) return;
    followPart();
    openItself();
  }

  function wire() {
    const toggle = $('organization-menu-button');
    toggle.addEventListener('click', () => {
      if ($('organization-menu').hidden) openMenu();
      else closeMenu(true);
    });
    toggle.addEventListener('keydown', event => {
      if (event.key !== 'ArrowDown' && event.key !== 'ArrowUp') return;
      event.preventDefault();
      openMenu(event.key === 'ArrowUp');
    });
    $('organization-menu').addEventListener('keydown', menuKey);
    document.addEventListener('pointerdown', event => {
      if (
        !$('organization-menu').contains(event.target) &&
        !$('organization-menu-button').contains(event.target)
      )
        closeMenu();
    });
    $('organization-accept').addEventListener('click', () => void accept());
    $('organization-decline').addEventListener('click', () => void decline());
    $('organization-invitation-create').addEventListener('click', () => showPart('create'));
    $('organization-invitation-others').addEventListener('click', () => showPart('choose'));
    $('organization-create').addEventListener('submit', event => {
      event.preventDefault();
      void create();
    });
    $('organization-create-check').addEventListener('click', () => void check());
    $('organization-share-new').addEventListener('click', () => void answerShare(true));
    $('organization-share-earlier').addEventListener('click', () => void answerShare(true, true));
    $('organization-share-none').addEventListener('click', () => void answerShare(false));
    $('organization-not-now').addEventListener('click', () => void leaveDialog());
    $('organization-sign-in-again').addEventListener('click', () => {
      library.closeDialog(dialog());
      void library.signIn();
    });
    // Closing the dialog while a step runs would hide its answer.
    dialog().addEventListener('cancel', event => {
      if (busy) event.preventDefault();
    });
    $('organization-held-load').addEventListener('click', () => {
      reloading = true;
      library.reload();
    });
    $('organization-lost-choose').addEventListener('click', () => showPart(nextPart()));
    $('organization-lost-not-now').addEventListener('click', () => void notNow());
    $('organization-share-banner-choose').addEventListener('click', () => showPart('share'));
    $('organization-share-banner-dismiss').addEventListener('click', () => {
      bannerClosed = true;
      renderNotices();
      $('main')?.focus();
    });
    $('shared-library-choose-organization').addEventListener('click', () => showPart(nextPart()));
    $('shared-library-choose-sharing').addEventListener('click', () => showPart('share'));
    window.addEventListener('focus', () => {
      if (isStale()) void refresh({});
    });
    document.addEventListener('visibilitychange', scheduleCheck);
  }

  function start() {
    if (library || !window.ThreatlintSharedLibrary) return;
    library = window.ThreatlintSharedLibrary;
    // web-profile.js read the status this page was loaded with. When that read failed, the page shows
    // this computer's reports only, whatever the status says since: it was loaded with none.
    unread = !window.ThreatlintProfile?.sharedLibrary;
    loaded = window.ThreatlintProfile?.organization?.id ?? null;
    loadedPerson = text(window.ThreatlintProfile?.person?.githubId);
    if (!unread) forgetTry();
    signedInHere = status()?.state === 'signed_in';
    wire();
    library.onStatus(update);
    update();
    // Nothing to show yet, or an old answer: the local server asks the project when it is time.
    const value = block();
    if (value && (value.state !== 'ready' || isStale() || !active(value))) void refresh({});
  }
  document.addEventListener('threatlint:context', followReview);
  document.addEventListener('threatlint:shared-library-ready', start);
  start();
})();
