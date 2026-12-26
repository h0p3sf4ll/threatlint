'use strict';

// The organizations of a team library: the header's menu, the one dialog (an invitation, the
// choice of an organization, a new one), the line at every start control that says where the results
// go, the notices about lost access, and the page's own checks of the membership. Only
// on a desktop signed in with GitHub to a project with organizations: the status then holds
// `organization` (lib/shared-library/organizations.cjs says what is in it), and nothing here shows
// without it. shared-library.js owns the status and hands it over through
// window.ThreatlintSharedLibrary; this script keeps no copy of it. Every name comes from other
// people and is written as text.
//
// A membership that comes from a GitHub organization is paused while GitHub does not confirm it
// (the status's githubAccess and paused say how that went): the page says so, and offers to ask again.
// It also says why GitHub's confirmation let the person in nowhere new (githubRefused).
//
// A step that changes the open organization ends with a reload, so no page ever shows one
// organization's reports under another's name. A reload nobody asked for happens only when the
// status names another open organization (or none), or another person, than this page was loaded
// with. It keeps the text typed in the start forms, and the next page says what is open now. A reload
// would stop a review that runs in this window, so it waits until the review ends; after a refused
// start (threatlint:start-refused) it waits for the person.
(() => {
  const { el, button, toast } = window.ThreatlintKernel;
  const $ = id => document.getElementById(id);
  const ROLES = Object.freeze({
    administrator: 'Administrator',
    analyst: 'Analyst',
    viewer: 'Viewer',
  });
  // The dialog's parts, each an element organization-<part> of index.html; one shows at a time.
  const PARTS = ['invitation', 'choose', 'create'];
  // The status is read again when the window takes the focus and the last sync is older than this.
  const STALE_MS = 5 * 60 * 1000;
  // How often the page checks what is open while it is visible.
  const CHECK_MS = 60 * 1000;
  const NAME_MAX = 80;
  // Control and invisible characters, which the local server refuses in a name (organizations.cjs).
  const HIDDEN = /[\p{Cc}\p{Cf}\u2028\u2029]/u;
  // The organization whose invitation was accepted last, until the page that loads for it has said so.
  const JOINED = 'threatlint.organization-joined';
  // What a page that loads again by itself leaves for the next one: { typed, changed } (leaveNote()).
  const NOTE = 'threatlint.organization-changed';
  // The fields whose text it keeps, by their type: never a password.
  const TEXT = ['text', 'url', 'textarea'];
  // Set while a page whose first read of the status failed has loaded again for it: once is enough.
  const AGAIN = 'threatlint.organization-loaded-again';
  const NOTHING_NEW =
    'Nothing new yet. If someone invited your GitHub username, sign in with GitHub again to pick it up.';
  const GITHUB_UNASKED =
    'GitHub could not be asked just now, so an organization you are in through GitHub may be missing here.';
  const GITHUB_STILL = 'GitHub still does not answer. Try again in a few minutes.';
  const UNREACHABLE = 'The team library cannot be reached right now. Try again in a few minutes.';
  const FAILED = 'The team library did not answer. Try again.';
  const SAVING = 'Saving your answer…';
  const WITHOUT = 'Work without an organization';
  /** Why reports for an organization wait here (publisher.cjs waiting()), as waitingReports() ends its sentence. */
  const REASONS = Object.freeze({
    not_member: () => 'you no longer have access there',
    paused: name => `GitHub could not confirm that you are still a member of ${name}`,
    viewer: name => `you are a viewer in ${name} now`,
    suspended: name => `${name} is suspended by the library owner`,
    full: name => `the library of ${name} is full, or your own limit is reached`,
    refused: name => `refused by the library of ${name}. The Report library says why`,
    offline: name => `${name} cannot be reached`,
    sending: () => 'the next delivery is due soon',
  });

  let library = null;
  // What this page was loaded with (web-profile.js): the open organization, or null, and the
  // person's GitHub account number. unread: that read failed, so the page shows no organization.
  let loaded = null;
  let loadedRole = '';
  let loadedPerson = '';
  let unread = false;
  let busy = false;
  let reloading = false;
  // A review runs in this window (the shell's threatlint:context), and a reload waits for its end.
  let reviewing = false;
  let held = false;
  // A start was refused because another organization is open now: a reload waits until the person,
  // who reads that first, asks for it.
  let refused = false;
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
  // The organization this page was loaded for by an accepted invitation, until its notice is closed.
  let joined = '';
  // Why this page has loaded again by itself, until that notice is closed, and the text that the page
  // before it left for fields that are not there yet.
  let changed = '';
  let typed = new Map();
  // Where the results of the review that runs in this window go: the line as it was at its start.
  let runningLine = '';
  // The open organization while it is paused, or ''.
  let pausedId = '';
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
  /** Signed in with GitHub while the project has not said yet whether it has organizations. */
  const isUnknown = () => status()?.state === 'signed_in' && !status().schema;
  const active = (value = block()) => (text(value?.active?.id) ? value.active : null);
  const entries = (value = block()) =>
    (Array.isArray(value?.list) ? value.list : []).filter(entry => text(entry?.id));
  const invitations = () => entries().filter(entry => entry.accepted !== true);
  const nameOf = entry => text(entry?.name) || 'this organization';
  /** The memberships that GitHub does not confirm now, also those of no entry here: [{ id, name }]. */
  const paused = (value = block()) =>
    (Array.isArray(value?.paused) ? value.paused : []).filter(entry => text(entry?.id));
  const roleOf = entry => (Object.hasOwn(ROLES, entry?.role) ? ROLES[entry.role] : 'Member');

  /** What a missing or paused organization has to do with GitHub, for the dialog, or ''. */
  function githubLine() {
    const names = paused().map(nameOf);
    const last = names.pop();
    if (last)
      return `GitHub could not confirm that you are still a member of ${names.length ? `${names.join(', ')} and ` : ''}${last}. You can go on there once it does.`;
    return block()?.githubAccess === 'unavailable' ? GITHUB_UNASKED : '';
  }

  /** The same, and why GitHub's confirmation let the person in nowhere new, or ''. */
  const githubLines = () =>
    [githubLine(), block() ? library.githubRefusals() : ''].filter(Boolean).join(' ');

  /** Where the results of work started now go, or ''. */
  const resultsLine = () => (block() ? library.resultsLine() : '');

  /** The same where work is started, but '' when the line at the top of the page says why it is not (role-controls.js). */
  const startLine = () => (window.ThreatlintProfile?.explanation ? '' : resultsLine());

  /** The reports that wait here to be delivered: how many, and a sentence for each organization. */
  function waitingReports() {
    const list = (Array.isArray(block()?.waiting) ? block().waiting : []).filter(entry =>
      whole(entry?.count),
    );
    const total = list.reduce((sum, entry) => sum + entry.count, 0);
    const reports = count => (count === 1 ? '1 report' : `${count} reports`);
    return {
      total,
      title: `${reports(total)} ${total === 1 ? 'is' : 'are'} waiting to be delivered`,
      lines: list.map(({ name, count, reason }) => {
        const to = text(name) || 'an organization you are not in';
        const why = Object.hasOwn(REASONS, reason) ? REASONS[reason](to) : REASONS.sending();
        return `${reports(count)} for ${to} ${count === 1 ? 'waits' : 'wait'} on this computer: ${why}.`;
      }),
    };
  }

  /** "1 December 2026", in the reader's own format, or ''. */
  function dayOf(value) {
    const date = new Date(text(value));
    return text(value) && !Number.isNaN(date.getTime())
      ? date.toLocaleDateString(undefined, { day: 'numeric', month: 'long', year: 'numeric' })
      : '';
  }

  /**
   * Loads the page again: now, or when the review that runs in this window has ended. asked: the
   * person chose a step that ends with it.
   */
  function reload({ asked = false } = {}) {
    if (reloading) return;
    if (reviewing || (refused && !asked)) {
      held = true;
      library.closeDialog(dialog());
      renderNotices();
      return;
    }
    if (!asked) leaveNote();
    reloading = true;
    library.reload();
  }

  /** The text fields of the start forms: each has a line that says where its results go. */
  const startFields = () =>
    [...document.querySelectorAll('[data-organization-results]')]
      .flatMap(place => [
        ...(place.closest('form, section')?.querySelectorAll('input, textarea') ?? []),
      ])
      .filter(field => field.id && TEXT.includes(field.type));

  /** What the page that loads next shows again and says; nothing of it for another person. */
  function leaveNote() {
    if (block() && loadedPerson && String(status().person?.githubId ?? '') !== loadedPerson) return;
    const entered = startFields()
      .filter(field => field.value?.trim())
      .map(field => [field.id, field.value]);
    keep(
      NOTE,
      JSON.stringify({
        typed: Object.fromEntries([...typed, ...entered]),
        changed: !unread && (active()?.id ?? null) !== loaded,
      }),
    );
  }

  /** Takes what the page before this one left, and says why this one has loaded. */
  function takeNote() {
    let note;
    try {
      note = JSON.parse(take(NOTE));
    } catch {
      return;
    }
    typed = new Map(Object.entries(note.typed));
    if (note.changed)
      changed = `${openNow(active())}, so this page has loaded again.${typed.size ? ' What you had typed is still here.' : ''}`;
  }

  /** Writes the text the page before this one left into its fields: some forms are built later. */
  function writeBack() {
    if (!typed.size) return;
    for (const field of startFields()) {
      const value = typed.get(field.id);
      // Once for each field: writing it tells the shell, which renders this again.
      if (!typed.delete(field.id) || field.value) continue;
      field.value = value;
      field.dispatchEvent(new Event('input', { bubbles: true }));
    }
  }

  /**
   * Run pipeline was refused, because this page does not name the organization that is open: the
   * status says which one is.
   */
  async function followRefusal() {
    if (!library || reloading) return;
    refused = true;
    await library.api('/api/shared-library').catch(() => null);
    if (!held) refused = false;
  }

  /** The shell's state: the end of a review is what a held reload waits for. */
  function followReview(event) {
    const running = event.detail?.running === true;
    // Another organization may open while it runs; its results go where they went at the start.
    if (running !== reviewing) runningLine = running ? resultsLine() : '';
    if (running) refused = false;
    reviewing = running;
    if (held) renderNotices();
    else renderLines();
    if (reviewing || refused || !held) return;
    held = false;
    reload();
  }

  /**
   * The one rule for a reload nobody asked for: the status names another open organization (or
   * none), another role in it, or another person, than this page was loaded with. The page then loads with those, so it
   * never repeats for the same difference. Signed out in another window is none; while a sign-in is
   * in progress nothing is decided.
   */
  function followStatus() {
    if (busy || reloading || held) return;
    const signedOut = ['signed_out', 'not_member'].includes(status()?.state);
    if (!block() && !signedOut) return;
    // The desktop's login page covers this page as it is, with what runs and is typed in it, until
    // somebody signs in (shared-library.js).
    if (signedOut && window.threatlintDesktop) return;
    const person = block() ? String(status().person?.githubId ?? '') : '';
    const same =
      (active()?.id ?? null) === loaded &&
      text(active()?.role) === loadedRole &&
      (!person || !loadedPerson || person === loadedPerson);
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
        el(
          'span',
          'organization-menu-note',
          !accepted ? 'Invitation' : entry.paused === true ? 'Paused' : roleOf(entry),
        ),
      );
      if (accepted) item.setAttribute('aria-checked', String(entry.id === open?.id));
      items.push(item);
    }
    if (items.length) items.push(separator());
    if (value.canCreate === true)
      items.push(menuItem('Create organization…', () => showPart('create')));
    items.push(menuItem('Check for invitations…', checkFromMenu));
    if (waitingReports().total) items.push(menuItem(`${waitingReports().title}…`, showWaiting));
    if (open) items.push(menuItem(WITHOUT, workWithout));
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
    if (entries().length || paused().length) return 'choose';
    return block()?.canCreate === true ? 'create' : '';
  }

  /**
   * Shows one part of the dialog (none: only its title and message, or the error), and opens it. The
   * title takes the focus: never a button that joins, nor the name field unless the person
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
    // What a screen reader says after the title.
    const about =
      part === 'invitation' ? 'organization-invitation-text' : error ? 'organization-error' : '';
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
    const github = ['choose', 'create'].includes(part) ? githubLines() : '';
    $('organization-github').hidden = !github;
    write('organization-github-text', github);
    const open = active(value);
    // "Not now" is an answer (no organization, reports stay here). With one open, or with nothing to
    // answer, the button only closes the dialog.
    const answered = open || (value.notNow === true && part !== 'invitation');
    $('organization-not-now').textContent = part && !answered ? 'Not now' : 'Close';
    if (part === 'invitation') renderInvitation();
    else if (part === 'choose') renderChoose(value, open);
    else if (part === 'create') setTitle('Create your organization');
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
    const list = entries(value);
    setTitle(list.length ? 'Choose your organization' : 'No organization can be opened now');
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
          ? `${roleOf(entry)}${entry.id === open?.id ? ' · open now' : ''}${entry.paused === true ? ' · paused' : ''}`
          : 'Invitation';
        choice.append(
          el('span', 'organization-choice-name', nameOf(entry)),
          el('span', 'organization-choice-note', note),
        );
        return choice;
      }),
    );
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
      (part === 'choose' && !entries().length && !paused().length) ||
      (part === 'create' && block().canCreate !== true);
    if (!gone) {
      renderPart();
      return;
    }
    const next = active() ? '' : nextPart();
    if (next) showPart(next, { keep: true, byItself: true });
    else library.closeDialog(dialog());
  }

  /**
   * Opens the dialog by itself, once on this page, on the screen the status names. Never over
   * another dialog.
   */
  function openItself() {
    const value = block();
    if (!value || busy || reloading || held || openedItself || !signedInHere) return;
    if (!PARTS.includes(value.screen) || document.querySelector('dialog[open]')) return;
    openedItself = true;
    showPart(value.screen, { byItself: true });
  }
  const windowStore = () => window.ThreatlintProfile?.sessionStorage || window.sessionStorage;
  /** Leaves value for the page that loads next; without a window store that page says less. */
  function keep(key, value) {
    try {
      windowStore().setItem(key, value);
    } catch {
      // Nothing depends on it.
    }
  }
  /** What the page before this one left, once, or ''. */
  function take(key) {
    try {
      const value = windowStore().getItem(key) || '';
      windowStore().removeItem(key);
      return value;
    } catch {
      return '';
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
      ? `You no longer have access to ${nameOf(gone)}. What you made for it stays there.${next ? '' : ` To get access again, ask an administrator of ${nameOf(gone)}.`}`
      : '';
    // Written after it shows, so a screen reader hears it.
    $('organization-lost').hidden = !gone;
    write('organization-lost-text', lost);
    $('organization-lost-choose').hidden = !next;
    $('organization-lost-not-now').textContent = next ? 'Not now' : 'Close';
    $('organization-lost-choose').textContent =
      next === 'create' ? 'Create an organization' : 'Choose another organization';

    // The server's own sentence, which every start control shows too.
    const stopped = open?.paused === true ? text(value.startRefused) : '';
    $('organization-paused').hidden = !stopped;
    write('organization-paused-text', stopped);
    // Its model could not be read meanwhile (model-settings.js).
    const resumed = Boolean(pausedId) && open?.id === pausedId && open.paused !== true;
    pausedId = open?.paused === true ? open.id : '';
    if (resumed) document.dispatchEvent(new CustomEvent('threatlint:organization-model'));

    $('organization-held').hidden = !held;
    write('organization-held-text', held ? heldLine(open) : '');
    $('organization-held-load').textContent = refused
      ? 'Load the page again'
      : 'Stop the review and load now';

    // The notice of lost access says more than that nothing is open now.
    const news = joined && open?.id === joined ? startLine() : gone ? '' : changed;
    $('organization-joined').hidden = !news;
    write('organization-joined-text', news);
    $('organization-joined-without').hidden = !open;

    const waiting = waitingReports();
    $('shared-library-organization').hidden = !value;
    write('shared-library-lost', lost);
    $('shared-library-waiting').hidden = !waiting.total;
    write('shared-library-waiting', waiting.lines.join(' '));
    $('shared-library-organization-actions').hidden = !value || Boolean(open) || !next;
    $('shared-library-choose-organization').textContent =
      next === 'create' ? 'Create an organization…' : 'Choose an organization…';
    renderLines();
  }

  /** Says at every start control where the results go, and in the running view where they will. */
  function renderLines() {
    const line = startLine();
    for (const place of document.querySelectorAll('[data-organization-results]'))
      renderLine(place, line);
    writeBack();
    // No way out here: closing the organization changes nothing for work that runs.
    $('organization-running').hidden = !runningLine;
    write('organization-running', runningLine);
  }

  /** A start control's line, with the way out of the organization. */
  function renderLine(place, line) {
    place.hidden = !line;
    if (place.dataset.line === line) return;
    place.dataset.line = line;
    const without = button(WITHOUT, 'text-button', workWithout);
    without.disabled = busy;
    place.replaceChildren(...(line ? [line, ' ', without] : []));
  }

  function showWaiting() {
    showPart('', { title: waitingReports().title });
    say(waitingReports().lines.join(' '));
  }

  /** "Beta is open now", without its full stop. */
  function openNow(open) {
    if (!block()) return 'You are signed out now';
    return open ? `${nameOf(open)} is open now` : 'No organization is open now';
  }

  /** Why the page will load again, while it waits for the review, or for the person. */
  function heldLine(open) {
    const now = block() && (open?.id ?? null) === loaded ? '' : `${openNow(open)}. `;
    if (refused)
      return `${now}Nothing was started. What you typed stays when the page loads again.`;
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
      ...[
        'organization-paused-again',
        'organization-joined-without',
        'shared-library-choose-organization',
      ].map($),
      ...document.querySelectorAll('.results-line button'),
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
        reload({ asked: true });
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
      keep(JOINED, entry.id);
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
        `Leave ${nameOf(entry)}? Everything made for it stays there, and you can no longer see or delete it. Reports that still wait on this computer are not delivered.${entry.lasting === false ? ' You joined through GitHub, and you do not get in that way again: someone there has to add you.' : ''}`,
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

  /** The same from the page itself, where the person may have entered something: it asks first. */
  function workWithout() {
    if (
      !busy &&
      window.confirm(`${WITHOUT}? The page loads again, and what you entered in it is lost.`)
    )
      void notNow();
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
        if (window.threatlintDesktop) {
          // Its login page shows then, over this page, and says so.
          await library.signOut();
          return false;
        }
        await library.api('/api/shared-library/sign-out', {});
        return true;
      },
      { title: 'You are still signed in' },
    );
  }

  /**
   * Asks for invitations again and shows one, else says that there is none, but only when the
   * project was asked now: for a click the local server asks it at most every 15 seconds, whichever
   * window the clicks came from. An invitation by username is found only by a new GitHub sign-in,
   * which also asks now, so that is offered. GitHub is asked before the project, so an organization
   * may be there, or confirmed, without an invitation: then the list shows.
   */
  function check(doing = 'Checking for invitations…') {
    const clicked = Date.now();
    const usable = () =>
      entries()
        .filter(entry => entry.accepted === true && entry.paused !== true)
        .map(entry => entry.id);
    const before = usable();
    return step(doing, async () => {
      await send('refresh', { now: true });
      const found = invitations().toSorted((a, b) =>
        text(b.addedAt).localeCompare(text(a.addedAt)),
      )[0];
      if (found) {
        invited = found.id;
        part = 'invitation';
      } else if (usable().some(id => !before.includes(id))) part = 'choose';
      else if (block()?.state === 'offline') say(UNREACHABLE);
      else if (block()?.syncedAt >= clicked && githubLine())
        // The list and the form say it beside the button already.
        say(part ? GITHUB_STILL : githubLines());
      else if (block()?.syncedAt >= clicked) say((!part && githubLines()) || NOTHING_NEW, true);
      else say(notAsked(block()?.syncedAt), true);
      return false;
    });
  }
  function notAsked(at) {
    const last = new Date(at).toLocaleTimeString(undefined, { hour: 'numeric', minute: '2-digit' });
    return `Your invitations were last read at ${last}, and they are read at most every 15 seconds. Try again in a moment, or sign in with GitHub again to check now.`;
  }
  function checkFromMenu() {
    showPart('', { title: 'Check for invitations' });
    return check();
  }

  /** Try again beside the notice that the open organization is paused. */
  async function askAgain() {
    const clicked = Date.now();
    await step(
      'Asking GitHub…',
      async () => {
        await send('refresh', { now: true });
        if (block()?.state === 'offline') toast(UNREACHABLE);
        else if (active()?.paused === true)
          toast(
            block().syncedAt >= clicked
              ? GITHUB_STILL
              : 'GitHub was asked a moment ago. Try again in 15 seconds.',
          );
        return false;
      },
      { title: 'GitHub was not asked' },
    );
    // The notice went with its button.
    if ($('organization-paused').hidden && !dialog().open) $('main')?.focus();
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

  /**
   * Reads the status of the local server, which asks the project nothing: another window may have
   * opened another organization, or the project may have said by now that it has them.
   */
  async function readStatus() {
    if (busy || reloading || refreshing || !(block() || isUnknown())) return;
    await library.api('/api/shared-library').catch(() => null);
  }

  /**
   * Every minute, only while the page is visible: confirms the membership of the open organization,
   * or, with none open, reads whether another window opened one.
   */
  function scheduleCheck() {
    if (document.hidden || !(block() || isUnknown()) || reloading) {
      clearTimeout(checkTimer);
      checkTimer = undefined;
      return;
    }
    checkTimer ??= setTimeout(async () => {
      checkTimer = undefined;
      if (!document.hidden) await (active() ? refresh({ check: true }) : readStatus());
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
    $('organization-github-again').addEventListener('click', () => void check('Asking GitHub…'));
    $('organization-paused-again').addEventListener('click', () => void askAgain());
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
      reviewing = false;
      refused = false;
      reload();
    });
    $('organization-lost-choose').addEventListener('click', () => showPart(nextPart()));
    $('organization-lost-not-now').addEventListener('click', () => void notNow());
    $('organization-joined-without').addEventListener('click', workWithout);
    $('organization-joined-close').addEventListener('click', () => {
      joined = changed = '';
      renderNotices();
      $('main')?.focus();
    });
    $('shared-library-choose-organization').addEventListener('click', () => showPart(nextPart()));
    window.addEventListener('focus', () => {
      void (block() && isStale() ? refresh({}) : readStatus());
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
    loadedRole = text(window.ThreatlintProfile?.organization?.role);
    loadedPerson = text(window.ThreatlintProfile?.person?.githubId);
    if (!unread) forgetTry();
    joined = take(JOINED);
    takeNote();
    signedInHere = status()?.state === 'signed_in';
    wire();
    library.onStatus(update);
    update();
    // Nothing to show yet, or an old answer: the local server asks the project when it is time.
    const value = block();
    if (value && (value.state !== 'ready' || isStale() || !active(value))) void refresh({});
  }
  document.addEventListener('threatlint:context', followReview);
  document.addEventListener('threatlint:start-refused', () => void followRefusal());
  document.addEventListener('threatlint:shared-library-ready', start);
  start();
})();
