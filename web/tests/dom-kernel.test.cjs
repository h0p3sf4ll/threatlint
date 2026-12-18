'use strict';

const assert = require('node:assert/strict');
const { spawnSync } = require('node:child_process');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { describe, it } = require('node:test');
const vm = require('node:vm');
const {
  DetailEvent,
  FakeElement,
  FakeText,
  HTML_GUARD,
  PUBLIC_DIR,
  createDocument,
  createStorage,
  descendants,
  idsFromHtml,
  idsFromIndexHtml,
  loadPublicScript,
  loadWithKernel,
  plain,
  publicSource,
  replaceOnce,
  response,
  settle,
} = require('./helpers/dom.cjs');

const HELPER = path.join(__dirname, 'helpers', 'dom.cjs');
const GUARD = new RegExp(HTML_GUARD);

function element(tag, properties = {}, ...children) {
  const node = Object.assign(new FakeElement(tag), properties);
  node.append(...children);
  return node;
}

describe('Feature: fake elements hold text the way a page does', () => {
  it(
    'Scenario: Given nested elements and text, when textContent is read, ' +
      'then it joins them in order',
    () => {
      const title = element('strong', {}, 'SQL injection');
      const file = element('code', {}, 'orders.js');
      const row = element('li', {}, 'Finding ', title, ' in ', file);
      assert.equal(row.textContent, 'Finding SQL injection in orders.js');
      assert.equal(row.ownText, 'Finding  in ');
      assert.equal(row.children.length, 2, 'text is not an element');
      assert.equal(row.childNodes.length, 4);
    },
  );

  it(
    'Scenario: Given an element with children, when textContent is set, ' +
      'then inert text replaces them',
    () => {
      const cell = element('td', {}, element('b', {}, 'old'));
      cell.textContent = '<img src=x onerror=alert(1)>';
      assert.equal(cell.textContent, '<img src=x onerror=alert(1)>');
      assert.equal(cell.children.length, 0, 'markup in text never becomes an element');
      cell.textContent = null;
      assert.equal(cell.textContent, '');
      assert.equal(cell.childNodes.length, 0);
    },
  );

  it(
    'Scenario: Given a value that is not a node, when it is appended, ' + 'then it shows as text',
    () => {
      const line = element('p');
      line.append('count: ', 3, undefined);
      // A browser renders the forgotten value too; swallowing it here would hide the bug.
      assert.equal(line.textContent, 'count: 3undefined');
    },
  );
});

describe('Feature: untrusted HTML cannot be rendered by default', () => {
  // The broken renderer every guarded test is protected from: provider text straight into markup.
  const renderUnsafely = 'target.innerHTML = "<li>" + title + "</li>";';
  const renderSafely = 'target.textContent = title;';
  const hostile = '<img src=x onerror=alert(1)>';

  it(
    'Scenario: Given a script that writes innerHTML, when it runs on a fake element, ' +
      'then it throws',
    () => {
      const target = Object.assign(new FakeElement('ul'), { id: 'findings' });
      const render = () => vm.runInNewContext(renderUnsafely, { target, title: hostile });
      assert.throws(render, error => {
        assert.match(error.message, GUARD);
        assert.match(error.message, /innerHTML was written on <ul id="findings">/);
        return true;
      });
      assert.equal(target.textContent, '');
      assert.equal(target.innerHTML, '');
      vm.runInNewContext(renderSafely, { target, title: hostile });
      assert.equal(target.textContent, hostile, 'the safe renderer passes the same guard');
    },
  );

  it(
    'Scenario: Given the other HTML sinks, when a script uses them, ' +
      'then they are refused as well',
    () => {
      const target = new FakeElement('div');
      const created = createDocument().createElement('div');
      assert.throws(() => target.insertAdjacentHTML('beforeend', hostile), GUARD);
      assert.throws(() => {
        target.outerHTML = hostile;
      }, GUARD);
      assert.throws(() => {
        created.innerHTML = hostile;
      }, GUARD);
    },
  );

  it(
    'Scenario: Given an explicit opt-out, when sanitised markup is written, ' +
      'then it is kept to inspect',
    () => {
      const single = new FakeElement('div', { allowInnerHTML: true });
      single.append(element('p', {}, 'stale'));
      single.innerHTML = '<p>sanitised</p>';
      assert.equal(single.innerHTML, '<p>sanitised</p>');
      assert.equal(single.children.length, 0, 'earlier content is gone');
      const page = createDocument({ allowInnerHTML: true });
      const created = page.createElement('article');
      created.innerHTML = '<h1>report</h1>';
      assert.equal(created.innerHTML, '<h1>report</h1>');
      const other = new FakeElement('div');
      assert.throws(
        () => {
          other.innerHTML = '';
        },
        GUARD,
        'opting out never leaks',
      );
    },
  );
});

describe('Feature: fake elements keep a real tree', () => {
  it('Scenario: Given a child of one parent, when it is appended elsewhere, then it moves', () => {
    const first = element('ul');
    const second = element('ul');
    const item = element('li');
    first.append(item);
    second.append(item);
    assert.equal(first.children.length, 0, 'the item is not duplicated');
    assert.equal(item.parentNode, second);
    assert.equal(second.contains(item), true);
    assert.equal(first.contains(item), false);
  });

  it(
    'Scenario: Given siblings, when they are inserted, replaced and removed, ' +
      'then order follows the DOM',
    () => {
      const list = element('ol');
      const [a, b, c, d] = ['a', 'b', 'c', 'd'].map(id => element('li', { id }));
      const ids = () => list.children.map(item => item.id);
      list.append(b);
      list.prepend(a);
      b.after(d);
      d.before(c);
      assert.deepEqual(ids(), ['a', 'b', 'c', 'd']);
      assert.equal(list.firstElementChild, a);
      assert.equal(list.lastElementChild, d);
      assert.equal(list.childElementCount, 4);
      assert.equal(b.nextElementSibling, c);
      assert.equal(b.previousElementSibling, a);
      assert.equal(a.previousElementSibling, null);
      c.replaceWith(element('li', { id: 'e' }));
      b.remove();
      list.insertBefore(c, a);
      assert.deepEqual(ids(), ['c', 'a', 'e', 'd']);
      assert.equal(b.parentNode, null);
      list.replaceChildren(d);
      assert.deepEqual(ids(), ['d']);
      assert.equal(a.parentNode, null);
      assert.equal(new FakeElement('ol').firstElementChild, null);
    },
  );

  function letters(names = ['a', 'b', 'c', 'd']) {
    const list = element('ol');
    const items = Object.fromEntries(names.map(id => [id, element('li', { id })]));
    list.append(...Object.values(items));
    return { ...items, list, order: () => list.children.map(item => item.id).join('') };
  }

  it(
    'Scenario: Given an earlier sibling, when it is moved with before() or after(), ' +
      'then it lands beside the anchor',
    () => {
      // The index must be taken after the moved node has left: taken before, it is one too high.
      const first = letters(['a', 'b', 'c']);
      first.c.before(first.a);
      assert.equal(first.order(), 'bac');
      const second = letters(['a', 'b', 'c']);
      second.b.after(second.a);
      assert.equal(second.order(), 'bac');
      const third = letters();
      third.d.before(third.a, 'text', third.b);
      assert.equal(third.order(), 'cabd');
      assert.equal(third.list.textContent, 'text');
      assert.equal(third.list.childNodes.indexOf(third.d), 4, 'the text sits between a and b');
      const fourth = letters();
      fourth.c.after(fourth.b, fourth.a);
      assert.equal(fourth.order(), 'cbad');
    },
  );

  it(
    'Scenario: Given a later sibling, when it is moved with before() or after(), ' +
      'then it lands beside the anchor',
    () => {
      const first = letters();
      first.a.before(first.d);
      assert.equal(first.order(), 'dabc');
      const second = letters();
      second.a.after(second.d);
      assert.equal(second.order(), 'adbc');
      const third = letters();
      third.b.after(third.c);
      assert.equal(third.order(), 'abcd', 'already in place');
      const orphan = element('li');
      orphan.before(third.a);
      orphan.after(third.b);
      assert.equal(third.order(), 'abcd', 'an anchor without a parent moves nothing');
    },
  );

  it(
    'Scenario: Given a node that is its own anchor, when it is inserted, ' +
      'then it stays where it is',
    () => {
      const { list, a, b, c, d, order } = letters();
      b.before(b);
      b.after(b);
      assert.equal(order(), 'abcd');
      // The neighbours being moved cannot be the anchor either, so the next free sibling is.
      b.before(a, b);
      assert.equal(order(), 'abcd');
      c.after(d, c);
      assert.equal(order(), 'abdc');
      list.insertBefore(a, a);
      assert.equal(order(), 'abdc');
      b.replaceWith(b);
      assert.equal(order(), 'abdc');
      b.replaceWith(c, a);
      assert.equal(order(), 'cad', 'both replacements moved to where b was');
      assert.equal(b.parentNode, null);
      list.append(c);
      assert.equal(order(), 'adc', 'appending a child moves it to the end');
      list.prepend(c, a);
      assert.equal(order(), 'cad');
    },
  );

  it('Scenario: Given a subtree, when it is cloned deeply, then the copy is independent', () => {
    const input = element('input', { name: 'scm', value: 'ado' });
    const form = element('form', { className: 'filters' }, input, 'hint');
    form.setAttribute('data-kind', 'avit');
    const copy = form.cloneNode(true);
    copy.children[0].value = 'github';
    copy.classList.add('copy');
    assert.equal(input.value, 'ado');
    assert.equal(form.className, 'filters');
    assert.equal(copy.children[0].name, 'scm');
    assert.equal(copy.dataset.kind, 'avit');
    assert.equal(copy.textContent, 'hint');
    assert.equal(form.cloneNode().childNodes.length, 0, 'a shallow clone has no children');
  });
});

describe('Feature: fake elements keep classes, attributes and form state', () => {
  it(
    'Scenario: Given a class list, when classes are added, toggled and removed, ' +
      'then className follows',
    () => {
      const card = element('div', { className: 'card  queued' });
      card.classList.add('active', 'card');
      assert.equal(card.className, 'card queued active', 'a class is listed once');
      assert.equal(card.classList.toggle('queued'), false);
      assert.equal(card.classList.toggle('done', true), true);
      assert.equal(card.classList.toggle('done', true), true, 'forcing on twice keeps it on');
      assert.equal(card.classList.toggle('active', false), false);
      assert.equal(card.classList.contains('done'), true);
      assert.equal(card.classList.contains('active'), false);
      assert.equal(card.classList.contains('car'), false, 'a prefix is not a class');
      card.classList.remove('card', 'missing');
      assert.deepEqual([...card.classList], ['done']);
      assert.equal(card.classList.length, 1);
      card.className = '';
      assert.equal(card.classList.contains('done'), false);
    },
  );

  it(
    'Scenario: Given attributes, when they are set and removed, ' +
      'then properties and lookups agree',
    () => {
      const button = element('button');
      button.setAttribute('data-finding-id', 'fi_1');
      button.setAttribute('aria-label', 'Close finding');
      button.setAttribute('type', 'submit');
      button.setAttribute('class', 'primary');
      button.setAttribute('disabled', '');
      assert.equal(button.dataset.findingId, 'fi_1');
      assert.equal(button.getAttribute('data-finding-id'), 'fi_1');
      assert.equal(button.getAttribute('aria-label'), 'Close finding');
      assert.equal(button.type, 'submit');
      assert.equal(button.classList.contains('primary'), true);
      assert.equal(button.disabled, true);
      assert.equal(button.hasAttribute('disabled'), true);
      button.id = 'close';
      button.title = 42;
      assert.equal(button.getAttribute('id'), 'close');
      assert.equal(button.title, '42');
      button.removeAttribute('disabled');
      button.removeAttribute('aria-label');
      button.removeAttribute('data-finding-id');
      assert.equal(button.disabled, false);
      assert.equal(button.getAttribute('aria-label'), null);
      assert.equal(Object.hasOwn(button.dataset, 'findingId'), false);
      assert.equal(button.toggleAttribute('hidden'), true);
      assert.equal(button.hidden, true);
      const link = new FakeElement('a');
      assert.equal(link.href, '', 'an unset reflected attribute reads as empty text');
      assert.equal(link.getAttribute('href'), null);
    },
  );

  it(
    'Scenario: Given form controls, when a script assigns loose values, ' + 'then they are coerced',
    () => {
      const input = element('input');
      assert.equal(input.value, '');
      input.value = 4;
      input.disabled = 'yes';
      input.hidden = 0;
      input.checked = 1;
      assert.equal(input.value, '4');
      assert.equal(input.disabled, true);
      assert.equal(input.hidden, false);
      assert.equal(input.checked, true);
      input.value = null;
      assert.equal(input.value, '');
      const select = element('select');
      select.append(element('option', { value: 'main' }), element('option', {}, 'release'));
      assert.equal(select.value, 'main', 'a select shows its first option until told otherwise');
      assert.equal(select.children[1].value, 'release', 'an option without a value uses its text');
      select.value = 'release';
      select.append(element('option', { value: 'dev' }));
      assert.equal(select.value, 'release');
    },
  );

  it(
    'Scenario: Given a dialog, when it is opened and closed, ' +
      'then open tells untouched from closed',
    () => {
      const dialog = element('dialog');
      assert.equal(dialog.open, undefined);
      dialog.showModal();
      assert.equal(dialog.open, true);
      assert.equal(dialog.matches('dialog[open]'), true);
      dialog.close();
      assert.equal(dialog.open, false);
      assert.equal(dialog.matches('dialog[open]'), false);
    },
  );

  it(
    'Scenario: Given focus and scroll calls, when a script makes them, ' + 'then a trace is left',
    () => {
      const page = createDocument();
      const field = page.createElement('input');
      field.focus();
      field.scrollIntoView();
      assert.equal(page.activeElement, field);
      assert.equal(field.scrolled, true);
      field.blur();
      assert.equal(page.activeElement, null);
      assert.equal(field.reportValidity(), true);
    },
  );
});

describe('Feature: fake elements answer selector queries', () => {
  function page() {
    const submit = element('button', { id: 'save', type: 'submit', className: 'primary wide' });
    const cancel = element('button', { type: 'button', disabled: true });
    const radio = { type: 'radio', name: 'provider' };
    const openai = element('input', { ...radio, value: 'openai' });
    const codex = element('input', { ...radio, value: 'codex', checked: true });
    const label = element('label', {}, 'Provider ', openai, codex);
    const form = element('form', { className: 'settings' }, label, submit, cancel);
    const link = element('a', { href: '#models' }, 'Models');
    link.setAttribute('data-settings-category', 'model access');
    const nav = element('nav', { className: 'settings-nav' }, link);
    const section = element('section', { className: 'settings-sections' }, form);
    const root = element('main', {}, nav, section);
    const all = selector => [...root.querySelectorAll(selector)];
    return { root, all, form, label, submit, cancel, openai, codex, link };
  }

  it(
    'Scenario: Given a tree, when queried by tag, class, id and attribute, ' +
      'then matches come in order',
    () => {
      const p = page();
      assert.deepEqual(p.all('button'), [p.submit, p.cancel]);
      assert.deepEqual(p.all('BUTTON.primary.wide'), [p.submit]);
      assert.equal(p.root.querySelector('#save'), p.submit);
      assert.deepEqual(p.all('[type="submit"]'), [p.submit]);
      assert.deepEqual(p.all('button[type=submit]'), [p.submit]);
      assert.deepEqual(p.all('input[name=provider][value="codex"]'), [p.codex]);
      assert.deepEqual(p.all('[data-settings-category]'), [p.link]);
      assert.deepEqual(p.all('[data-settings-category="model access"]'), [p.link]);
      assert.equal(p.all('*').length, 9);
      assert.deepEqual(p.all('textarea'), []);
      assert.equal(p.root.querySelector('.missing'), null);
      assert.deepEqual(p.all('main'), [], 'the root itself is not its own descendant');
    },
  );

  it(
    'Scenario: Given combinators, lists and states, when queried, ' + 'then each narrows the match',
    () => {
      const p = page();
      assert.deepEqual(p.all('.settings-sections > form'), [p.form]);
      assert.deepEqual(p.all('main > form'), [], 'a grandchild is not a child');
      assert.deepEqual(p.all('.settings-sections input'), [p.openai, p.codex]);
      assert.deepEqual(p.all('.settings-nav [data-settings-category]'), [p.link]);
      assert.deepEqual(p.all('nav input'), []);
      assert.deepEqual(p.all('a, button'), [p.link, p.submit, p.cancel]);
      assert.deepEqual(p.all('input:checked'), [p.codex]);
      assert.deepEqual(p.all('input[name=provider]:checked'), [p.codex]);
      assert.deepEqual(p.all('button:disabled'), [p.cancel]);
      assert.deepEqual(p.all('button:enabled'), [p.submit]);
      assert.equal(p.codex.closest('label'), p.label);
      assert.equal(p.codex.closest('form.settings'), p.form);
      assert.equal(p.codex.closest('dialog'), null);
      assert.equal(p.codex.matches('label > input'), true);
      assert.equal(p.codex.matches('nav input, form input'), true);
      assert.equal(p.submit.matches('.primary.narrow'), false);
    },
  );

  it('Scenario: Given a selector the fake cannot evaluate, when it is used, then it throws', () => {
    // Matching nothing instead would let a test pass for the wrong reason.
    const { all } = page();
    const beyond = [
      'button:not(.primary)',
      'a::before',
      'label + button',
      'input[name^=pro]',
      'form >',
      '> form',
      'a,,b',
      '',
      '[type="submit"',
    ];
    for (const selector of beyond) {
      assert.throws(() => all(selector), /Unsupported selector/, selector);
    }
  });

  it(
    'Scenario: Given a subtree, when descendants are listed, ' +
      'then each element is visited once',
    () => {
      const p = page();
      assert.equal(descendants(p.root).length, 9);
      assert.deepEqual(
        descendants(p.root, item => item.type === 'radio'),
        [p.openai, p.codex],
      );
    },
  );

  // A browser's querySelectorAll gives a static NodeList, which has no find, map or filter: a
  // script that calls one throws there, so it must throw here too.
  for (const [where, root] of [
    ['an element', p => p.root],
    ['the document', () => createDocument({ ids: ['avit-1'] })],
  ]) {
    it(
      `Scenario: Given ${where}, when it is queried for every match, then the result is a ` +
        'NodeList that is indexed and iterable but has no array methods',
      () => {
        const p = page();
        const list = root(p).querySelectorAll('*');
        const items = [...list];
        assert.ok(items.length > 0);
        assert.equal(list.length, items.length);
        assert.equal(list[0], items[0]);
        assert.equal(list.item(0), items[0]);
        assert.equal(list.item(items.length), null);
        const visited = [];
        list.forEach(node => visited.push(node));
        assert.deepEqual(visited, items);
        assert.deepEqual([...list.values()], items);
        assert.equal(Array.isArray(list), false);
        for (const method of ['find', 'map', 'filter', 'some', 'every', 'at', 'includes'])
          assert.equal(list[method], undefined, method);
      },
    );
  }
});

describe('Feature: fake elements deliver events', () => {
  it(
    'Scenario: Given listeners, when events are dispatched, ' + 'then detail and cancellation work',
    () => {
      const form = element('form');
      const seen = [];
      const record = event => seen.push(`${event.type}:${event.detail?.id ?? ''}`);
      form.addEventListener('threatlint:context', record);
      form.addEventListener('submit', event => event.preventDefault());
      form.dispatchEvent(new DetailEvent('threatlint:context', { detail: { id: 'session-1' } }));
      assert.deepEqual(seen, ['threatlint:context:session-1']);
      const cancelable = new Event('submit', { cancelable: true });
      assert.equal(form.dispatchEvent(cancelable), false, 'the default was prevented');
      assert.equal(
        form.dispatchEvent(new Event('submit')),
        true,
        'not cancelable, so not cancelled',
      );
      form.removeEventListener('threatlint:context', record);
      form.dispatchEvent(new DetailEvent('threatlint:context'));
      assert.equal(seen.length, 1);
      assert.equal(new DetailEvent('x', { cancelable: true }).cancelable, true);
      assert.equal(new DetailEvent('x', null).detail, undefined);
    },
  );

  it(
    'Scenario: Given a disabled button, when it is clicked, ' +
      'then nothing fires until it is enabled',
    () => {
      const button = element('button', { disabled: true });
      let clicks = 0;
      button.addEventListener('click', () => clicks++);
      button.click();
      assert.equal(clicks, 0);
      button.disabled = false;
      button.click();
      assert.equal(clicks, 1);
    },
  );

  it(
    'Scenario: Given the browser focus rules, when a disabled control is focused or the focused ' +
      'one is disabled, then it takes no focus and the focus drops to the body',
    () => {
      const page = createDocument({ ids: ['sign-out'], focusRules: true });
      const button = page.getElementById('sign-out');
      button.focus();
      assert.equal(page.activeElement, button);
      button.disabled = true;
      assert.equal(page.activeElement, page.body, 'disabling the focused control drops it');
      assert.equal(button.focused, false);
      button.focus();
      assert.equal(page.activeElement, page.body, 'a disabled control takes no focus');
      button.disabled = false;
      button.focus();
      assert.equal(page.activeElement, button);
    },
  );

  it(
    'Scenario: Given no focus rules (the default), when a disabled control is focused, then the ' +
      'call is traced as made',
    () => {
      const page = createDocument({ ids: ['sign-out'] });
      const button = page.getElementById('sign-out');
      button.focus();
      button.disabled = true;
      assert.equal(page.activeElement, button);
      page.activeElement = null;
      button.focus();
      assert.equal(page.activeElement, button);
    },
  );

  function nested() {
    const page = createDocument({ ids: [{ id: 'findings', tag: 'ul' }] });
    const list = page.getElementById('findings');
    const row = page.createElement('li');
    const button = page.createElement('button');
    row.dataset.id = 'fi_1';
    row.append(button);
    list.append(row);
    const heard = [];
    const listen = (receiver, name) =>
      receiver.addEventListener('click', event => {
        // Recorded, not asserted here: an error thrown inside a listener surfaces outside the test.
        const exact = event.target === button && event.currentTarget === receiver;
        heard.push(exact ? name : `${name}, with the wrong target`);
      });
    listen(button, 'button');
    listen(row, 'row');
    listen(list, 'list');
    listen(page, 'document');
    return { page, list, row, button, heard };
  }

  it(
    'Scenario: Given listeners up the tree, when a child is clicked, ' +
      'then each ancestor and the document hear it in order',
    () => {
      const { button, heard } = nested();
      button.click();
      assert.deepEqual(heard, ['button', 'row', 'list', 'document']);
    },
  );

  it(
    'Scenario: Given several listeners on one element, when an event is dispatched, ' +
      'then each sees where it is listening',
    () => {
      // Node's own EventTarget tells every listener after the first that currentTarget is null.
      const page = createDocument();
      const seen = [];
      for (const receiver of [page.createElement('button'), page]) {
        const record = event => seen.push(event.currentTarget === receiver);
        receiver.addEventListener('change', record);
        receiver.addEventListener('change', event => record(event));
        const change = new Event('change');
        receiver.dispatchEvent(change);
        assert.equal(change.currentTarget, null, 'nothing is listening once the dispatch is over');
        assert.equal(change.target, receiver);
      }
      assert.deepEqual(seen, [true, true, true, true]);
    },
  );

  it(
    'Scenario: Given an event that does not bubble, when it is dispatched, ' +
      'then only its own element hears it',
    () => {
      const { button, row, heard } = nested();
      button.dispatchEvent(new Event('click'));
      assert.deepEqual(heard, ['button']);
      row.dispatchEvent(new Event('click', { bubbles: true }));
      const elsewhere = ['row', 'list', 'document'].map(name => `${name}, with the wrong target`);
      assert.deepEqual(heard, ['button', ...elsewhere], 'the target is where the event started');
    },
  );

  it(
    'Scenario: Given a handler that stops propagation, when the event bubbles, ' +
      'then later ancestors do not hear it',
    () => {
      const { button, row, heard } = nested();
      row.addEventListener('click', event => event.stopPropagation());
      row.addEventListener('click', () => heard.push('row again'));
      button.click();
      assert.deepEqual(heard, ['button', 'row', 'row again']);
    },
  );

  it(
    'Scenario: Given a handler up the tree that prevents the default, when the event bubbles, ' +
      'then dispatchEvent reports it',
    () => {
      const { page, list, button } = nested();
      list.addEventListener('click', event => event.preventDefault());
      const click = new Event('click', { bubbles: true, cancelable: true });
      assert.equal(button.dispatchEvent(click), false);
      assert.equal(click.target, button, 'the target outlives the dispatch');
      page.dispatchEvent(click);
      assert.equal(click.target, page, 'a reused event names its new target');
    },
  );

  it(
    'Scenario: Given a handler that re-renders the list, when the click bubbles, ' +
      'then the delegated listener still hears it',
    () => {
      // The route is fixed when the event starts, so removing the clicked row does not cut it.
      const { list, row, button, heard } = nested();
      button.addEventListener('click', () => list.replaceChildren());
      button.click();
      assert.equal(row.parentNode, null);
      assert.deepEqual(heard, ['button', 'row', 'list', 'document']);
    },
  );

  it(
    'Scenario: Given an element that is not on the page, when it is clicked, ' +
      'then the document does not hear it',
    () => {
      const { page, list, button, heard } = nested();
      list.replaceChildren();
      button.click();
      assert.deepEqual(heard, ['button', 'row'], 'the detached row still hears its own button');
      heard.length = 0;
      const banner = page.createElement('button');
      page.body.append(banner);
      let onPage = 0;
      page.addEventListener('keydown', () => onPage++);
      banner.dispatchEvent(new Event('keydown', { bubbles: true }));
      assert.equal(onPage, 1, 'a child of the body is on the page');
      new FakeElement('button').click();
      assert.deepEqual(heard, [], 'an element without a document bubbles nowhere');
    },
  );

  it(
    'Scenario: Given a delegated handler, when it reads the wrong event property, ' +
      'then the fake tells the two apart',
    () => {
      // The negative case: a kernel that did not bubble, or that lost `target`, would pass both.
      const delegate = property => {
        const { list, button } = nested();
        const context = { list, picked: [] };
        const handler = `event => picked.push(event.${property}.closest('[data-id]')?.dataset.id)`;
        vm.runInNewContext(`list.addEventListener('click', ${handler});`, context);
        button.click();
        return context.picked;
      };
      assert.deepEqual(delegate('target'), ['fi_1']);
      assert.deepEqual(delegate('currentTarget'), [undefined], 'the list is not inside a row');
    },
  );
});

describe('Feature: a fake document stands in for the page', () => {
  it('Scenario: Given known ids, when a script looks them up, then strangers are null', () => {
    const page = createDocument({ ids: ['status', { id: 'branch', tag: 'select' }] });
    assert.equal(page.getElementById('status'), page.getElementById('status'));
    assert.equal(page.getElementById('status').id, 'status');
    assert.equal(page.getElementById('branch').tagName, 'SELECT');
    assert.equal(page.getElementById('typo'), null, 'a misspelt id is not papered over');
    assert.equal(page.readyState, 'complete');
    assert.equal(createDocument({ readyState: 'loading' }).readyState, 'loading');
    assert.equal(page.body.tagName, 'BODY');
  });

  it(
    'Scenario: Given autoCreate, when a script asks for any id, ' + 'then a stand-in is remembered',
    () => {
      const page = createDocument({ autoCreate: true });
      const toast = page.getElementById('toast');
      toast.textContent = 'Saved';
      assert.equal(page.getElementById('toast').textContent, 'Saved');
      assert.deepEqual([...page.nodes.keys()], ['toast']);
    },
  );

  it(
    'Scenario: Given elements a script built, when the document is searched, ' +
      'then they are found',
    () => {
      const page = createDocument({ ids: ['cards'] });
      const card = page.createElement('article');
      card.id = 'avit-1';
      card.className = 'card';
      page.getElementById('cards').append(card);
      const banner = page.createElement('p');
      banner.className = 'card';
      page.body.append(banner);
      assert.equal(page.getElementById('avit-1'), card);
      assert.deepEqual([...page.querySelectorAll('.card')], [banner, card]);
      assert.equal(page.querySelector('#cards'), page.getElementById('cards'));
      assert.equal(page.querySelector('dialog'), null);
      const text = page.createTextNode('<b>plain</b>');
      assert.ok(text instanceof FakeText);
      card.append(text);
      assert.equal(card.textContent, '<b>plain</b>');
      assert.equal(card.children.length, 0);
    },
  );

  it(
    'Scenario: Given a FakeElement subclass, when the document creates elements, ' +
      'then all use it',
    () => {
      class Recording extends FakeElement {
        scrollIntoView() {
          this.scrolls = (this.scrolls || 0) + 1;
        }
      }
      const page = createDocument({ ids: ['list'], Element: Recording });
      page.getElementById('list').scrollIntoView();
      assert.equal(page.getElementById('list').scrolls, 1);
      assert.ok(page.createElement('li') instanceof Recording);
      assert.ok(page.createElement('li').cloneNode() instanceof Recording);
    },
  );

  it(
    'Scenario: Given the Workbench page, when its ids are listed, ' +
      'then each has a stand-in and tag',
    () => {
      const entries = idsFromIndexHtml();
      const html = publicSource('index.html');
      const expected = new Set([...html.matchAll(/\sid="([^"]+)"/g)].map(match => match[1]));
      assert.ok(expected.size > 100, 'the page really was read');
      assert.deepEqual(new Set(entries.map(entry => entry.id)), expected);
      assert.equal(entries.length, expected.size, 'each id is listed once');
      // Checked by kind, not by id, so a page change does not break the kernel's own test.
      const tags = new Set(entries.map(entry => entry.tag));
      for (const tag of ['form', 'select', 'input', 'button', 'dialog']) {
        assert.ok(tags.has(tag), `the page's <${tag}> elements keep their tag`);
      }
      assert.ok(entries.every(entry => /^[a-z][a-z0-9-]*$/.test(entry.tag)));
      const form = entries.find(entry => entry.tag === 'form');
      const page = createDocument({ ids: entries });
      assert.equal(page.getElementById(form.id).tagName, 'FORM');
      assert.equal(page.nodes.size, entries.length);
    },
  );

  it(
    'Scenario: Given awkward markup, when ids are extracted, ' +
      'then only real id attributes count',
    () => {
      const html = [
        '<FORM class="a" id="scan">',
        '<input data-id="not-an-id"',
        '  id="path"><p title="a > b" id="note"></p>',
      ].join('\n');
      assert.deepEqual(idsFromHtml(html), [
        { id: 'scan', tag: 'form' },
        { id: 'path', tag: 'input' },
        // The `>` inside the title hides this tag from the pattern, so it falls back to a div.
        { id: 'note', tag: 'div' },
      ]);
      assert.deepEqual(idsFromHtml('<p>no ids</p>'), []);
    },
  );
});

describe('Feature: small helpers for asynchronous front-end tests', () => {
  it(
    'Scenario: Given queued promise work, when settle is awaited, ' + 'then the work has run',
    async () => {
      const order = [];
      Promise.resolve().then(() => order.push('microtask'));
      setImmediate(() => setImmediate(() => order.push('second turn')));
      await settle();
      assert.deepEqual(order, ['microtask']);
      await settle(2);
      assert.deepEqual(order, ['microtask', 'second turn']);
    },
  );

  it('Scenario: Given fetch results, when they are built, then ok follows the status', async () => {
    const fine = response({ items: [] });
    assert.equal(fine.ok, true);
    assert.equal(fine.status, 200);
    assert.deepEqual(await fine.json(), { items: [] });
    assert.equal(await fine.text(), '{"items":[]}');
    assert.equal(await response('plain body').text(), 'plain body');
    assert.equal(response({}, { status: 502 }).ok, false);
    assert.equal(response({}, { status: 204 }).ok, true);
    assert.equal(response({}, { ok: false }).status, 500);
    assert.equal(response({}, { status: 409, ok: false }).status, 409);
  });

  it(
    'Scenario: Given values from another realm, when made plain, ' + 'then deepEqual compares data',
    () => {
      const local = { ids: ['a', 'b'], nested: { ok: true } };
      const foreign = vm.runInNewContext('({ ids: ["a", "b"], nested: { ok: true } })');
      assert.notDeepEqual(foreign, local, 'foreign prototypes differ');
      assert.deepEqual(plain(foreign), local);
    },
  );

  it(
    'Scenario: Given fake storage, when a script stores values, ' +
      'then they round-trip as strings',
    () => {
      const entries = new Map([['kept', '']]);
      const storage = createStorage(entries);
      storage.setItem('count', 3);
      assert.equal(storage.getItem('count'), '3');
      assert.equal(storage.getItem('kept'), '', 'an empty value is still a value');
      assert.equal(storage.getItem('missing'), null);
      storage.removeItem('count');
      assert.deepEqual([...entries.keys()], ['kept']);
      storage.clear();
      assert.equal(entries.size, 0);
    },
  );
});

describe('Feature: real front-end scripts run from web/public', () => {
  function loadActivityLog() {
    const page = createDocument();
    const window = {};
    loadPublicScript('activity-log.js', { window });
    const { createActivityLog } = window.ThreatlintActivityLog;
    const container = page.createElement('div');
    const log = createActivityLog(container, { document: page, labelFor: id => `Agent ${id}` });
    return { container, log, createActivityLog };
  }

  it(
    'Scenario: Given the activity log script, when it is loaded and driven, ' +
      'then real code renders',
    () => {
      const { container, log } = loadActivityLog();
      log.event('<b>started</b>', 'info');
      log.text('first chunk', 'triage');
      log.text(' second chunk', 'triage');
      assert.equal(container.childElementCount, 2);
      assert.equal(container.children[0].className, 'log-event info');
      assert.equal(container.children[0].textContent, '<b>started</b>');
      assert.equal(container.children[0].children.length, 0, 'event text stays text');
      assert.equal(container.children[1].textContent, 'Agent triage\nfirst chunk second chunk');
      assert.equal(container.children[1].dataset.agentId, 'triage');
      log.clear();
      assert.equal(container.childElementCount, 0);
    },
  );

  it('Scenario: Given a loaded script, when it throws, then the stack names the real file', () => {
    const { createActivityLog } = loadActivityLog();
    // This document cannot create elements, so the script fails inside its own code.
    const broken = createActivityLog(new FakeElement('div'), { document: {} });
    assert.throws(
      () => broken.event('message'),
      error => {
        assert.ok(error.stack.includes(path.join(PUBLIC_DIR, 'activity-log.js')), error.stack);
        return true;
      },
    );
  });

  it(
    'Scenario: Given one page, when two scripts load into the same context, ' +
      'then they share globals',
    () => {
      const window = {};
      const context = loadPublicScript('activity-log.js', { window });
      assert.equal(vm.isContext(context), true);
      assert.equal(loadPublicScript('platform-controls.js', context), context);
      assert.equal(typeof window.ThreatlintActivityLog.createActivityLog, 'function');
      assert.equal(typeof window.ThreatlintPlatformControls.integer, 'function');
    },
  );

  it(
    'Scenario: Given loadWithKernel twice into one page, when the scripts run, then ' +
      'ui-kernel.js ran once, before the first, and a page that already has the kernel keeps it',
    () => {
      const window = {};
      const globals = { document: createDocument(), window, CustomEvent: DetailEvent };
      const context = loadWithKernel('activity-log.js', globals);
      const kernel = window.ThreatlintKernel;
      assert.equal(Object.isFrozen(kernel), true);
      assert.equal(typeof window.ThreatlintActivityLog.createActivityLog, 'function');
      assert.equal(loadWithKernel('platform-controls.js', context), context);
      assert.equal(window.ThreatlintKernel, kernel, 'the kernel did not run again');
      const own = { document: createDocument(), window: {}, CustomEvent: DetailEvent };
      const page = loadPublicScript('ui-kernel.js', own);
      const first = own.window.ThreatlintKernel;
      loadWithKernel('activity-log.js', page);
      assert.equal(own.window.ThreatlintKernel, first);
    },
  );

  // One participant of the independent-review form in index.html, as platform-controls.js reads
  // it: each control sits in its own label inside the fieldset that listens.
  function participantForm(page) {
    const control = (tag, field, properties = {}) => {
      const node = Object.assign(page.createElement(tag), properties);
      node.dataset.field = field;
      page.createElement('label').append(node);
      return [field, node];
    };
    const fields = Object.fromEntries([
      control('select', 'provider', { value: 'openai' }),
      control('input', 'model'),
      control('input', 'key', { type: 'password' }),
      control('input', 'url', { type: 'url' }),
      control('input', 'region'),
      control('input', 'consent', { type: 'checkbox' }),
    ]);
    const fieldset = page.createElement('fieldset');
    fieldset.className = 'ensemble-participant';
    fieldset.append(...Object.values(fields).map(field => field.parentNode));
    page.body.append(fieldset);
    return fields;
  }

  it(
    'Scenario: Given the real independent-review form, when a field inside it changes, ' +
      'then the handler delegated to its fieldset reacts',
    async () => {
      const ids = [
        'experience-mode',
        'experience-status',
        'ensemble-enabled',
        'ensemble-options',
        'ensemble-third-enabled',
        'ensemble-third',
        'ensemble-consent',
      ];
      const page = createDocument({ ids });
      const fields = participantForm(page);
      const fetch = async () => response({ preferences: null });
      loadPublicScript('platform-controls.js', { window: { document: page, fetch } });
      await settle();
      const overall = page.getElementById('ensemble-consent');
      const shown = () => ['key', 'url', 'region'].filter(name => !fields[name].parentNode.hidden);
      const input = (field, init) => fields[field].dispatchEvent(new Event('input', init));
      assert.deepEqual(shown(), ['key']);
      fields.key.value = 'synthetic-key';
      fields.consent.checked = true;
      overall.checked = true;
      fields.provider.value = 'lmstudio';
      input('provider', { bubbles: true });
      assert.equal(fields.key.value, '', 'a key typed for one provider never reaches another');
      assert.equal(fields.consent.checked, false, 'a changed participant needs fresh consent');
      assert.equal(overall.checked, false);
      assert.deepEqual(shown(), ['url']);
      fields.consent.checked = true;
      input('consent', { bubbles: true });
      assert.equal(fields.consent.checked, true, 'giving consent does not withdraw it');
      input('model');
      assert.equal(
        fields.consent.checked,
        true,
        'an event that does not bubble stays on its field',
      );
      input('model', { bubbles: true });
      assert.equal(fields.consent.checked, false);
    },
  );

  it(
    'Scenario: Given a test seam, when a script is transformed, ' +
      'then the seam runs at stable offsets',
    () => {
      const find = 'else window.ThreatlintActivityLog = { createActivityLog };';
      const window = {};
      let transformed;
      const transform = source => {
        transformed = replaceOnce(source, find, 'else window.seam = createActivityLog;');
        return transformed;
      };
      loadPublicScript('activity-log.js', { window }, { transform });
      assert.equal(typeof window.seam, 'function');
      assert.equal(window.ThreatlintActivityLog, undefined);
      const original = publicSource('activity-log.js');
      const closing = '})();';
      assert.equal(transformed.length, original.length);
      assert.equal(transformed.lastIndexOf(closing), original.lastIndexOf(closing));
    },
  );

  it(
    'Scenario: Given a careless seam, when it is missing, repeated or too long, ' +
      'then it is refused',
    () => {
      assert.throws(() => replaceOnce('a b a', 'a', 'x'), /exactly one occurrence/);
      assert.throws(() => replaceOnce('a b', 'c', 'x'), /exactly one occurrence/);
      assert.throws(() => replaceOnce('a b', 'b', 'long'), /no longer than/);
      assert.equal(replaceOnce('start(); // boot', 'start();', 'x();'), 'x();     // boot');
      assert.equal(replaceOnce('a $& b', '$&', '$1'), 'a $1 b', 'replacement text is literal');
    },
  );

  it(
    'Scenario: Given a name outside web/public, when it is loaded, ' + 'then the loader refuses it',
    () => {
      const outside = [
        '../server.js',
        path.join('..', 'lib', 'api.cjs'),
        path.resolve(PUBLIC_DIR, '..', 'server.js'),
        '',
        '.',
      ];
      for (const name of outside) {
        assert.throws(() => loadPublicScript(name, {}), /not a file inside web\/public/, name);
      }
      assert.throws(() => loadPublicScript('no-such-script.js', {}), { code: 'ENOENT' });
    },
  );

  // Node's coverage report is built from V8's per-script records and keeps only file: URLs, so
  // this is the property that makes web/public visible to --experimental-test-coverage.
  function coveredScripts(program) {
    const directory = fs.mkdtempSync(path.join(os.tmpdir(), 'threatlint-dom-kernel-'));
    try {
      const env = { ...process.env, NODE_V8_COVERAGE: directory };
      // Inherited from the test runner, it would switch the child to the runner's wire format.
      delete env.NODE_TEST_CONTEXT;
      const options = { env, encoding: 'utf8', timeout: 60_000 };
      // One line, because a newline inside an argument does not survive every platform's shell.
      const child = spawnSync(process.execPath, ['-e', program.join(' '), HELPER], options);
      assert.equal(child.status, 0, child.stderr);
      const read = name => JSON.parse(fs.readFileSync(path.join(directory, name), 'utf8'));
      return fs.readdirSync(directory).flatMap(name => read(name).result);
    } finally {
      fs.rmSync(directory, { recursive: true, force: true });
    }
  }
  const isActivityLog = script =>
    script.url.startsWith('file:') && script.url.endsWith('/public/activity-log.js');

  it(
    'Scenario: Given V8 coverage, when the kernel loads a script, ' +
      'then it is recorded under its file URL',
    () => {
      const recorded = coveredScripts([
        'const dom = require(process.argv[1]);',
        'const window = {};',
        "dom.loadPublicScript('activity-log.js', { window });",
        "const container = new dom.FakeElement('div');",
        'const options = { document: dom.createDocument() };',
        "window.ThreatlintActivityLog.createActivityLog(container, options).event('x');",
      ]).filter(isActivityLog);
      assert.equal(recorded.length, 1);
      const ran = recorded[0].functions.filter(entry => entry.ranges[0].count > 0);
      const names = ran.map(entry => entry.functionName);
      assert.ok(names.includes('createActivityLog'), `functions with hits: ${names.join(', ')}`);
      assert.ok(names.includes('event'));
      assert.equal(names.includes('text'), false, 'a function that never ran is not counted');
    },
  );

  it(
    'Scenario: Given V8 coverage, when source runs without a file name, ' +
      'then web/public gets nothing',
    () => {
      // The per-test loaders did exactly this, which is why most scripts never appeared in reports.
      const recorded = coveredScripts([
        'const dom = require(process.argv[1]);',
        'const window = {};',
        "require('node:vm').runInNewContext(dom.publicSource('activity-log.js'), { window });",
        "if (typeof window.ThreatlintActivityLog.createActivityLog !== 'function') process.exit(2);",
      ]);
      assert.deepEqual(recorded.filter(isActivityLog), []);
    },
  );
});
