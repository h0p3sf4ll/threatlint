import React, { useCallback, useEffect, useRef, useState } from 'react';
import Link from '@docusaurus/Link';
import useBaseUrl from '@docusaurus/useBaseUrl';
import MiniSearch from 'minisearch';
import styles from './styles.module.css';

// The theme leaves this component empty for a search of the site's own. The index is written by
// scripts/search-index.cjs at build time and searched here, in the reader's browser.
const MAX_RESULTS = 12;
const SNIPPET = 160;
let loading = null;

function loadIndex(url) {
  // no-cache asks the server whether the index changed, so a new release is found at once.
  loading ||= fetch(url, { cache: 'no-cache' })
    .then(response => {
      if (!response.ok) throw new Error(`HTTP ${response.status}`);
      return response.json();
    })
    .then(entries => {
      const index = new MiniSearch({
        fields: ['heading', 'page', 'text'],
        storeFields: ['url', 'heading', 'page', 'text'],
        searchOptions: {
          boost: { heading: 4, page: 2 },
          prefix: true,
          fuzzy: term => (term.length > 4 ? 0.2 : false),
        },
      });
      index.addAll(entries);
      return index;
    })
    .catch(error => {
      loading = null;
      throw error;
    });
  return loading;
}

/**
 * Sections with every word; when there are none, those with any of them. The ones that hold the query as it
 * was typed come first: the index splits a code such as launch_secret_required into its words.
 */
function find(index, query) {
  const all = index.search(query, { combineWith: 'AND' });
  const typed = query.toLowerCase();
  const holds = ({ heading, text }) => `${heading} ${text}`.toLowerCase().includes(typed);
  return (all.length ? all : index.search(query))
    .sort((a, b) => holds(b) - holds(a))
    .slice(0, MAX_RESULTS);
}

/** The text around the first match, with the matched words marked. */
function Snippet({ text, terms }) {
  const words = terms.map(term => term.replace(/[.*+?^${}()|[\]\\]/g, '\\$&'));
  const pattern = words.length ? new RegExp(`(${words.join('|')})`, 'gi') : null;
  const at = pattern ? text.search(pattern) : -1;
  const start = Math.max(0, at - 50);
  const part = `${start ? '…' : ''}${text.slice(start, start + SNIPPET)}${text.length > start + SNIPPET ? '…' : ''}`;
  return pattern
    ? part.split(pattern).map((piece, i) => (i % 2 ? <mark key={i}>{piece}</mark> : piece))
    : part;
}

export default function SearchBar() {
  const indexUrl = useBaseUrl('/search-index.json');
  const dialog = useRef(null);
  const results = useRef(null);
  const [index, setIndex] = useState(null);
  const [failed, setFailed] = useState(false);
  const [query, setQuery] = useState('');

  const open = useCallback(() => {
    if (dialog.current.open) return;
    dialog.current.showModal();
    setFailed(false);
    loadIndex(indexUrl).then(
      loaded => setIndex(loaded),
      () => setFailed(true),
    );
  }, [indexUrl]);
  const close = () => dialog.current.close();

  useEffect(() => {
    const onKey = event => {
      const typing = event.target.closest?.('input, textarea, select, [contenteditable]');
      const shortcut = (event.ctrlKey || event.metaKey) && event.key.toLowerCase() === 'k';
      if (!shortcut && (event.key !== '/' || typing)) return;
      event.preventDefault();
      open();
    };
    document.addEventListener('keydown', onKey);
    return () => document.removeEventListener('keydown', onKey);
  }, [open]);

  const words = query.trim();
  const found = index && words ? find(index, words) : [];

  // Arrow keys move between the box and the results; Enter in the box opens the first one.
  const onKeyDown = event => {
    // Array.from: the site's Babel preset compiles a spread to concat, which keeps a NodeList whole.
    const links = Array.from(results.current.querySelectorAll('a'));
    if (event.key === 'Enter' && event.target.tagName === 'INPUT') links[0]?.click();
    if (event.key !== 'ArrowDown' && event.key !== 'ArrowUp') return;
    event.preventDefault();
    const next = links.indexOf(document.activeElement) + (event.key === 'ArrowDown' ? 1 : -1);
    if (next < 0) dialog.current.querySelector('input').focus();
    else links[Math.min(next, links.length - 1)]?.focus();
  };

  let status = 'Type a word, a setting, an error message or a tool name.';
  if (failed) status = 'Search could not load. Check your connection, then open it again.';
  else if (words && !index) status = 'Loading…';
  else if (words)
    status = found.length
      ? `${found.length}${found.length === MAX_RESULTS ? ' best' : ''} result${found.length === 1 ? '' : 's'}`
      : `Nothing found for “${words}”. Try fewer or shorter words.`;

  return (
    <>
      <button type="button" className={styles.open} aria-label="Search the docs" onClick={open}>
        <svg viewBox="0 0 24 24" width="18" height="18" aria-hidden="true">
          <circle cx="10.5" cy="10.5" r="6.5" fill="none" stroke="currentColor" strokeWidth="2" />
          <path d="m15.5 15.5 5 5" stroke="currentColor" strokeWidth="2" strokeLinecap="round" />
        </svg>
        <span className={styles.label}>Search docs</span>
        <kbd className={styles.label}>/</kbd>
      </button>
      <dialog
        ref={dialog}
        className={styles.dialog}
        aria-label="Search the docs"
        onKeyDown={onKeyDown}
        onClick={event => event.target === dialog.current && close()}>
        <div className={styles.panel}>
          <div className={styles.box}>
            <input
              type="search"
              value={query}
              onChange={event => setQuery(event.target.value)}
              placeholder="Search the docs"
              aria-label="Search the docs"
              autoComplete="off"
              spellCheck="false"
              autoFocus
            />
            <button type="button" className="button button--secondary button--sm" onClick={close}>
              Close
            </button>
          </div>
          <p className={styles.status} role="status">
            {status}
          </p>
          <ul className={styles.results} ref={results}>
            {found.map(({ id, url, page, heading, text, terms }) => (
              <li key={id}>
                <Link to={url} onClick={close}>
                  <strong>{heading || page}</strong>
                  {heading && <span className={styles.page}>{page}</span>}
                  <span className={styles.text}>
                    <Snippet text={text} terms={terms} />
                  </span>
                </Link>
              </li>
            ))}
          </ul>
        </div>
      </dialog>
    </>
  );
}
