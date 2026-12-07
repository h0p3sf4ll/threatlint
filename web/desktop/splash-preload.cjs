'use strict';

// The splash page runs no script of its own; this preload writes status text straight into its DOM.
const { ipcRenderer } = require('electron');

ipcRenderer.on('splash:status', (_event, { title, detail }) => {
  document.getElementById('title').textContent = title;
  document.getElementById('detail').textContent = detail;
});

// The second animation frame runs once the first has been drawn: only then may the main process
// start work that blocks it (createSplash's `painted`).
window.addEventListener('DOMContentLoaded', () =>
  requestAnimationFrame(() => requestAnimationFrame(() => ipcRenderer.send('splash:painted'))),
);
