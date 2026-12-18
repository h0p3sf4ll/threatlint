'use strict';

const path = require('node:path');
const { spawn } = require('node:child_process');

/** Supervise one native CLI. Termination is a request; only close confirms its resources are released. */
/**
 * Calls onExpire after `ms` of time the computer was awake. Time asleep is not counted: on wake, a gap between ticks
 * far longer than the tick is treated as sleep, so a laptop waking from sleep does not instantly expire every limit.
 * Returns a function that cancels it.
 */
function awakeTimer(ms, onExpire, { now = Date.now } = {}) {
  const tick = Math.max(10, Math.min(5000, Math.floor(ms / 10)));
  let elapsed = 0,
    last = now();
  const interval = setInterval(() => {
    const current = now();
    const gap = current - last;
    last = current;
    elapsed += gap > tick * 6 ? tick : gap; // A long gap is sleep: count one tick, not the time asleep.
    if (elapsed >= ms) {
      clearInterval(interval);
      onExpire();
    }
  }, tick);
  interval.unref?.();
  return () => clearInterval(interval);
}

function superviseChild(
  child,
  { signal, timeoutMs, timeoutMessage, startMessage, onClose, resolve, reject, killGraceMs = 5000 },
) {
  let settled = false,
    closed = false,
    stopping = null,
    killTimer = null;
  // timeoutMessage may be a function, so the message can include output gathered while the child ran.
  const cancelLimit = awakeTimer(timeoutMs, () =>
    stop(new Error(typeof timeoutMessage === 'function' ? timeoutMessage() : timeoutMessage)),
  );
  const timer = { clear: cancelLimit };
  const abort = () => stop(Object.assign(new Error('Run cancelled'), { name: 'AbortError' }));

  function finish(error, value) {
    if (settled) return;
    settled = true;
    timer.clear();
    clearTimeout(killTimer);
    signal?.removeEventListener('abort', abort);
    if (error) reject(error);
    else resolve(value);
  }

  function stop(error) {
    if (settled || stopping) return;
    stopping = error;
    timer.clear();
    if (closed) {
      finish(error);
      return;
    }
    try {
      child.kill('SIGTERM');
    } catch {
      /* Still wait for exit and attempt the bounded escalation below. */
    }
    if (settled) return; // Test doubles and some hosts can emit close synchronously from kill.
    killTimer = setTimeout(() => {
      if (!closed) {
        try {
          child.kill('SIGKILL');
        } catch {
          /* A failed signal is not proof of exit. */
        }
      }
    }, killGraceMs);
  }

  child.once('error', () => {
    const error = new Error(startMessage);
    if (!child.pid) {
      // Spawn failed, so there is no process to drain; notStarted tells callers the command never ran.
      error.notStarted = true;
      finish(error);
    } else stop(error);
  });
  child.once('close', code => {
    closed = true;
    if (settled) return;
    if (stopping) {
      finish(stopping);
      return;
    }
    try {
      onClose(code, finish);
    } catch {
      finish(new Error('Native model provider returned an invalid final response'));
    }
  });
  signal?.addEventListener('abort', abort, { once: true });
  // Callers check before spawning. This catches an abort during a custom spawn implementation.
  if (signal?.aborted) queueMicrotask(abort);
  return {
    stop,
    get settled() {
      return settled;
    },
    get stopping() {
      return !!stopping;
    },
  };
}

/**
 * Makes child.kill end the child's whole process tree: its process group on POSIX (the child must be
 * spawned detached), taskkill /T /F on Windows, falling back to the child's own kill. Call it only for
 * a child the real spawn started; a child from an injected spawnImpl is a stand-in that is ended
 * through its own kill(), so its made-up process id never reaches process.kill or taskkill. taskkill
 * is started with `spawn`, the caller's own spawn (the one that started the child).
 */
function withTreeKill(child, { env = process.env, spawn: start = spawn } = {}) {
  const originalKill = child.kill.bind(child);
  child.kill = signal => {
    try {
      if (child.pid && process.platform !== 'win32') {
        process.kill(-child.pid, signal);
        return true;
      }
      if (child.pid && process.platform === 'win32') {
        start(
          path.win32.join(env.SystemRoot || 'C:\\Windows', 'System32', 'taskkill.exe'),
          ['/PID', String(child.pid), '/T', '/F'],
          { windowsHide: true, stdio: 'ignore' },
        ).on('error', () => originalKill(signal));
        return true;
      }
    } catch {
      /* exited */
    }
    return originalKill(signal);
  };
  return child;
}

module.exports = { superviseChild, awakeTimer, withTreeKill };
