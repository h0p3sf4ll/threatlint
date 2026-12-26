'use strict';

/**
 * Launch-time updater for packaged builds. By default the app updates from the published desktop release
 * (release-update.cjs): when desktop-latest.json names a newer build, the splash window stays up while this
 * platform's archive is downloaded, verified against the release checksums, unpacked beside the installed app,
 * swapped in and relaunched. No Git, Node.js or npm is needed on the user's computer.
 *
 * Developers can set THREATLINT_UPDATE_FROM_SOURCE=1 to keep the previous behaviour instead: fetch upstream into
 * an app-owned checkout and, when its fingerprint differs from scripts/desktop-sync.cjs's stamp, rebuild locally.
 */

const { app, BrowserWindow } = require('electron');
const { Buffer } = require('node:buffer');
const { spawn } = require('node:child_process');
const { userPath } = require('./user-path.cjs');
const fs = require('node:fs');
const path = require('node:path');
const { prepareSource } = require('./update-source.cjs');
const { prepareReleaseUpdate, NEW_APPIMAGE } = require('./release-update.cjs');

const RELAUNCHED = '--threatlint-updated';
// Longest wait for the splash's first frame before start-up goes on without it.
const SPLASH_PAINT_WAIT_MS = 1500;

/**
 * The launch splash. Its window is shown the moment it is created, in the page's background colour, so a click on
 * the app icon gets an answer at once. `painted` resolves once the page has drawn its first frame
 * (splash-preload.cjs reports it), or after SPLASH_PAINT_WAIT_MS when it never does: main.cjs waits for it before
 * any synchronous start-up work, which would otherwise hold the splash's first frame back until it ended.
 */
function createSplash() {
  const splash = new BrowserWindow({
    width: 440,
    height: 260,
    frame: false,
    resizable: false,
    movable: true,
    show: true,
    backgroundColor: '#101617',
    alwaysOnTop: false,
    skipTaskbar: false,
    title: 'Threatlint',
    webPreferences: {
      preload: path.join(__dirname, 'splash-preload.cjs'),
      nodeIntegration: false,
      contextIsolation: true,
      sandbox: true,
    },
  });
  const painted = new Promise(resolve => {
    splash.webContents.ipc.once('splash:painted', () => resolve());
    setTimeout(resolve, SPLASH_PAINT_WAIT_MS);
  });
  const ready = splash.loadFile(path.join(__dirname, 'splash.html'));
  const status = (title, detail = '') =>
    ready.then(() => {
      if (!splash.isDestroyed()) splash.webContents.send('splash:status', { title, detail });
    });
  return {
    window: splash,
    painted,
    status,
    close: () => {
      if (!splash.isDestroyed()) splash.close();
    },
  };
}

// The rebuild needs the user's node/npm; user-path.cjs supplies the PATH a terminal would have.
function userEnvironment() {
  // 0: the rebuilt app goes on updating itself, also with the org.json it is given (desktop-sync.cjs).
  const env = { ...process.env, PATH: userPath(), THREATLINT_LOCAL_DESKTOP_BUILD: '0' };
  // Absolute folders only: an empty or relative PATH entry names the working folder.
  const node = env.PATH.split(path.delimiter)
    .filter(dir => path.isAbsolute(dir))
    .map(dir => path.join(dir, process.platform === 'win32' ? 'node.exe' : 'node'))
    .find(file => fs.existsSync(file));
  if (node) {
    delete env.ELECTRON_RUN_AS_NODE;
    return { env, node };
  }
  // No system Node: Electron's bundled Node runs the build scripts instead.
  return { env: { ...env, ELECTRON_RUN_AS_NODE: '1' }, node: process.execPath };
}

function runScript(runtime, source, args, onLine) {
  return new Promise((resolve, reject) => {
    const child = spawn(runtime.node, [path.join(source, 'scripts/desktop-sync.cjs'), ...args], {
      cwd: source,
      env: {
        ...runtime.env,
        CSC_IDENTITY_AUTO_DISCOVERY: runtime.env.CSC_IDENTITY_AUTO_DISCOVERY ?? 'false',
      },
    });
    let output = '',
      pending = '';
    const collect = chunk => {
      output += chunk;
      pending += chunk;
      const lines = pending.split(/\r?\n/);
      pending = lines.pop();
      for (const line of lines) if (line.trim()) onLine?.(line.trim());
    };
    child.stdout.on('data', collect);
    child.stderr.on('data', collect);
    child.on('error', reject);
    child.on('close', code =>
      code === 0
        ? resolve(output)
        : reject(new Error(`desktop-sync ${args[0]} exited with ${code}: ${output.slice(-2000)}`)),
    );
  });
}

// The directory the user launches: Threatlint.app on macOS, the unpacked folder elsewhere.
function installedBundle() {
  return process.platform === 'darwin'
    ? path.resolve(process.resourcesPath, '..', '..')
    : path.dirname(process.execPath);
}

// Arguments to relaunch with: the user's own (for example --user-data-dir from a shortcut), then the update marker.
function relaunchArgs() {
  return [...process.argv.slice(1).filter(arg => arg !== RELAUNCHED), RELAUNCHED];
}

const psQuote = value => `'${String(value).replaceAll("'", "''")}'`;

/**
 * PowerShell that runs after this app exits: wait until no process runs from the bundle (main, renderer, GPU,
 * crashpad), swap the folders by renames (the old build stays as <bundle>.previous and is restored if the move
 * fails), then relaunch with the original arguments. A locked bundle keeps the installed build.
 */
function windowsSwapScript({ pid, staged, bundle, exe, args, log }) {
  const argument = arg => psQuote(/[\s"]/.test(arg) ? `"${arg.replaceAll('"', '\\"')}"` : arg);
  return [
    `$log = ${psQuote(log)}`,
    "function Note($m) { try { Add-Content -LiteralPath $log -Value ((Get-Date).ToUniversalTime().ToString('o') + ' ' + $m) } catch {} }",
    `$bundle = ${psQuote(bundle)}; $staged = ${psQuote(staged)}; $previous = $bundle + '.previous'`,
    '$deadline = (Get-Date).AddSeconds(60)',
    `while ((Get-Date) -lt $deadline) { $busy = @(Get-Process -ErrorAction SilentlyContinue | Where-Object { $_.Id -eq ${Number(pid)} -or ($_.Path -and $_.Path.StartsWith($bundle + '\\', [StringComparison]::OrdinalIgnoreCase)) }); if ($busy.Count -eq 0) { break }; Start-Sleep -Milliseconds 250 }`,
    "$swapped = $false; $reason = ''",
    'for ($i = 0; $i -lt 40 -and -not $swapped; $i++) { try { if (Test-Path -LiteralPath $previous) { Remove-Item -LiteralPath $previous -Recurse -Force -ErrorAction Stop }; Rename-Item -LiteralPath $bundle -NewName (Split-Path -Leaf $previous) -ErrorAction Stop; try { Move-Item -LiteralPath $staged -Destination $bundle -ErrorAction Stop } catch { Rename-Item -LiteralPath $previous -NewName (Split-Path -Leaf $bundle) -ErrorAction SilentlyContinue; throw }; $swapped = $true } catch { $reason = $_.Exception.Message; Start-Sleep -Milliseconds 500 } }',
    "if ($swapped) { Note 'Update helper: installed the new build.' } else { Note ('Update helper: kept the installed build; it could not be replaced: ' + $reason) }",
    `try { Start-Process -FilePath ${psQuote(exe)}${args.length ? ` -ArgumentList @(${args.map(argument).join(', ')})` : ''} -ErrorAction Stop } catch { Note ('Update helper: could not relaunch Threatlint: ' + $_.Exception.Message) }`,
  ].join('\n');
}

/**
 * Start the swap helper outside this process tree. Electron cannot start a usable detached powershell.exe on
 * Windows (it never runs), so a short-lived PowerShell asks WMI to create the hidden helper; WMI-created processes
 * run in the user's session and outlive this app. Resolves once the helper exists.
 */
function launchWindowsHelper(script, spawnImpl = spawn) {
  // The system's own PowerShell by absolute path (as user-path.cjs pins it), never one found by search order.
  const systemRoot = process.env.SystemRoot || process.env.SYSTEMROOT || 'C:\\Windows';
  if (!/^[a-z]:[\\/][^"\0-\x1f]*$/i.test(systemRoot))
    return Promise.reject(
      new Error(
        'The Windows update helper could not start (SystemRoot is not a local drive path); the installed build keeps running.',
      ),
    );
  const powershell = path.win32.join(
    systemRoot,
    'System32',
    'WindowsPowerShell',
    'v1.0',
    'powershell.exe',
  );
  const encoded = Buffer.from(script, 'utf16le').toString('base64');
  const command = `"${powershell}" -NoProfile -NonInteractive -ExecutionPolicy Bypass -WindowStyle Hidden -EncodedCommand ${encoded}`;
  if (command.length > 32_000)
    return Promise.reject(new Error('The update helper command is too long'));
  const launcher = `$r = Invoke-CimMethod -ClassName Win32_Process -MethodName Create -Arguments @{ CommandLine = ${psQuote(command)} }; exit [int]$r.ReturnValue`;
  return new Promise((resolve, reject) => {
    const child = spawnImpl(
      powershell,
      ['-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-Command', launcher],
      { stdio: 'ignore', windowsHide: true },
    );
    child.on('error', reject);
    child.on('exit', code =>
      code === 0
        ? resolve()
        : reject(
            new Error(
              `The Windows update helper could not start (WMI returned ${code}); the installed build keeps running.`,
            ),
          ),
    );
  });
}

async function swapAndRelaunch(staged, bundle, log = () => {}) {
  const previous = `${bundle}.previous`;
  if (process.platform === 'win32') {
    // A running executable cannot be replaced on Windows; the helper swaps once every process from the bundle exits.
    const exe = path.join(bundle, path.basename(process.execPath));
    const script = windowsSwapScript({
      pid: process.pid,
      staged,
      bundle,
      exe,
      args: relaunchArgs(),
      log: path.join(app.getPath('userData'), 'updater.log'),
    });
    await launchWindowsHelper(script);
    log('Update helper started; exiting so it can swap in the new build and relaunch.');
    app.exit(0);
    return;
  }
  // POSIX keeps this process's open files alive by inode, so the bundle can be renamed out from under it.
  fs.rmSync(previous, { recursive: true, force: true });
  fs.renameSync(bundle, previous);
  try {
    fs.renameSync(staged, bundle);
  } catch (error) {
    fs.renameSync(previous, bundle);
    throw error;
  }
  app.relaunch({ execPath: process.execPath, args: relaunchArgs() });
  app.exit(0);
}

/** Chromium's network stack (system proxy and certificate store) in a session apart from the Workbench UI's. */
function releaseFetch() {
  const { session } = require('electron');
  const updater = session.fromPartition('threatlint-updater');
  return url => updater.fetch(url, { redirect: 'follow', cache: 'no-store' });
}

/** A running AppImage can be replaced (its mounted image keeps the old file open); relaunch the new one. */
function replaceAppImage(file, target, log) {
  fs.chmodSync(file, 0o755);
  fs.renameSync(file, target);
  log('Installed the new AppImage; relaunching.');
  app.relaunch({ execPath: target, args: relaunchArgs() });
  app.exit(0);
}

async function updateFromRelease(info, splash, log, bundle, stageDir) {
  const result = await prepareReleaseUpdate({
    info,
    stageDir,
    fetchImpl: releaseFetch(),
    log,
    status: splash.status,
  });
  if (result.action === 'none') return true;
  splash.status('Restarting…', result.commit.slice(0, 7));
  if (result.action === 'replace-file') replaceAppImage(result.file, result.target, log);
  else await swapAndRelaunch(result.staged, bundle, log);
  return new Promise(() => {});
}

/**
 * Resolves to true when the app is current (or cannot update) and startup should continue;
 * never resolves when an update was installed, because the process exits to relaunch.
 */
async function updateOnLaunch(info, splash, log) {
  if (info.localBuild === true) {
    log('Keeping this local or company build. Upstream updates are disabled for this bundle.');
    return true;
  }
  const bundle = installedBundle();
  const stageDir = path.join(path.dirname(bundle), '.threatlint-update');
  // Leftovers from the previous update; the old process has exited by the time this one runs.
  const leftovers = [
    `${bundle}.previous`,
    stageDir,
    ...(process.env.APPIMAGE ? [`${process.env.APPIMAGE}${NEW_APPIMAGE}`] : []),
  ];
  for (const leftover of leftovers) {
    try {
      fs.rmSync(leftover, { recursive: true, force: true, maxRetries: 3 });
    } catch (error) {
      log(`Could not remove ${leftover}: ${error.message}`);
    }
  }
  if (process.env.THREATLINT_SKIP_UPDATE === '1') {
    log('Update check explicitly disabled by THREATLINT_SKIP_UPDATE.');
    return true;
  }
  if (process.argv.includes(RELAUNCHED)) {
    log(
      'Continuing with the build just installed; the next normal launch checks for updates again.',
    );
    return true;
  }
  if (process.env.THREATLINT_UPDATE_FROM_SOURCE !== '1')
    return updateFromRelease(info, splash, log, bundle, stageDir);
  return updateFromSource(info, splash, log, bundle, stageDir);
}

/**
 * Gives the checkout the org.json this app carries, for the rebuilt one: the checkout has none, and an
 * app without its team library's project is one that nobody can sign in to.
 */
function keepOrgSettings(source) {
  const installed = path.join(process.resourcesPath, 'org.json');
  if (!fs.existsSync(installed)) return;
  const assets = path.join(source, 'build-assets');
  fs.mkdirSync(assets, { recursive: true });
  fs.copyFileSync(installed, path.join(assets, 'org.json'));
}

/** THREATLINT_UPDATE_FROM_SOURCE=1: rebuild from the latest source (needs Git and Node.js), as before release updates. */
async function updateFromSource(info, splash, log, bundle, stageDir) {
  const runtime = userEnvironment();
  splash.status('Fetching latest Threatlint…', 'Threatlint/threatlint · default branch');
  const source = await prepareSource(path.join(app.getPath('userData'), 'update-source'), {
    env: runtime.env,
    onLine: line => {
      log(line);
      splash.status('Checking for updates…', line.slice(0, 120));
    },
  });
  const current = JSON.parse(
    (await runScript(runtime, source, ['current'])).trim().split('\n').pop(),
  );
  log(
    `Fetched Threatlint/threatlint: installed ${info.fingerprint} (${info.commit}); upstream ${current.fingerprint} (${current.commit}).`,
  );
  if (current.fingerprint === info.fingerprint) return true;
  splash.status('Updating Threatlint…', `${info.commit} → ${current.commit}`);
  keepOrgSettings(source);
  const output = await runScript(runtime, source, ['stage', stageDir], line => {
    log(line);
    splash.status('Updating Threatlint…', line.slice(0, 120));
  });
  const staged = /^STAGED (.+)$/m.exec(output)?.[1];
  if (!staged || !fs.existsSync(staged)) throw new Error('The rebuilt app could not be found');
  splash.status('Restarting…', current.commit);
  await swapAndRelaunch(staged, bundle, log);
  return new Promise(() => {});
}

module.exports = { createSplash, updateOnLaunch, windowsSwapScript, launchWindowsHelper };
