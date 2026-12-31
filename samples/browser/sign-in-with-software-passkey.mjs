// Sign a local software passkey into a Microsoft portal through Chromium's virtual authenticator.
//
//   npm install playwright
//   node sign-in-with-software-passkey.mjs \
//     --key ./credential.json \
//     --url https://entra.microsoft.com \
//     --cdp ws://127.0.0.1:9222/devtools/browser/<id>
//
// Chromium can also be attached through the DevToolsActivePort file it writes with
// --remote-debugging-port=0: pass --devtools-active-port <path>.

import { createPrivateKey } from 'node:crypto';
import { readFile, writeFile } from 'node:fs/promises';
import { chromium } from 'playwright';

const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

function arg(name, fallback) {
  const index = process.argv.indexOf(name);
  if (index === -1) return fallback;
  const value = process.argv[index + 1];
  if (!value || value.startsWith('--')) throw new Error(`Missing value for ${name}`);
  return value;
}

function base64UrlToBase64(value) {
  const normalized = String(value).replace(/-/g, '+').replace(/_/g, '/').replace(/=+$/g, '');
  return normalized + '='.repeat((4 - (normalized.length % 4)) % 4);
}

function pkcs8Base64(pem) {
  const der = createPrivateKey(pem).export({ type: 'pkcs8', format: 'der' });
  return Buffer.from(der).toString('base64');
}

function accountName(record) {
  return record.username || record.userName || record.userPrincipalName;
}

function redact(value) {
  return String(value).replace(/https?:\/\/\S+/g, '[url]');
}

function counterPath(keyPath) {
  return `${keyPath}.browser-counter`;
}

async function readCounter(keyPath, record) {
  const fromRecord = Number.isInteger(record.signCount) ? record.signCount : 0;
  try {
    const stored = Number((await readFile(counterPath(keyPath), 'utf8')).trim());
    if (Number.isInteger(stored) && stored >= 0) return Math.max(fromRecord, stored);
  } catch {
    // The first browser sign-in for this file has no saved counter yet.
  }
  return fromRecord;
}

async function writeCounter(keyPath, count) {
  await writeFile(counterPath(keyPath), `${count}\n`, { mode: 0o600 });
}

async function connectBrowser() {
  const endpoint = arg('--cdp', '');
  if (endpoint) return chromium.connectOverCDP(endpoint);
  const portFile = arg('--devtools-active-port', '');
  if (!portFile) throw new Error('Pass --cdp or --devtools-active-port.');
  const [port, path] = (await readFile(portFile, 'utf8')).trim().split('\n');
  if (!/^\d{1,5}$/.test(port) || !/^\/devtools\/browser\/[a-f0-9-]+$/.test(path)) {
    throw new Error('DevToolsActivePort does not contain a local browser endpoint.');
  }
  return chromium.connectOverCDP(`ws://127.0.0.1:${port}${path}`);
}

export async function loadSoftwarePasskey(page, record, options = {}) {
  const rpId = record.relyingParty || record.rpId;
  const username = accountName(record);
  if (!rpId || !record.credentialId || !record.privateKey || !record.userHandle || !username) {
    throw new Error('Passkey file is missing rpId, credentialId, privateKey, userHandle, or username.');
  }

  const client = await page.context().newCDPSession(page);
  const status = { asserted: 0 };
  client.on('WebAuthn.credentialAsserted', () => {
    status.asserted += 1;
  });
  await client.send('WebAuthn.enable', { enableUI: false });
  const { authenticatorId } = await client.send('WebAuthn.addVirtualAuthenticator', {
    options: {
      protocol: 'ctap2',
      transport: options.transport || 'internal',
      hasResidentKey: true,
      hasUserVerification: true,
      hasLargeBlob: false,
      isUserVerified: true,
      automaticPresenceSimulation: true,
      defaultBackupEligibility: false,
      defaultBackupState: false,
    },
  });
  await client.send('WebAuthn.addCredential', {
    authenticatorId,
    credential: {
      credentialId: base64UrlToBase64(record.credentialId),
      isResidentCredential: true,
      rpId,
      privateKey: pkcs8Base64(record.privateKey),
      userHandle: base64UrlToBase64(record.userHandle),
      signCount: options.signCount ?? 0,
    },
  });
  return { authenticatorId, client, rpId, username, status, signCount: options.signCount ?? 0 };
}

export async function currentSignCount(loaded) {
  let count = loaded.signCount;
  const listed = await loaded.client.send('WebAuthn.getCredentials', { authenticatorId: loaded.authenticatorId });
  for (const credential of listed.credentials || []) {
    if (Number.isInteger(credential.signCount)) count = Math.max(count, credential.signCount);
  }
  return count;
}

async function bodyText(page) {
  return page.locator('body').innerText({ timeout: 5000 }).catch(() => '');
}

async function clickFirst(page, names) {
  for (const name of names) {
    const target = page.getByRole('button', { name, exact: false }).or(page.getByRole('link', { name, exact: false })).first();
    if (await target.isVisible().catch(() => false) && await target.isEnabled().catch(() => false)) {
      try {
        await target.click({ timeout: 4000 });
        return String(name);
      } catch (error) {
        return `click-error:${redact(error.message).split('\n')[0]}`;
      }
    }
  }
  return null;
}

function safeUrl(value) {
  const parsed = new URL(value);
  return `${parsed.origin}${parsed.pathname}`;
}

function loginHost(host) {
  return /login\.(microsoftonline|microsoft)\.com$/.test(host) || host === 'login.live.com';
}

async function signIn(page, username, url) {
  const targetHost = new URL(url).host;
  await page.goto(url, { waitUntil: 'load', timeout: 45000 });
  const actions = [];
  let submitted = false;
  let otherWayClicked = false;
  let passkeyClicked = false;
  let shellSeen = 0;
  const deadline = Date.now() + 70000;
  while (Date.now() < deadline) {
    const urlNow = page.url();
    const text = await bodyText(page);
    const parsedNow = new URL(urlNow);
    const host = parsedNow.host;
    const stillSigningIn = loginHost(host) || /^\/auth\/login/.test(parsedNow.pathname);
    // A portal may redirect to a sibling host (admin.microsoft.com -> admin.cloud.microsoft),
    // so accept any non-login host once the app shell has been stable for a moment.
    if (host && !stillSigningIn && (host === targetHost || text.length > 200)) {
      if (!shellSeen) shellSeen = Date.now();
      if (host !== targetHost || Date.now() - shellSeen > 3000) {
        return { signedIn: true, url: safeUrl(urlNow), actions, redirectedTo: host === targetHost ? undefined : host };
      }
    }
    const email = page.getByRole('textbox', { name: /email, phone/i }).or(page.locator('input[name="loginfmt"]')).first();
    if (!submitted && await email.isVisible().catch(() => false)) {
      await email.fill(username);
      const next = await clickFirst(page, [/^Next$/i]);
      if (next) actions.push(next);
      submitted = true;
      await sleep(1000);
      continue;
    }
    if (submitted && !otherWayClicked && /sign in another way/i.test(text)) {
      const action = await clickFirst(page, [/sign in another way/i]);
      if (action) {
        actions.push('sign-in-another-way');
        otherWayClicked = true;
        await sleep(1000);
        continue;
      }
    }
    if (/stay signed in/i.test(text)) {
      const action = await clickFirst(page, [/^Yes$/i]);
      if (action) {
        actions.push('stay-signed-in');
        await sleep(1000);
        continue;
      }
    }
    if (submitted && !passkeyClicked && /face, fingerprint, pin or security key/i.test(text)) {
      const action = await clickFirst(page, [/face, fingerprint, pin or security key/i]);
      if (action) {
        actions.push('passkey');
        passkeyClicked = true;
      }
    }
    if (/couldn.t sign you in|sign-in failed|AADSTS|something went wrong/i.test(text)) {
      return { signedIn: false, url: safeUrl(urlNow), actions, hint: text.slice(0, 240) };
    }
    await sleep(500);
  }
  const text = await bodyText(page);
  return { signedIn: false, url: safeUrl(page.url()), actions, hint: text.slice(0, 240) };
}

async function main() {
  const keyPath = arg('--key', '');
  const url = arg('--url', 'https://entra.microsoft.com');
  if (!keyPath) throw new Error('Pass --key /path/to/credential.json');
  const record = JSON.parse(await readFile(keyPath, 'utf8'));
  const browser = await connectBrowser();
  const context = await browser.newContext();
  await context.clearCookies();
  const page = await context.newPage();
  try {
    const signCount = await readCounter(keyPath, record);
    const loaded = await loadSoftwarePasskey(page, record, { transport: arg('--transport', 'internal'), signCount });
    let result;
    try {
      result = await signIn(page, loaded.username, url);
    } finally {
      if (loaded.status.asserted > 0) await writeCounter(keyPath, await currentSignCount(loaded));
    }
    console.log(JSON.stringify({
      rpId: loaded.rpId,
      username: loaded.username,
      asserted: loaded.status.asserted,
      ...result,
    }));
    if (!result.signedIn) process.exitCode = 2;
  } finally {
    await context.close().catch(() => {});
    await browser.close().catch(() => {});
  }
}

const invokedDirectly = process.argv[1] && import.meta.url.endsWith(process.argv[1].replaceAll('\\', '/'));
if (invokedDirectly) {
  main().catch((error) => {
    console.error(redact(error.stack || error.message));
    process.exit(1);
  });
}
