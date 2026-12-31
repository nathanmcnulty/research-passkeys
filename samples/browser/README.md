# Chromium portal sign-in

`sign-in-with-software-passkey.mjs` loads a software passkey into Chromium's virtual authenticator and signs in to a Microsoft portal. It is a browser ceremony, separate from the PowerShell and Python clients that build an assertion and return a cookie or token.

The sample was exercised against the Entra admin center (`https://entra.microsoft.com`) and Microsoft Defender (`https://security.microsoft.com`) with a credential whose relying party is `login.microsoft.com`.

## Run

Start Chromium with remote debugging, then attach. An existing DevTools endpoint works too.

```bash
npm install playwright
node sign-in-with-software-passkey.mjs \
  --key ./credential.json \
  --url https://entra.microsoft.com \
  --cdp ws://127.0.0.1:9222/devtools/browser/<id>
```

`--devtools-active-port` accepts the `DevToolsActivePort` file Chromium writes when it is started with `--remote-debugging-port=0`. On the Paseo hosts that file is `~/.local/share/paseo-browser/profile/DevToolsActivePort`, written by `paseo-browser.service`; start it with `systemctl --user start paseo-browser.service` if the file is absent.

```bash
node sign-in-with-software-passkey.mjs \
  --key ~/.passkeys/<account>.browser.json \
  --url https://security.microsoft.com \
  --devtools-active-port ~/.local/share/paseo-browser/profile/DevToolsActivePort
```

The same invocation works for any portal that redirects through `login.microsoft.com`: `https://entra.microsoft.com`, `https://admin.microsoft.com`, `https://security.microsoft.com`, `https://purview.microsoft.com`. Change only `--url`.

## For agents

Use this sample when a task needs an authenticated Microsoft portal session and no human is available to approve a device code or a push. It is the approved path: the credential is an enrolled passkey, so the sign-in is a normal WebAuthn assertion, not an MFA bypass. Read `--key` and `--url` from the task or from the local passkey directory, never invent them, and keep credential and counter files out of output.

The credential JSON uses the login credential contract: `credentialId`, `userHandle`, `privateKey` (PKCS#8 PEM), a relying party (`relyingParty` or `rpId`), and an account name (`username`, `userName`, or `userPrincipalName`). The script reads the account name from the file. It prints that name, the relying party, and the final origin and path. It does not print the private key, cookies, or query strings.

The script opens a new browser context, so it does not reuse an existing portal session, and it closes that context when it finishes. `browser.close()` disconnects from a browser that was already running.

## Authenticator settings

Entra's WebAuthn request sets `userVerification` to `required`. The virtual authenticator reports user verification as supported and already satisfied. With both of those off, Chromium returns `NotAllowedError` and does not sign.

The tested authenticator is CTAP2 on the internal transport, with a resident credential, large blob support off, and backup eligibility and backup state off. Presence is simulated automatically. After the username is submitted, Entra may call WebAuthn directly. If the password page appears, the script chooses "Sign in another way" and then "Face, fingerprint, PIN or security key".

## Signature counter

Entra stores the signature counter after it accepts a non-zero value. A later assertion at an equal or lower counter fails with `AADSTS135017`. The sample stores the last counter from the virtual authenticator in `<credential file>.browser-counter`, mode `0600`, and reads it on the next run. Keep that file next to the credential. The sample does not rewrite the credential JSON.

Clients that always resend `signCount` 0, including the PowerShell login command when the field is absent, are rejected after the first non-zero browser assertion. Those clients need to send a greater counter and persist it.

## Limits

This is an experimental virtual authenticator, not a FIDO-certified device. The verified flag is asserted by the sample. Run it only with a credential and tenant you are allowed to sign in to. Do not commit credential files or browser-counter files.
