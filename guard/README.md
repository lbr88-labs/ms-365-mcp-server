# Outlook mail firewall

Run the built checkout with `node guard/server.mjs` over stdio. This is the guarded entry point. The upstream CLI is unguarded. Use the existing consent set in GUARD_SCOPES. The connection exposes reviewed read operations only. The reader receives no Microsoft credentials or tools. A verdict never authorizes an action.

List and search folders and messages with the usual operations, including custom and nested folders. Listings default to metadata. Request subject or bodyPreview for screened facts, or use get-mail-message or read-mail-text. Each read validates the folder, headers and change key before giving normalized text to the optional reader. The task parameter accepts summary, invoice or date. Results are untrusted. Long inputs are screened in overlapping chunks. Any rejected chunk withholds the entire result. Raw MIME, attachment bytes, expanded results and writes are unavailable. Calendar, contact and drive reads are separate from mail screening.

Junk and spam markers trigger a warning before model access. Only on explicit user direction may a client return the one-use warningToken on get-mail-message for that same message and version within five minutes on the same connection. Never automatically retry a warning. Without a configured reader, bodies stay withheld. Set GUARD_EXCLUDE_TERMS to comma-separated matching terms to withhold before inference. Exclusions and risk classification are best effort. Direct Graph access, forwarded mail and other applications are outside this boundary.

## Releases

Review the comparison and trial merge locally. Preserve the fork version suffix, manual workflows and existing consent. Install locked dependencies at root and guard/reader, generate, build, run npm test and npm run test:guard with TEST_PYTHON pointing to Python 3 with libseccomp available. Run guard/reader/verify.mjs for the selected ChatGPT model. Merge passing changes into main and confirm the remote SHA.

From a trusted checkout run `guard/deploy-main.sh INSTALL_ROOT MAIN_SHA PROBE`. The external probe must accept a release directory and run read-only health tests using the operator’s private configuration. The script stages an archive of the exact remote main commit, rebuilds, runs offline regression tests and probes before and after the atomic current symlink change. A failed post-switch probe restores the previous link. Point the application at current/guard/server.mjs, restart the connection and verify live reads and the expected version. Restore previous and restart if the application fails. Keep credentials outside releases. The older guard/legacy.mjs is retained only for compatibility tests.

## Optional Pi-AI reader

Install the optional package with Node 22.19 or newer from the repository root:

```sh
npm ci --prefix guard/reader --ignore-scripts
export GUARD_AI_DIR="$HOME/.outlook-reader"
export GUARD_AI_MODEL=gpt-5.4-mini
node guard/reader/login.mjs
node guard/reader/verify.mjs
```

Choose a model available to the account. The example uses ChatGPT plan access through Pi's OpenAI provider. Sign in from a private terminal with a browser able to reach 127.0.0.1 port 1455 on the same host. For a remote installation use a private SSH local port forward to that loopback port. Never share callback URLs. Protect the private directory (0700) outside the repository. OAuth credentials are stored locally (0600) and refreshed under an exclusive lock. After abnormal termination, remove a stale refresh.lock directory only after confirming all reader processes have stopped. Disconnect using ChatGPT account controls. The verification command submits four synthetic examples to OpenAI using plan allowance. Review limits and credits in ChatGPT Settings → Usage. No automatic switch to paid API access.

Only after verification, set GUARD_AI_ENABLED=1, GUARD_AI_DIR and GUARD_AI_MODEL on the guard process, then restart. For separately billed use, explicitly set GUARD_AI_AUTH=api_key, GUARD_AI_PROVIDER (openai, google or anthropic), GUARD_AI_MODEL and a protected GUARD_AI_KEY. Never commit secrets. The chosen provider receives eligible normalized email text and the selected task. Verify each provider and model with synthetic data before use. No automatic provider fallback. Remove GUARD_AI_ENABLED and restart to disable.

Run offline tests with TEST_PYTHON pointing to a Linux Python with libseccomp and `node --test guard/*.test.mjs guard/reader/pi.test.mjs`. They simulate Microsoft and model responses, including the OAuth exchange and refresh. No real account is required.
