# Restricted Outlook entry point

Run npm ci --include=dev, npm run generate and npm run build from the repository root. Start with node guard/server.mjs over stdio. The original CLI remains unguarded. GUARD_SCOPES retains an existing Outlook and OneDrive consent set behind the adapter. Keep the upstream process, environment and token cache inaccessible to untrusted clients. This adapter does not revoke tokens or protect alternate paths such as forwarding, administrative shells, or direct Graph access.

The default interface lists 20 recent Inbox records (opaque ID, time, attachment flag). Other folders are excluded. Without GUARD_CLASSIFIER_PYTHON even an eligible ID returns a review flag without fetching its body. With a worker, a matching folder and low spam score are required. Ambiguous markup, attachments and missing scores are withheld. HTML filtering is conservative and incomplete. Treat every classification as untrusted.

Classification is opt-in. GUARD_CLASSIFIER_PYTHON must be an absolute path to a trusted Linux Python 3 interpreter with ctypes and libseccomp.so.2. The old socket setting is ignored. Run the synthetic tests on the target runtime first. A fresh interpreter starts with an empty environment and isolated startup, then installs a default-kill syscall filter before reading text. Only stdin reads, stdout writes, brk and exit are allowed. A single byte encodes a keyword hint (meeting, invoice, support or other). All results require review. No model, tools, URLs or attachment processing are involved. A malicious sender can influence a label. Never use one to authorize an action. Invalid output, sandbox failure or timeout withholds the result.

The credentialed adapter still parses HTML. Only use a separately managed service identity with immutable code, interpreter and configuration, and a private token cache inaccessible to clients. Do not enable classification on a shared writable installation. Keep the upstream process restricted to the intended account. Remove GUARD_CLASSIFIER_PYTHON and restart to revert to metadata only.

Leave writes disabled unless the deployment has independent access controls. The approval endpoint requires GUARD_ENABLE_APPROVALS=1 in a separate deployment with classification disabled. GUARD_PUBLIC_KEY is an Ed25519 public key file, GUARD_STATE a durable private replay directory and GUARD_AUDIENCE a unique identifier for a single fixed account and deployment. The owner must independently review and sign the exact UTF-8 JSON string with audience, nonce (UUID), expires (Unix milliseconds within two minutes), action and args. Signature encoding is base64. Never expose signing credentials to a model. Account switching, writable guard files, resetting replay state or replacing keys invalidates this trust boundary. Audit events go to stderr without message contents.

Run TEST_PYTHON=/absolute/path/to/python3 node --test guard/*.test.mjs from the repository root. Tests use synthetic messages, a substitute upstream and ephemeral test keys. They require no mailbox access. The smoke script is separate and its --live option reads real metadata.

## Optional Pi-AI reader

The default guard needs no AI package, account or model. The restricted entry point handles recent Inbox IDs only. Before requesting a body it validates folder membership, attachment status and spam headers, then validates them again on the body response. Unverified IDs, missing or conflicting spam scores and known Junk/phishing signals cause a warning without model access. The original CLI and mail forwarded outside this guard are outside its coverage. HTML filtering is deliberately conservative and can withhold legitimate messages.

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

Use read-screened-mail with a listed messageId and task summary, invoice or date. The short-lived reader gets no Graph credentials, agent history or tools. This is a separate model request, not an OS security boundary against a host administrator. No writes are advertised in AI mode. Reader failure withholds the result. Treat even validated summaries as untrusted data. A low-risk assessment cannot authorize an action or guarantee safety.

Run offline tests with TEST_PYTHON pointing to a Linux Python with libseccomp and `node --test guard/*.test.mjs guard/reader/pi.test.mjs`. They simulate Microsoft and model responses, including the OAuth exchange and refresh. No real account is required.
