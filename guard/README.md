# Restricted Outlook entry point

Run npm ci --include=dev, npm run generate and npm run build from the repository root. Start with node guard/server.mjs over stdio. The original CLI remains unguarded. GUARD_ENTRY can point to an existing trusted installation instead of a local build. GUARD_SCOPES retains an existing Outlook and OneDrive consent set behind the adapter. Keep the upstream process, environment and token cache inaccessible to untrusted clients. This adapter does not revoke tokens or protect alternate paths such as forwarding, administrative shells, or direct Graph access.

The default interface lists 20 recent Inbox records (opaque ID, time, attachment flag). Other folders are excluded. Without GUARD_SOCKET even an eligible ID returns a review flag without fetching its body. With a worker, a matching folder and low spam score are required. Ambiguous markup, attachments and missing scores are withheld. HTML filtering is conservative and incomplete. Treat every classification as untrusted.

GUARD_SOCKET is a trusted Unix broker endpoint for an independently isolated classifier. It receives one bounded JSON line containing text and must return one line with category (meeting, invoice, support, other) and boolean needsReview. No free text can return. Provision isolation separately. No classifier, attachment parser or signing service ships here.

Leave writes disabled unless the deployment has independent access controls. GUARD_PUBLIC_KEY is an Ed25519 public key file, GUARD_STATE a durable private replay directory and GUARD_AUDIENCE a unique identifier for a single fixed account and deployment. The owner must independently review and sign the exact UTF-8 JSON string with audience, nonce (UUID), expires (Unix milliseconds within two minutes), action and args. Signature encoding is base64. Never expose signing credentials to a model. Account switching, writable guard files, resetting replay state or replacing keys invalidates this trust boundary. Audit events go to stderr without message contents.

Run node --test guard/policy.test.mjs and node guard/smoke.mjs. Add --live to the smoke command only for an authorized metadata read.
