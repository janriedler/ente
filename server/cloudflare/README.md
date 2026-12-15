# Ente on Cloudflare – experimental backend

Standalone TypeScript Pages Functions in this directory. The Go server and official apps elsewhere in this fork are unchanged. This is a new installation, with no PostgreSQL data imported.

## Deployment

- Use Node 22.16, run npm install and npm test here. The build runs tests against in-memory SQLite and a mock bucket before publishing.
- Apply schema.sql to D1 before the first deployment. Apply subsequent migrations separately before deploying dependent code.
- Pages Git integration: main branch, root server/cloudflare, command npm run build, output public. Bind DB to D1 and MEDIA to private R2. Set ACCESS_CODE as an encrypted production secret. Keep previews disabled.
- Use the production HTTPS origin as the custom server endpoint. GET /ping must return message pong. Only use disposable test data while validating clients.

## Security and scope

No outgoing email. A shared registration code does not establish mailbox ownership. Anyone with it can register arbitrary unused addresses, consume billable resources or retrieve existing encrypted key bundles for offline password guessing. Use unique strong passwords. Rotating ACCESS_CODE does not revoke sessions. Do not expose this service as a public sign-up platform. Session tokens are hashed in D1. Returning users receive a classical NaCl sealed token. The code only verifies SRP enrollment. It does not enable password-only SRP login. No PQ login, passkeys, key changes, recovery, sharing, or independent audit.

Encrypted media is transferred through temporary bearer URLs. Do not log URLs or request bodies. No account or aggregate storage cap is enforced. Clients require a numeric subscription storage field, so the API reports the largest safe integer in bytes. Platform limits still apply. Use the POST upload endpoints for multipart. There is no permanent deletion, abandoned-object cleanup, replication or automatic backup. Failed uploads can incur ongoing storage costs.

Implements a subset of Museum for Photos, including collections, file creation, diffs, trash/restore and encrypted entities. Auth entity routes are experimental. Missing operations include file replacement, AI data and collaboration. No production guarantee or complete client conformance. Before relying on it, test signup, logout, login, a photo and a large video, second-device sync, download and local decryption against the exact client versions in use. Keep the originals.
