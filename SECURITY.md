# Security policy

## Supported versions

Kigi is in early development. Security fixes go into the latest release and the `main` branch.

| Version | Supported |
| ------- | --------- |
| 0.1.x   | Yes       |

## Reporting a vulnerability

Please do not open a public issue, pull request or discussion for a security problem.

Report it privately through GitHub: open the **Security** tab of this repository and choose **Report a vulnerability**. Include:

- the Kigi version or commit,
- the deployment type (binary, container image or Kubernetes) and relevant configuration, with secrets removed,
- the steps to reproduce and the impact you observed.

You will receive an acknowledgement. We work with you on a fix and agree on a disclosure date before details become public.

## Scope

In scope:

- authentication and session handling (local login, OIDC, API keys, CSRF),
- authorization between users, policies, admin endpoints and MCP tool access,
- secret storage, key handling and the audit log,
- outbound request controls (network scopes and address checks),
- quota and budget enforcement,
- the container image and the Kubernetes manifest in this repository.

Out of scope:

- vulnerabilities in upstream model servers, cloud providers or MCP servers,
- findings that require the master key or control of the host Kigi runs on,
- denial of service through volume alone, without a specific flaw in Kigi.

## Security controls

Kigi is a single process with a SQLite database. The controls below are part of the default build.

### Secrets and keys

- A 32-byte master key comes from `KIGI_MASTER_KEY` or from `crypto.master_key_file`. Kigi creates the file with mode `0600` on first start and refuses a key file that is a symlink, not a regular file, owned by another user or accessible by group or others.
- Stored secrets (backend API keys, MCP server credentials, OIDC client secrets and search provider keys) are encrypted with AES-256-GCM under a data encryption key. That key is wrapped with a hybrid X25519 and ML-KEM envelope (`crypto.kem_level`). Subkeys are derived from the master key with HKDF-SHA-512.
- Stored secrets are write-only in the API and never returned in responses. Changing the destination or kind of a backend requires its secret to be entered again.
- Key material is zeroed in memory when dropped.

### Identity and access

- Local passwords are hashed with Argon2id. Five failed logins lock an account for 15 minutes.
- Single sign-on uses OpenID Connect with the authorization code flow and PKCE. Group claims map users to the admin role, to policies, and can restrict who may log in.
- Local login can be limited to administrators (`auth.local_login = "admin_only"`) or turned off (`"disabled"`).
- API keys carry scopes (`inference`, `mcp`), an expiry and rotation with a grace period. Kigi stores only an HMAC-SHA-256 digest of each key.
- Browser sessions and API keys never cross planes: the console accepts session cookies only, and `/v1/*` and `/mcp` accept API keys only.
- Sessions expire after inactivity and after an absolute lifetime. Cookies are `HttpOnly` and `SameSite`, and `Secure` when users reach Kigi over HTTPS. State-changing requests require a CSRF token and a matching `Origin`.

### Outbound requests

- Every backend, MCP server, search provider and OIDC issuer has a network scope: `loopback`, `private` or `public`. Addresses are checked after DNS resolution, so a name cannot point a target outside its scope.
- Link-local and cloud metadata addresses, multicast and Kigi's own listener are always blocked.
- Upstream error messages are scrubbed of credentials before they reach clients or logs.

### MCP tools

- An administrator approves each upstream MCP tool. The approval is bound to a hash of the reviewed tool definition and to the endpoint of its server. A tool whose definition or endpoint changes needs a new approval.
- In Lite Chat, a tool that needs approval runs only the call the user reviewed and approved. The MCP gateway checks the `Host` and `Origin` headers.
- stdio MCP servers can only be defined in the configuration file, stay off unless `mcp.enable_stdio = true`, and never inherit Kigi's environment.

### Audit log

- Admin actions and login events are appended to a BLAKE3 hash chain, and every entry is signed with ML-DSA-65.
- The database rejects deletes on the audit table. A checkpoint file next to the database (`<db>.audit-head`) detects truncation.
- `kigi crypto verify-audit` checks the whole chain and every signature.

### HTTP hardening

- Strict Content Security Policy and security headers on the console, and HSTS when users reach Kigi over HTTPS.
- Plain HTTP on a non-loopback address is refused unless `server.allow_insecure_http = true` is set for a TLS-terminating proxy.
- Forwarded client addresses are only read from peers listed in `server.trusted_proxies`.
- Request headers must arrive within 15 seconds and request bodies must not stall for more than 30 seconds. Body sizes are limited per route.
- The Prometheus listener only binds to loopback addresses.

## Deployment recommendations

- Keep the master key in a secret manager or a Kubernetes Secret, and back it up. Without it, stored secrets cannot be decrypted.
- Terminate TLS in Kigi (`[tls]`) or in a reverse proxy. With a proxy, set `server.public_url` to the `https://` URL and list only the proxy in `server.trusted_proxies`.
- Give each backend the narrowest network scope that works.
- Run the container image as provided: non-root (uid 65532), read-only root filesystem, no added capabilities.
- Verify the audit log regularly, from the security page of the admin console or with `kigi crypto verify-audit` while the server is stopped.
