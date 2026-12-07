# Kigi

Kigi is a self-hosted LLM proxy and MCP tool gateway for teams. It ships as one binary with an embedded Vue 3 web console and a SQLite database. Local model servers come first. Cloud providers are optional. Transport, stored secrets and the audit log use post-quantum cryptography.

## Features

### One gateway for every client

- OpenAI-compatible API: `/v1/chat/completions`, `/v1/completions`, `/v1/embeddings` and `/v1/models`.
- Anthropic Messages API: `/v1/messages` and `/v1/messages/count_tokens`.
- Stateless MCP gateway on `/mcp`. It exposes the approved tools of every upstream MCP server a user may use.
- Requests are translated between dialects, so an Anthropic client can use an Ollama model and the other way round.

### Local AI first

- Native Ollama support, plus llama.cpp, vLLM, LM Studio and LocalAI through the OpenAI-compatible provider.
- Cloud presets for OpenAI, Azure OpenAI, Anthropic, OpenRouter, Groq, Fireworks, Together and Gemini.
- Local discovery probes the usual ports (Ollama 11434, llama.cpp 8080, vLLM 8000, LM Studio 1234).
- Priority and weighted routing with health checks and circuit breakers. A model is labeled local only when every enabled route goes to a local backend, and such a model never falls back to a cloud backend.

### Identity and access

- Single sign-on with OpenID Connect (authorization code flow with PKCE), group-based admin and policy mapping.
- Local accounts with Argon2id password hashing and lockout.
- Self-service API keys with scopes (`inference`, `mcp`), expiry and rotation with a grace period.
- Role-based admin console. Sessions and API keys never cross planes: the console takes cookies, `/v1/*` and `/mcp` take keys.

### Quotas and cost

- Daily and monthly budgets per policy and per API key, counted in nano-USD and reserved atomically before a request runs.
- Requests-per-minute and tokens-per-minute limits per policy and per key, and concurrency limits per policy and per backend.
- Per-model price tiers, usage history and cost analytics in the console.

### Lite Chat

- Built-in chat for every user with streaming Markdown, collapsible reasoning blocks and saved conversations.
- MCP tool calls show as cards. Tools that need approval wait for the user to approve or reject them.
- Built-in web search tool through SearXNG, Brave or Tavily, proxied by Kigi.

### Post-quantum security

- TLS 1.3 with the hybrid `X25519MLKEM768` key exchange for inbound and outbound connections (`prefer`, `strict_tls13` or `classical`).
- Stored secrets are encrypted with AES-256-GCM under a data encryption key. That key is wrapped with a hybrid X25519 + ML-KEM-768 or ML-KEM-1024 envelope (FIPS 203).
- The audit log is a BLAKE3 hash chain. Every entry is signed with ML-DSA-65 (FIPS 204).

## Quick start

### Build

Requirements: Rust 1.99 or newer and Bun.

```bash
cd frontend
bun install --frozen-lockfile
bun run build
cd ..
cargo build --release
```

The web console in `frontend/dist` is embedded into `target/release/kigi` at build time. Build the frontend first.

The optional `tiktoken` feature counts input tokens with the `cl100k_base` encoding for budget reservations:

```bash
cargo build --release --features tiktoken
```

### Run

```bash
./target/release/kigi serve
```

Kigi listens on `127.0.0.1:8080` by default. On the first start it creates a master key file (`kigi.master.key`, mode 0600) and prints a one-time setup token. Open the console in a browser and enter the token to create the first administrator. The setup wizard then probes for local model servers.

Back up the master key file. Without it, stored secrets cannot be decrypted. You can also pass the key in the `KIGI_MASTER_KEY` environment variable.

### Connect a client

Create an API key in the console under API keys, then point any client at Kigi:

```bash
curl http://127.0.0.1:8080/v1/chat/completions \
  -H "Authorization: Bearer $KIGI_API_KEY" \
  -H "Content-Type: application/json" \
  -d '{"model": "llama3.2", "messages": [{"role": "user", "content": "Hello"}]}'
```

OpenAI SDKs use `http://127.0.0.1:8080/v1` as the base URL. Anthropic SDKs use `http://127.0.0.1:8080`. MCP clients connect to `http://127.0.0.1:8080/mcp` with a key that has the `mcp` scope.

### Command line

```bash
kigi serve [--listen ADDR] [--database FILE] [--web-dir DIR]
kigi admin create <login> [--admin]        # password read from stdin
kigi admin reset-password <login>          # password read from stdin
kigi crypto status                         # TLS, envelope and audit signing status
kigi crypto verify-audit                   # check the hash chain and signatures
```

Every command takes `--config FILE` (or `KIGI_CONFIG`).

### Configuration

Copy `kigi.example.toml` to `kigi.toml` and adjust it. Every key is optional. Environment variables override the file, for example `KIGI__SERVER__LISTEN=127.0.0.1:9000`, and command-line flags override both. Secrets never go in the file: backend API keys come from environment variables named by `api_key_env`, or are entered in the console and stored encrypted.

Plain HTTP on a non-loopback address is refused. Configure `[tls]` or put a TLS-terminating reverse proxy in front of Kigi and set `server.trusted_proxies`.

## Security architecture

- **Key hierarchy.** A 32-byte master key protects the data encryption key through the post-quantum envelope. The master key file must be a regular file owned by the Kigi user and readable by no one else. Key material is erased from memory on drop.
- **Outbound requests.** Every backend, MCP server, search provider and OIDC issuer declares a network scope (`loopback`, `private` or `public`). Addresses are checked after DNS resolution. Link-local and cloud metadata addresses and Kigi's own listeners are always blocked.
- **Secrets stay out of responses and logs.** Stored keys are write-only in the API. Upstream errors are scrubbed of credentials. Request spans record the path only, so OIDC codes and states never reach the log. Changing a backend's destination or kind requires its secret to be entered again.
- **Tool approval.** An administrator approves each MCP tool against the hash of its reviewed definition. A tool whose definition changes upstream needs a new approval. Lite Chat approvals run only the reviewed calls. The MCP gateway checks `Host` and `Origin` headers.
- **Budgets.** Reservations use conservative token and price bounds and are settled when the request ends, also when the client disconnects. A background sweeper settles orphaned reservations and never touches requests still in flight.
- **Slow clients.** Connections must send their request headers within 15 seconds, and a request body read fails after 30 seconds without data. Streaming responses are not affected.
- **Audit log.** Admin and login events are appended to a signed hash chain. The database refuses deletes on the audit table, and a checkpoint file next to the database (`<db>.audit-head`) detects truncation. `kigi crypto verify-audit` checks the whole chain.
- **Web console.** Strict Content Security Policy and security headers, `HttpOnly` and `SameSite` session cookies, CSRF token and `Origin` checks on every change, and HSTS when TLS is on.

## License

Apache-2.0
