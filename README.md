<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/kigi-logo-dark.svg">
    <source media="(prefers-color-scheme: light)" srcset="assets/kigi-logo-light.svg">
    <img src="assets/kigi-logo.svg" alt="Kigi" width="320">
  </picture>
</p>

<p align="center">
  A single-binary LLM proxy and MCP tool gateway for teams, written in Rust,<br>
  with local model servers as the first choice.
</p>

<p align="center">
  <a href="https://github.com/St4NNi/kigi/actions/workflows/ci.yml"><img alt="CI" src="https://github.com/St4NNi/kigi/actions/workflows/ci.yml/badge.svg"></a>
  <a href="https://codecov.io/gh/St4NNi/kigi"><img alt="Codecov" src="https://codecov.io/gh/St4NNi/kigi/graph/badge.svg"></a>
  <a href="https://github.com/St4NNi/kigi/releases"><img alt="Release" src="https://img.shields.io/github/v/release/St4NNi/kigi?color=059669"></a>
  <a href="LICENSE"><img alt="License: Apache-2.0" src="https://img.shields.io/badge/license-Apache--2.0-059669"></a>
  <img alt="Rust 1.99 or newer" src="https://img.shields.io/badge/rust-1.99%2B-059669">
  <img alt="Distroless container image" src="https://img.shields.io/badge/container-distroless-059669">
  <img alt="OpenAI, Anthropic and MCP APIs" src="https://img.shields.io/badge/API-OpenAI%20%7C%20Anthropic%20%7C%20MCP-059669">
</p>

Kigi sits between your users and your models. It serves the OpenAI and Anthropic APIs and an MCP gateway from one process, routes requests to local model servers such as Ollama, vLLM and llama.cpp, and falls back to cloud providers only where you allow it. Users sign in with single sign-on, get API keys with quotas and budgets, and can chat in the built-in web console. Everything ships as one binary with an embedded web console and a SQLite database.

## Features

| Area | What Kigi provides |
| --- | --- |
| Client APIs | OpenAI-compatible `/v1/chat/completions`, `/v1/completions`, `/v1/embeddings` and `/v1/models`. Anthropic `/v1/messages` and `/v1/messages/count_tokens`. Requests are translated between dialects, so an Anthropic client can use an Ollama model and the other way round. |
| Local models | Native Ollama support. llama.cpp, vLLM, LM Studio and LocalAI through the OpenAI-compatible provider. Local discovery probes the usual ports during setup. |
| Cloud providers | Presets for OpenAI, Azure OpenAI, Anthropic, OpenRouter, Groq, Fireworks, Together and Gemini. API keys come from environment variables or are stored encrypted. |
| Routing | Priority tiers, preference for backends that already have the model loaded, weighted load spreading, health checks and circuit breakers. A model whose routes are all local never falls back to a cloud backend. The console shows live and average tokens per second and active calls per backend. |
| MCP gateway | A stateless gateway on `/mcp` that exposes the approved tools of every upstream MCP server a user may use. Tool approvals are pinned to the reviewed definition and endpoint. |
| Web search and fetch | A built-in search tool backed by SearXNG, Brave or Tavily, and a built-in `web__fetch_url` tool that reads public HTTPS pages. Kigi makes these calls itself, and administrators can block extra IP and CIDR ranges. |
| Identity | OpenID Connect with PKCE and group mapping, local accounts with Argon2id, and self-service API keys with scopes, expiry and rotation. |
| Quotas and cost | Requests and tokens per minute, concurrency limits, and daily and monthly budgets per policy and per key. Budgets are reserved before a request runs and settled when it ends. Per-model prices and usage analytics. |
| Lite Chat | A chat for every user with streaming Markdown, reasoning blocks, an inline system prompt, saved conversations and MCP tool calls. Tools that need approval wait for the user. |
| Operations | One binary, one SQLite file, a distroless container image, a Kubernetes manifest, JSON logs and optional Prometheus metrics. |

## Architecture

```mermaid
flowchart LR
    subgraph clients["Clients"]
        sdk["OpenAI and Anthropic SDKs"]
        mcpclient["MCP clients"]
        browser["Browser: console and Lite Chat"]
    end
    subgraph kigi["Kigi (single binary)"]
        auth["Sessions, API keys, OIDC"]
        quota["Policies, quotas and budgets"]
        router["Router: priority, health, weights"]
        dialect["Dialect translation"]
        hub["MCP hub: approval and access"]
        store[("SQLite: encrypted secrets, usage, audit log")]
    end
    subgraph upstream["Upstreams"]
        localmodels["Ollama, llama.cpp, vLLM, LM Studio, LocalAI"]
        cloud["OpenAI, Azure OpenAI, Anthropic, OpenRouter and more"]
        tools["MCP servers and web search"]
    end
    sdk --> auth
    mcpclient --> auth
    browser --> auth
    auth --> quota
    quota --> router
    router --> dialect
    dialect --> localmodels
    dialect --> cloud
    quota --> hub
    hub --> tools
    quota -.-> store
```

## Quick start

### Single binary

Requirements: Rust 1.99 or newer, [Bun](https://bun.sh), a C toolchain and CMake.

```bash
cd frontend
bun install --frozen-lockfile
bun run build
cd ..
cargo build --release --locked
./target/release/kigi serve
```

The web console in `frontend/dist` is embedded into the binary at build time, so build it first. The optional `tiktoken` feature (`cargo build --release --features tiktoken`) counts input tokens with the `cl100k_base` encoding for budget reservations.

Kigi listens on `127.0.0.1:8080`. On the first start it creates a master key file (`kigi.master.key`, mode `0600`) and prints a one-time setup token. Open `http://127.0.0.1:8080/`, enter the token and create the first administrator. The setup wizard then probes for local model servers.

Back up the master key. Without it, stored secrets cannot be decrypted. You can also pass the key in the `KIGI_MASTER_KEY` environment variable (64 hex characters or base64 of 32 bytes).

### Container image

Prebuilt images are published to `ghcr.io/st4nni/kigi` on each release, or you can build locally from the `Dockerfile`. The `Dockerfile` builds the web console and the release binary, and copies the binary into `gcr.io/distroless/cc-debian12:nonroot`. The runtime image has no shell and no package manager, and runs as uid and gid 65532. Data lives in the `/data` volume.

```bash
docker build -t kigi:latest .

# Generate the master key once and keep it in your secret manager.
export KIGI_MASTER_KEY="$(openssl rand -hex 32)"

docker run -d --name kigi \
  -p 127.0.0.1:8080:8080 \
  -e KIGI_MASTER_KEY \
  -e KIGI__SERVER__ALLOW_INSECURE_HTTP=true \
  -v kigi-data:/data \
  kigi:latest

docker logs kigi    # shows the one-time setup token
```

The image sets `KIGI__SERVER__LISTEN=0.0.0.0:8080`, `KIGI__DATABASE__PATH=/data/kigi.db` and `KIGI__CRYPTO__MASTER_KEY_FILE=/data/kigi.master.key`. Kigi refuses plain HTTP on a non-loopback address unless TLS is configured or `server.allow_insecure_http` is set. The example above publishes the port on the host's loopback address only. Put a TLS-terminating proxy in front of it, or serve HTTPS from the container:

```bash
docker run -d --name kigi \
  -p 8443:8443 \
  -e KIGI_MASTER_KEY \
  -e KIGI__SERVER__LISTEN=0.0.0.0:8443 \
  -e KIGI__SERVER__PUBLIC_URL=https://kigi.example.com:8443 \
  -e KIGI__TLS__CERT_PATH=/tls/fullchain.pem \
  -e KIGI__TLS__KEY_PATH=/tls/privkey.pem \
  -v /etc/kigi/tls:/tls:ro \
  -v kigi-data:/data \
  kigi:latest
```

The certificate and key files must be readable by uid 65532. To use a configuration file, mount it and pass it to `serve`, for example `-v ./kigi.toml:/etc/kigi/kigi.toml:ro` and `kigi:latest serve --config /etc/kigi/kigi.toml`.

Without `KIGI_MASTER_KEY`, Kigi creates `/data/kigi.master.key` in the volume on the first start. Back up the volume in that case.

### Kubernetes

[`deploy/kubernetes/kigi.yaml`](deploy/kubernetes/kigi.yaml) runs Kigi behind an Ingress controller that terminates TLS. It contains a namespace with the `restricted` Pod Security Standard, a ConfigMap with `kigi.toml`, a PersistentVolumeClaim, a single-replica Deployment, a Service and an ingress-nginx example.

```bash
kubectl create namespace kigi
kubectl -n kigi create secret generic kigi-master-key \
  --from-literal=master-key="$(openssl rand -hex 32)"
# Edit the image, host names and trusted_proxies in the manifest first.
kubectl apply -f deploy/kubernetes/kigi.yaml
kubectl -n kigi logs deploy/kigi    # shows the one-time setup token
```

Notes on the manifest:

- SQLite holds an exclusive lock on the database, so the Deployment runs one replica with the `Recreate` strategy.
- The master key comes from a Secret through `KIGI_MASTER_KEY`. Kigi refuses a key file that is a symlink, and Secret volumes mount files through symlinks. The Secret is kept out of the manifest, so `kubectl apply` never replaces the key.
- The pod runs as uid 65532 with a read-only root filesystem, no capabilities, no privilege escalation and the `RuntimeDefault` seccomp profile.
- The Ingress disables response buffering for server-sent events and allows long read timeouts, because local models can take minutes to load.
- The ConfigMap sets `public_url`, `trusted_proxies` and `allow_insecure_http = true`, because TLS ends at the Ingress.

### Connect a client

Create an API key in the console under **API keys**, then point any client at Kigi:

```bash
curl https://kigi.example.com/v1/chat/completions \
  -H "Authorization: Bearer $KIGI_API_KEY" \
  -H "Content-Type: application/json" \
  -d '{"model": "llama3.2", "messages": [{"role": "user", "content": "Hello"}]}'
```

| Client | Setting |
| --- | --- |
| OpenAI SDKs and tools | Base URL `https://kigi.example.com/v1`, API key as the bearer token |
| Anthropic SDKs and tools | Base URL `https://kigi.example.com`, API key in `x-api-key` or as the bearer token |
| MCP clients | Streamable HTTP endpoint `https://kigi.example.com/mcp`, with a key that has the `mcp` scope |

## Configuration

Copy [`kigi.example.toml`](kigi.example.toml) to `kigi.toml` and adjust it. Every key is optional and the file documents the defaults. Kigi reads `./kigi.toml` when it exists, or the file given with `--config` or `KIGI_CONFIG`.

Environment variables override the file and command-line flags override both. Any key can be set as `KIGI__<SECTION>__<KEY>`, for example `KIGI__SERVER__LISTEN=127.0.0.1:9000`. The list keys `server.trusted_proxies`, `oidc.scopes`, `oidc.admin_groups` and `oidc.allowed_groups` take comma-separated values.

Secrets never go in the file. Backend API keys come from environment variables named by `api_key_env`, or are entered in the console and stored encrypted.

### Model servers on the LAN

Every outbound target has a network scope. Model servers on other machines in your network need `network_scope = "private"`:

```toml
# Two Ollama nodes in the same priority tier share the load by weight.
[backends.static.gpu-node-1]
kind = "ollama"
base_url = "http://192.168.10.21:11434"
network_scope = "private"
priority = 10

[backends.static.gpu-node-2]
kind = "ollama"
base_url = "http://192.168.10.22:11434"
network_scope = "private"
priority = 10
weight = 2

# vLLM with an explicit model list. Leave models empty to discover them.
[backends.static.vllm]
kind = "openai_compat"
preset = "vllm"
base_url = "http://192.168.10.30:8000/v1"
network_scope = "private"
priority = 10
models = ["Qwen/Qwen3-32B"]

# llama.cpp on another host.
[backends.static.llamacpp]
kind = "openai_compat"
preset = "llamacpp"
base_url = "http://192.168.10.31:8081/v1"
network_scope = "private"
priority = 20

# A cloud backend in a later tier. Only models that also have a route here
# can fall back to it.
[backends.static.openai]
kind = "openai_compat"
preset = "openai"
base_url = "https://api.openai.com/v1"
network_scope = "public"
api_key_env = "OPENAI_API_KEY"
priority = 200
```

| Scope | Allowed destinations |
| --- | --- |
| `loopback` | `127.0.0.0/8` and `::1` (the default for static backends) |
| `private` | RFC 1918, CGNAT `100.64.0.0/10`, ULA `fc00::/7` and loopback |
| `public` | Globally routable addresses only |

Link-local addresses, cloud metadata endpoints, multicast and Kigi's own listener are always blocked. Addresses are checked after DNS resolution.

When several backends serve a model with the same name, each becomes a route of that model. Kigi tries the lowest `priority` tier first, prefers backends that already have the model loaded, and spreads the rest by `weight`. Backends can also be added and changed in the console under **Backends and local AI**.

### Single sign-on and quotas

```toml
[server]
public_url = "https://kigi.example.com"

[oidc]
enabled = true
provider_name = "Company login"
issuer_url = "https://login.example.com/realms/main"
client_id = "kigi"
client_secret_env = "KIGI_OIDC_CLIENT_SECRET"
groups_claim = "groups"
# Members of these groups become administrators on login.
admin_groups = ["kigi-admins"]
# Only members of these groups may log in.
allowed_groups = ["kigi-users", "kigi-admins"]

[auth]
# Users sign in through single sign-on only.
local_login = "disabled"
```

Register `https://kigi.example.com/auth/oidc/callback` as the redirect URI at your identity provider. `groups_claim` also accepts a dotted path such as `realm_access.roles`.

Quotas are attached to policies. Create policies under **Users and quotas** with model patterns, requests and tokens per minute, concurrency, maximum output tokens, daily and monthly budgets and MCP access. Then map identity provider groups to policies under **OIDC and authentication**. When a user is in several mapped groups, the first group in name order wins.

API keys can have a maximum lifetime. Set a global limit for every policy under **Users and quotas**, on the **Policies** tab, or seed it with `api_key_max_ttl_secs` in `[auth]` (in seconds, for example `15552000` for six months). A policy can set a shorter limit. The tighter limit applies to new and rotated keys, and keys created without an expiry get the limit as their lifetime. Existing keys keep their expiry until they are rotated.

The `[oidc]` section seeds the settings on the first start. Once an administrator saves single sign-on settings in the console, the stored settings take precedence.

`local_login` accepts `enabled`, `admin_only` and `disabled`. Before you disable local login, sign in once through single sign-on with an account in `admin_groups`. `admin_only` keeps a local administrator account for emergencies.

### MCP servers and web search

Add HTTP MCP servers in the console under **MCP and tools**. Kigi lists their tools, and an administrator approves each tool and grants access per policy. An approval is pinned to the reviewed tool definition and the server endpoint, so a tool that changes upstream needs a new approval. Users reach the approved tools in Lite Chat and through the `/mcp` gateway:

```json
{
  "mcpServers": {
    "kigi": {
      "type": "http",
      "url": "https://kigi.example.com/mcp",
      "headers": { "Authorization": "Bearer kigi_..." }
    }
  }
}
```

stdio MCP servers start local processes. They can only be defined in the configuration file, stay off unless `enable_stdio = true`, and never inherit Kigi's environment:

```toml
[mcp]
enable_stdio = true

[mcp.stdio.filesystem]
command = "/usr/local/bin/mcp-server-filesystem"
args = ["/srv/shared-docs"]
display_name = "Shared documents"
env = { PATH = "/usr/local/bin:/usr/bin" }
```

The distroless image contains no other executables, so use HTTP MCP servers in containers.

Web search is configured under **MCP and tools** as well. Choose SearXNG (no key), Brave or Tavily, set the base URL and its network scope (`private` for a SearXNG instance on your LAN), and grant the built-in search tool to the policies that should use it. Kigi calls the provider itself, so clients never see the provider key.

The built-in web fetch tool (`web__fetch_url`) is configured on the same page. It fetches public HTTPS pages and returns readable text. Loopback, private, link-local and cloud metadata addresses are always blocked, and administrators can add further IP addresses or CIDR ranges, an optional domain allowlist and a domain blocklist. Every redirect hop is checked again.

### TLS and reverse proxies

Kigi can serve HTTPS itself with rustls, or run as plain HTTP behind a reverse proxy or Kubernetes Ingress.

Built-in HTTPS:

```toml
[server]
listen = "0.0.0.0:8443"
public_url = "https://kigi.example.com:8443"

[tls]
cert_path = "/etc/kigi/tls/fullchain.pem"
key_path = "/etc/kigi/tls/privkey.pem"
# Lowest accepted version: "1.2" (default) or "1.3".
min_version = "1.3"
```

Behind a reverse proxy or Ingress that terminates TLS:

```toml
[server]
listen = "0.0.0.0:8080"
public_url = "https://kigi.example.com"
# TLS ends at the proxy.
allow_insecure_http = true
# Only the proxy may set X-Forwarded-For and Forwarded.
trusted_proxies = ["10.0.0.0/8"]
```

When the proxy runs on the same host, keep `listen = "127.0.0.1:8080"`. Then `allow_insecure_http` is not needed, and `trusted_proxies = ["127.0.0.1/32"]` is enough.

The proxy must pass the original `Host` header, turn off response buffering for server-sent events, allow long read timeouts for models that load slowly, and accept request bodies up to `server.max_v1_body_bytes` (32 MiB by default). For nginx:

```nginx
location / {
    proxy_pass http://127.0.0.1:8080;
    proxy_http_version 1.1;
    proxy_set_header Host $host;
    proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
    proxy_buffering off;
    proxy_read_timeout 3600s;
    client_max_body_size 32m;
}
```

`server.public_url` must be the URL users open. Kigi uses it for OIDC redirects, the `Secure` cookie attribute, HSTS and the `Host` check of the MCP gateway.

## Command line

```text
kigi [--config FILE] [COMMAND]

kigi serve [--listen ADDR] [--database FILE] [--web-dir DIR]
kigi admin create <LOGIN> [--admin]     create a local user, password from stdin
kigi admin reset-password <LOGIN>       set a password from stdin, revoke all sessions
kigi crypto status                      print envelope, TLS and audit signing status as JSON
kigi crypto verify-audit                verify the audit log chain and signatures
```

`kigi` without a command runs `serve`. The `admin` and `crypto` commands open the database directly, so stop the server first. They never create a master key. With the container image, override the listen address so the configuration check passes without a listener:

```bash
docker stop kigi
docker run --rm -i -e KIGI_MASTER_KEY -e KIGI__SERVER__LISTEN=127.0.0.1:8080 \
  -v kigi-data:/data kigi:latest admin reset-password alice < new-password.txt
docker start kigi
```

| Variable | Purpose |
| --- | --- |
| `KIGI_CONFIG` | Path of the configuration file |
| `KIGI_MASTER_KEY` | Master key, 64 hex characters or base64 of 32 bytes. Takes precedence over `crypto.master_key_file`. |
| `KIGI__<SECTION>__<KEY>` | Overrides one configuration key |
| `RUST_LOG` | Log filter. Overrides `logging.filter`. |
| Names set in `api_key_env` and `client_secret_env` | Backend API keys and the OIDC client secret |

## Security

Kigi keeps its security controls on by default and documents them in [SECURITY.md](SECURITY.md). In short:

- **Encrypted secret storage.** Backend keys, MCP credentials and the OIDC client secret are encrypted with AES-256-GCM under a data encryption key. That key is wrapped with a hybrid X25519 and ML-KEM envelope that the master key protects. Stored secrets are write-only in the API.
- **Passwords and sessions.** Argon2id password hashing with account lockout, `HttpOnly` and `SameSite` session cookies, and CSRF tokens with `Origin` checks on every change.
- **Single sign-on.** OpenID Connect authorization code flow with PKCE and group-based roles and policies.
- **API keys.** Scoped keys (`inference`, `mcp`) with expiry and rotation, stored as HMAC-SHA-256 digests. Console sessions and API keys never cross planes.
- **Outbound requests.** Every backend, MCP server, search provider and OIDC issuer has a network scope that is checked after DNS resolution. Metadata and link-local addresses are always blocked.
- **MCP tool pinning.** Tool approvals are bound to the hash of the reviewed definition and to the server endpoint.
- **Audit log.** Admin and login events form a hash chain with a signature on every entry. Deletes are rejected and a checkpoint file detects truncation. `kigi crypto verify-audit` checks the chain.

Please report vulnerabilities privately as described in [SECURITY.md](SECURITY.md).

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md) for the development setup, checks and commit conventions.

## License

Kigi is licensed under the [Apache License 2.0](LICENSE).

## LLM Notice

This tool has been built using a mixture of LLMs, mostly Gemini 4 Neon, Fable 5.2, Opus 5.5 and Astra 6.2 as reviewer.
