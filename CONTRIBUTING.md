# Contributing to Kigi

Thank you for helping improve Kigi. This guide covers the development setup, the checks a change must pass and how to submit it.

Report security problems privately as described in [SECURITY.md](SECURITY.md), not in public issues.

## Development setup

Requirements:

- Rust 1.99 or newer (edition 2024)
- [Bun](https://bun.sh) for the web console
- A C toolchain and CMake (used by `aws-lc-sys` and the bundled SQLite)

Build the web console once, then run the server:

```bash
cd frontend
bun install --frozen-lockfile
bun run build
cd ..
cargo run -- serve
```

The server prints a one-time setup token on the first start. Open `http://127.0.0.1:8080/` and create the first administrator.

### Working on the web console

The Vite dev server reloads the console on every change and forwards `/api`, `/auth`, `/v1`, `/mcp` and `/healthz` to a Kigi instance on `127.0.0.1:8080`:

```bash
cargo run -- serve          # terminal 1
cd frontend && bun run dev  # terminal 2, open http://127.0.0.1:5173/
```

To test a production build of the console without rebuilding the binary, serve it from disk:

```bash
cargo run -- serve --web-dir frontend/dist
```

### Local model servers

Kigi probes the usual local ports during setup (Ollama 11434, llama.cpp 8080, vLLM 8000, LM Studio 1234). When Kigi itself listens on 8080, run llama.cpp on another port, for example 8081, and add it in the console or in `kigi.toml`.

## Checks

Run these before you open a pull request. CI runs the same commands.

```bash
cargo fmt --all --check
cargo clippy --all-targets --locked -- -D warnings
cargo test --locked
cd frontend && bun run typecheck && bun run build
```

The container image is built with:

```bash
docker build -t kigi:dev .
```

## Code guidelines

- `unsafe` code is forbidden, and production code does not call `unwrap`. Return errors with context instead.
- Errors use `thiserror` types inside the library, and `anyhow` only in startup and command-line code.
- Diagnostics go through `tracing`. Never log secrets, tokens, prompts or upstream credentials.
- Keep changes focused. A bug fix comes with a regression test, and new behavior comes with tests.
- Unit tests live next to the code in `#[cfg(test)]` modules. Cross-module and HTTP-level tests live in `tests/`.
- Tests must be deterministic: no fixed ports, no shared paths, no external services and no sleeps. Use the injected clock and temporary directories.
- When you add or change a configuration key, update `kigi.example.toml` and the README.

## Commits and pull requests

- Use one-line commit messages in the form `<type>: <summary>`, where the type is `feat`, `fix`, `refactor`, `test` or `chore`. For example: `fix: keep the stream open while a tool call runs`.
- Keep each commit small and self-contained.
- Describe what the pull request changes and why, and link related issues (`Closes #123`).
- Make sure CI passes. A maintainer reviews every pull request before it is merged.

## License

Kigi is licensed under the [Apache License 2.0](LICENSE). By submitting a contribution, you agree that it is licensed under the same terms.
