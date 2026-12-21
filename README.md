# galene

[Galène](https://galene.org), the videoconference server, written in Rust.

It is a drop-in replacement: the same WebSocket protocol, the same `groups/*.json` and `data/`
files, the same command-line flags, HTTP routes, admin API and recordings. Galène's own web
client, `galenectl` and WHIP tools such as OBS work with it unchanged.

It runs on its own, as the `galene` program, or as a library under an app that adds its own
routes, web pages and settings.

## Features

- Galène's groups, permissions, passwords, wildcard users and tokens (stateful and JWT), so
  Galène's web client works as it is.
- The admin HTTP API, with the `galenectl` command-line tool.
- WHIP, to send a stream from OBS or another WHIP tool.
- Recording to WebM files (Matroska for H.264).
- A built-in TURN server, and all media on one UDP port if you want.
- Galène's own tests, ported one for one.

## Quick start

You need Rust (stable) and git.

1. Build galene:

   ```sh
   cargo build --release
   ```

2. Get Galène's web client. The `galene` program has no web pages of its own: the pages people
   open to join a group are Galène's, in the `static/` folder of
   [Galène's repository](https://github.com/jech/galene). Clone it next to this one:

   ```sh
   git clone --depth 1 https://github.com/jech/galene.git ../galene-go
   ```

   galene was tested with Galène's web client at commit `a625c00` (December 2026).

3. Run it with those pages:

   ```sh
   ./target/release/galene -insecure -http :8443 -static ../galene-go/static   # http, to try it out
   ./target/release/galene -static ../galene-go/static                          # https on :8443
   ```

   With https it uses `data/cert.pem` and `data/key.pem`, or a self-signed certificate. Once
   the group below exists, open `http://localhost:8443/group/test/`.

## Configuration

A group is a file `groups/<name>.json`, exactly as for Galène. For example `groups/test.json`:

```json
{
    "public": true,
    "users": {"admin": {"password": "secret", "permissions": "op"}},
    "wildcard-user": {"password": {"type": "wildcard"}, "permissions": "present"}
}
```

The flags are Galène's:

| Flag | What it does |
|---|---|
| `-http address` | Where to listen (default `:8443`) |
| `-insecure` | Plain HTTP instead of HTTPS |
| `-data`, `-groups`, `-recordings` | Where the files are (default `./data/`, `./groups/`, `./recordings/`) |
| `-static directory` | The web client's files |
| `-udp-range port` | All media on one UDP port |
| `-udp-range lo-hi` | A UDP port per connection, in that range |
| `-turn address` | The built-in TURN server: `auto` (default), an address, or `""` to turn it off |
| `-relay-only` | All media through TURN relays |
| `-mdns` | Accepted for compatibility: remote mDNS names are always resolved |

`GALENE_DEBUG=1` logs every signalling message.

`galenectl` manages groups, users and tokens through the admin API, as Galène's does:

```sh
cargo run -p galenectl -- -help
```

## As a library

```toml
[dependencies]
galene = { git = "https://github.com/3-1gether/galene" }
```

```rust
fn main() {
    galene::main(galene::App {
        name: "myapp",
        asset: Assets::get,        // a built-in web UI (rust-embed), used without -static
        routes,                    // more axum routes, tried before the static files
        home: Some("/app/"),       // where / leads when the web UI has no index.html
        codecs: |_group| vec![],   // a group's codecs when its file lists none; empty: Galène's
        joinable: |_group| true,   // whether clients may join a group; if not, it looks absent
        init: |_server| {},        // runs once the configuration is loaded
    });
}
```

`galene::App::default()` is Galène alone. The `test-support` feature gives an app's tests the
server's test helpers.

An app can leave out the parts it doesn't use (`default-features = false`, then the features it
wants): `group-pages` (Galène's web client's pages, `.status` and `/public-groups.json`), `whip`,
`admin-api` (`/galene-api/`, which `galenectl` uses) and `recording`. What isn't built isn't
served.

What changed in each version, and how to update code for it: [CHANGES.md](CHANGES.md).

## Where it differs from Galène

It adds protections against abuse, mostly limits that Galène doesn't have, and behaves
differently in a few small ways. See
[docs/differences-from-galene.md](docs/differences-from-galene.md).

## Crates

| Crate | Folder | What it is |
|---|---|---|
| `galene` | `crates/galene` | The server, as a library and the `galene` program: WebSocket clients, groups, media forwarding (webrtc-rs), HTTP routes, admin API, WHIP, recording, the single-port UDP mux |
| `galene-config` | `crates/config` | Group, user and server configuration files, passwords, stateful and JWT tokens |
| `galene-ice` | `crates/ice` | ICE server configuration and the built-in TURN server |
| `galene-rtputil` | `crates/rtputil` | Codec parsing, packet map and cache, jitter and rate estimators |
| `galene-diskwriter` | `crates/diskwriter` | Recording to WebM and Matroska files |
| `galenectl` | `crates/galenectl` | The command-line administration tool |

`tests/galene` holds Galène's Go tests, ported one for one (see its README).
`tests/galene-frontend.mjs` drives Galène's own web client against this server in headless
Chromium.

## Tests

```sh
cargo test --workspace
cargo audit                # known vulnerabilities; GitHub runs it on every push and weekly
```

## Releasing

1. Set the new version in `Cargo.toml`: under `[workspace.package]`, and the four internal
   crates under `[workspace.dependencies]`; then `cargo update -w`.
2. In `CHANGES.md`, turn "Unreleased" into the new version and its date.
3. Run `make ci`, commit, and tag: `git tag v0.1.1`.
4. Check the release: `scripts/release.sh v0.1.1 --dry-run` (it needs the tag).
5. Push: `git push origin main v0.1.1`.

The tag starts `.github/workflows/release.yml`: it checks formatting, lints and docs, runs the
tests, then `scripts/release.sh` publishes every crate to crates.io, dependencies first. It needs a crates.io API token in the
repository secret `CARGO_REGISTRY_TOKEN`. A published version can't be replaced or deleted.

## Licence

MIT: [LICENSE](LICENSE). Galène, by Juliusz Chroboczek, is MIT too; its notice is in
[THIRD-PARTY.md](THIRD-PARTY.md).
