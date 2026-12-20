# galene

[Galène](https://galene.org), the videoconference server, written in Rust.

It is a drop-in replacement: the same WebSocket protocol, the same `groups/*.json` and `data/`
files, the same command-line flags, HTTP routes, admin API and recordings. Galène's own web
client, `galenectl` and WHIP tools such as OBS work with it unchanged.

It runs on its own, as the `galene` program, or as a library under an app that adds its own
routes, web pages and settings. [2gether](https://github.com/3-1gether/2gether), a private
calls app, is built this way.

## Features

- Galène's groups, permissions, passwords, wildcard users and tokens (stateful and JWT), so
  Galène's web client works as it is.
- The admin HTTP API, with the `galenectl` command-line tool.
- WHIP, to send a stream from OBS or another WHIP tool.
- Recording to WebM files (Matroska for H.264).
- A built-in TURN server, and all media on one UDP port if you want.
- Galène's own tests, ported one for one.

## Quick start

You need Rust (stable) and, for the web client, the `static/` folder of a
[Galène](https://github.com/jech/galene) checkout.

```sh
cargo build --release
./target/release/galene -insecure -http :8443 -static <galene>/static   # http, to try it out
./target/release/galene -static <galene>/static                          # https on :8443
```

With https it uses `data/cert.pem` and `data/key.pem`, or a self-signed certificate. Once the
group below exists, open `http://localhost:8443/group/test/`.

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

`TWOGETHER_DEBUG=1` logs every signalling message.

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
        init: |_server| {},        // runs once the configuration is loaded
    });
}
```

`galene::App::default()` is Galène alone. The `test-support` feature gives an app's tests the
server's test helpers.

An app can leave out the parts it doesn't use (`default-features = false`, then the features it
wants): `group-pages` (Galène's web client's pages, `.status` and `/public-groups.json`), `whip`,
`admin-api` (`/galene-api/`, which `galenectl` uses) and `recording`. What isn't built isn't
served. 2gether uses none of them.

## Where it differs from Galène

Against abuse, it also:

- keeps no group for a request that only looks at one (its page or status, WHIP's `OPTIONS`) or
  for a join it refuses: Galène keeps one per name tried, so anyone could fill its memory;
- gives the TURN credential only in the answer to an authorised WHIP session, not to any
  `OPTIONS` request, and its TURN server relays only to this host and the address it advertises,
  not to the server's network, its loopback or other hosts;
- keeps a stream's id to the connection publishing it, so a client can't take over, replace or
  close someone else's stream, whatever client id it gives;
- lets a connection publish eight streams at once, and closes one that is in no group for twenty
  seconds: each takes open files, and Galène has no limit on either;
- limits password guessing: after five wrong passwords in a row for an account, its password
  isn't checked for a while, doubling up to a quarter of an hour. The wait is the sender's own,
  so guessing at an account doesn't lock its owner out, until fifty wrong ones from all senders
  together. Behind a reverse proxy on the same host, the sender is the last address in
  `X-Forwarded-For`, which the proxy must set; an address is only compared, as a keyed hash;
- refuses changes through the admin API from other sites' pages (browsers send cached Basic
  credentials with them);
- raises its limit on open files to the hard limit when it starts;
- redirects a path with doubled leading slashes to the plain one, so a file has one address and
  an app's own route for a page can't be got round;
- keeps its TURN server's TCP side open when a client's session ends (the listener used to stop
  with the first one), drops TCP clients silent for five minutes, and serves 1024 at once;
- logs no addresses at all: not clients', not its own, and none inside an error's text.

For a shared screen (a stream labelled `screenshare`), the bitrate asked of the sender follows
the viewers' packet loss only, not their browsers' receive estimates (REMB). Such an estimate
follows what the browser receives, and a screen sends next to nothing while it is still, so
Galène holds each change of a shared screen to its minimum of 200 kbit/s, on any link.

An app can also name the groups clients may not join (`App::joinable`), for a group that only
holds accounts.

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

## Differences from Galène

- A `requestStream` for a stream that was just replaced is ignored; Galène drops the client,
  which happens with its own web client when a third person joins.
- In single-port mode, network interfaces are read at startup.
- JSON keys come out in a different order (same content).

## Releasing

1. Set the new version in `Cargo.toml`: under `[workspace.package]`, and the four internal
   crates under `[workspace.dependencies]`.
2. Check it: `scripts/release.sh v0.1.1 --dry-run`.
3. Commit, then tag and push: `git tag v0.1.1 && git push origin main v0.1.1`.

The tag starts `.github/workflows/release.yml`: it runs the tests, then `scripts/release.sh`
publishes every crate to crates.io, dependencies first. It needs a crates.io API token in the
repository secret `CARGO_REGISTRY_TOKEN`. A published version can't be replaced or deleted.

## Licence

MIT: [LICENSE](LICENSE). Galène, by Juliusz Chroboczek, is MIT too; its notice is in
[THIRD-PARTY.md](THIRD-PARTY.md).
