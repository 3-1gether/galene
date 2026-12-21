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
served. 2gether uses none of them.

### Changes in 0.4

The code follows [Google's Rust style guide](https://google.github.io/styleguide/rustguide.html)
now, which changes names and types across the API. Every public item is documented, each
function with when it fails or panics, and every crate and its main entry points have examples
that run as doc tests; lints keep it so (see [CONTRIBUTING.md](CONTRIBUTING.md)). Where Galène's
ported tests call the old form, it stays, deprecated, beside the new one; the rest changed in
place. For library users, these break code written for 0.3:

- `#[non_exhaustive]`: a `match` on these enums from another crate needs a `_` arm, and these
  structs can't be built with a literal outside their crate.
  - galene: `config::TokenError`, `group::JoinError`, `group::StatusFor`, `group::SubGroup`,
    `media::LayerInfo`, `media::Negotiation`, `protocol::Message`, `sdpfrag::SdpFrag`,
    `sdpfrag::MediaDescription`, `web::BaseUrl`, and the renamed `PeerConnectionConfig` and
    `PeerConnectionEvent` below.
  - galene-config: `Error`, `NotAuthorised`, `Permissions`, `Token`, `ClientPattern`.
  - galene-ice: `CredentialType`, `Holder`.
  - galene-rtputil: `codecs::Error`, `codecs::Flags`, `packetcache::Stats`.
  - galene-diskwriter: `Action`, `Kind`.
- Peer connections (`galene::media`, `galene::Server`):
  - `PcConfig` is `PeerConnectionConfig`, `PcEvent` is `PeerConnectionEvent`, and
    `Server::pc_config` is `Server::peer_connection_config`.
  - `PeerConnectionConfig::relay_only: bool` is `transport_policy: galene_ice::TransportPolicy`
    (`All` or `Relay`).
  - `PeerConnectionConfig::udp_range` and `Server::udp_range`, `Option<(u16, u16)>`, are
    `udp_ports: Option<RangeInclusive<u16>>`.
  - The `pc` field of `UpConn` and `DownConn` is `peer_connection`.
  - `DownConn::new` is `DownConn::try_new`.
  - `DownConn::replace_tracks(wanted, limit_sid: bool)` is
    `replace_tracks(wanted, SpatialLayers::All | SpatialLayers::Lowest)`.
  - `new_up_conn` returns an `Answered { conn, answer }` instead of `(Arc<UpConn>, String)`.
- Statistics (`galene::media`):
  - `Reports` was an alias of `Arc<Mutex<HashMap<u32, (u8, u32)>>>`. It is a type of its own;
    `reports.get(ssrc)` gives a `Reception { fraction_lost, jitter }`.
  - `DownStats::loss: Mutex<(u8, u32)>` is `reception: Mutex<Reception>`.
  - `UpTrack::sender_report: Mutex<Option<(u64, u32)>>` holds a `TimeOffset { ntp, rtp }`.
  - `DownStats::get_max_bitrate() -> (u64, u8, u8)` is
    `bitrate_limit() -> BitrateLimit { bitrate, sid, tid }`, and `get_layer_info` is
    `layer_info`; the old names are deprecated.
  - `DownStats::{get,set}_rtt`, `{get,set}_sr_time` and `{get,set}_time_offset` aren't public.
- Configuration (`galene::config`):
  - `read_desc` is `read_description`, `desc_unchanged` is `description_unchanged`, and `conf` is
    `configuration`.
  - `get_permission(desc, group, creds) -> Result<(String, Vec<String>), JoinError>` is
    `authenticate(..) -> Result<galene_config::Grant, JoinError>`; a `Grant` has `username` and
    `permissions`.
  - `public_descriptions()` returns a `BTreeMap<String, Arc<Desc>>`, not a
    `Vec<(String, Arc<Desc>)>`.
  - `Creds` is `ClientCredentials`, the same type.
- Groups (`galene::group`):
  - `del_client` is `delete_client`.
  - `get_names` is `names`; the old name is deprecated.
  - `Group::get_clients` is `clients`, and `Group::get_client` is `client`.
  - `Client::warn(&self, oponly: bool, message)` is `warn(&self, message)`: `Group::wall_ops`
    picks the operators itself.
- SDP (`galene::sdpfrag`, `galene::udpmux`):
  - `SdpFrag::ufrag_pwd()` and `sdp_ufrag_pwd(sdp)`, which returned `(String, String)`, are
    `ice_credentials()` and `sdp_ice_credentials(sdp)`, which return
    `IceCredentials { username_fragment, password }`.
  - `SdpFrag::unmarshal` fails with a `ParseError` instead of a `&'static str`;
    `SdpFrag::try_from(bytes)` parses a fragment.
  - `udpmux::sdp_ufrag` is `sdp_username_fragment`.
- HTTP (`galene::web`):
  - `origin_allowed(headers, admin: bool)` takes `Origins::Admin` or `Origins::Clients`.
  - `basic_auth` returns an `Option<BasicAuth>` (`username`, `password`), not an
    `Option<(String, String)>`.
- galene-config:
  - `Token::check`, `Stateful::check` and `Jwt::check`, which returned `(String, Vec<String>)`,
    are `grant() -> Result<Grant, Error>`. `Description::get_permission` is `authenticate`, and
    returns a `Grant` too. The old `Token`, `Stateful` and `Description` methods are deprecated;
    `Jwt::check` is gone.
  - A value read with its ETag is a `Tagged<T> { value, etag }` instead of a `(T, String)`.
    - `TokenStore::all()` returns a `Tagged`.
    - `TokenStore::get(token)` is `token(token)`, and `list(group)` is `group_tokens(group)`;
      the old names are deprecated.
    - `GroupStore::get_users(group)` is `users(group)`.
    - `GroupStore::get_sanitised_description` is `sanitised_description`; the old name is
      deprecated.
  - `GroupStore` names a user with a `UserRef`, `UserRef::Named(name)` or `UserRef::Wildcard`,
    instead of a name and a `wildcard: bool`:
    - `get_user_tag(group, name, wildcard)` is `user_tag(group, user)`.
    - `delete_user(group, name, wildcard, etag)` is `delete_user(group, user, etag)`.
    - `get_sanitised_user` is `sanitised_user`, which returns a `Tagged<UserDescription>`.
    - `update_user(group, name, wildcard, etag, entry)` is `set_user(group, user, etag, entry)`.
    - `set_user_password(group, name, wildcard, pw)` is `set_password(group, user, pw)`.
    - The old `get_sanitised_user`, `update_user` and `set_user_password` are deprecated.
  - `GroupStore::get_description` is `description`; the old name is deprecated.
  - `throttle::enable(on: bool)` is `enable()`; `throttle::reset()` turns it off.
- galene-ice:
  - `IceConfig::new(data_dir, turn_address, relay_only: bool)` takes a `TransportPolicy`
    (`All` or `Relay`), and `IceConfig::relay_only()` is `transport_policy()`.
  - `TurnServer::start_stop(start: bool)` takes `AutoTurn::Start` or `AutoTurn::Stop`.
- galene-rtputil:
  - `codecs::keyframe_dimensions` returns an `Option<Dimensions>` (`width`, `height`) instead of
    `(u32, u32)`, where `(0, 0)` meant unknown.
  - `codecs::payload_flags(codec, seqno, marker, payload)` is
    `payload_flags(codec, Header { seqno, marker }, payload)`.
  - `Estimator::estimate()` returns `Rates { bytes, packets }` instead of `(u32, u32)`.
    `Estimator::totals() -> (u64, u64)` is `total() -> Totals`; the old name is deprecated.
  - `Cache::get_stats(reset: bool)` is `stats()` or `take_stats()`; the old name is deprecated.
- galene-diskwriter: `Recorder::open` takes the tracks as `&[TrackSpec]`, not as a `Vec`.

### Changes in 0.3

For library users, these break code written for 0.2:

- Locks are `parking_lot`'s, which aren't poisoned: `media::Reports`, `DownStats::loss` and
  `UpTrack::sender_report` hold a `parking_lot::Mutex`, whose `lock()` returns the guard itself.
- The sender of a request is passed, not read from the task: `web::sender()` and
  `throttle::from_sender` are gone. Take `web::Sender` as an extractor (or call
  `web::sender(&req)`), and give it to `throttle::wait(group, user, sender)`,
  `throttle::matches(.., given, sender)`, `api::check_admin(headers, sender, group, user)`
  and `config::has_permission_with_password(.., perm, sender)`. `ClientCredentials` has a
  `sender` field, which the password checks of `add_client` and `get_permission` count against.
- Renamed or retyped: `throttle::record(g, u, right)` is `record_wrong`/`record_right(g, u,
  sender)`; `Group::set_locked(bool, &str)` is `set_locked(Option<&str>)`;
  `Group::status(bool, base)` takes `StatusFor::Anyone` or `StatusFor::Member`;
  `UpConn::replace(bool)` is `replace()` and `take_replace()`; `DownConn::negotiate(bool)` takes
  the `Negotiation` it wants.
- Errors: `JoinError` implements `Display` and `Error`, and `disk::start` returns it;
  `config::make_token`, `edit_token` and `list_tokens` fail with a `TokenError`.
- `config::store()` and `config::tokens()` return an `Arc` instead of a `&'static`.

## Where it differs from Galène

Against abuse, it also:

- keeps no group for a request that only looks at one (its page or status, WHIP's `OPTIONS`) or
  for a join it refuses: Galène keeps one per name tried, so anyone could fill its memory;
- gives a TURN credential, one of its own, only in the answer to an authorised WHIP session,
  not to any `OPTIONS` request, and its TURN server relays only to this host and the address it
  advertises, not to the server's network, its loopback or other hosts;
- keeps a stream's id to the connection publishing it, so a client can't take over, replace or
  close someone else's stream, whatever client id it gives;
- lets a connection publish eight streams at once, and closes one that is in no group for twenty
  seconds: each takes open files, and Galène has no limit on either;
- limits password guessing: after five wrong passwords in a row for an account, its password
  isn't checked for a while, doubling up to a quarter of an hour. The wait is the sender's own,
  so guessing at an account doesn't lock its owner out, until fifty wrong ones from all senders
  together. A check counts as a wrong one from its start, so guesses sent all at once get no more
  tries. The table of failures is bounded: when it's full, names that aren't accounts' go first
  (an app may count those too, so that a wait doesn't tell which names exist), so a flood of
  made-up names can't wipe an account's count. Behind a reverse proxy on the same host, the
  sender is the last address in `X-Forwarded-For`, which the proxy must set; an address is only
  compared, as a keyed hash;
- refuses an offer, first or renegotiated, with a section other than audio or video (a data
  channel: nothing would read it, and webrtc keeps up to 256 unread messages on each one), or
  that would give a stream more than sixteen media sections (a camera has two), and any offer or
  answer longer than 32 kB, of more than 1024 lines, or with a line longer than 1 kB (a browser's
  camera is some 5 kB in 160 lines): webrtc keeps what it parses of one, and a transceiver for
  each section, for as long as the connection lasts. It also drops ICE candidates longer than
  1 kB, and those past 64 for a connection still waiting for its answer, where Galène keeps any;
- can hold each username to a number of clients at once in a group and its auto-subgroups
  together: `max-clients-per-user` in the group's description (0, the default, for no limit; as
  with `max-clients`, operators may always join, and clients without a username aren't counted).
  A client may publish eight streams, each with ports of its own, and users may open subgroups as
  they like, so without it one user could take all of the server's ports;
- keeps no more than 4 kB (as JSON) of the data a client gives about itself, in its join and
  with `setdata`, and refuses more with an error; takes a `request` of at most eight labels, and
  a `requestStream`, of at most eight tracks each, closing the connection on a bigger one as on a
  malformed one; and refuses a client id (in the handshake), or a stream's id or label, longer
  than 256 bytes. Galène keeps all of these as sent;
- drops a client with more than 4 MB waiting to be sent to it, as it drops one that can't take a
  message within half a second, and ends its session with it: else a client reading slowly, but
  not that slowly, or keeping its own session busy, would have the server keep all it's sent for
  as long as it stayed. Galène's queue takes a hundred messages, then makes their senders wait;
- keeps no more than 64 kB of a group's chat history (and still no more than fifty messages),
  counted as the memory it takes rather than as JSON: an array of zeros, two bytes a zero as
  JSON, takes some thirty times that. A message too big for it isn't kept, and pushes out none
  of the others. Galène keeps fifty of any length, for hours after the group empties;
- refuses changes through the admin API from other sites' pages (browsers send cached Basic
  credentials with them);
- raises its limit on open files to the hard limit when it starts;
- redirects a path with doubled leading slashes to the plain one, so a file has one address and
  an app's own route for a page can't be got round;
- keeps its TURN server's TCP side open when a client's session ends (the listener used to stop
  with the first one), drops TCP clients silent for five minutes, and serves 1024 at once;
- logs no addresses at all: not clients', not its own, and none inside an error's text.

Its built-in TURN server, against abuse:

- Each client gets a TURN credential of its own with the `joined` messages that admit it to a group
  (join and change; none with leave). It is made as the TURN REST API makes them (coturn's
  use-auth-secret): the username "<expiry>:<tag>", and as password the base64 HMAC-SHA1 of the
  username, with a 32-byte secret made at each start and kept only in memory. It lasts a day. The
  tag is a keyed hash (with another key made at each start) of the client's username, or of its id
  when it has none: TURN runs in the clear and shows no name, and a person's clients share one tag.
  A WHIP session gets one for its id. The server's own connections get one of their own, sent to no
  client. Galène gives every client the same credential, valid until it restarts.
- A relay outlives its credential, as the turn crate keeps an allocation's key: its refreshes,
  permissions and channels go on, but no new relay is given for an expired credential. A client
  gets a fresh credential with each `joined` message: when it joins, and when its group or its
  permissions change.
- A guard in front of the turn crate answers requests that lack valid credentials itself. It uses a
  nonce the crate made for the same slot of addresses (4,096 slots by keyed hash; the home network
  and the advertised addresses share one more) and accepts a nonce only from that slot. A username
  whose tag the server never issued is refused without hashing (it keeps 65,536 tags, then checks
  every username of the right form). The key of each username issued is kept, so that checking a
  request costs one HMAC.
- Every request with credentials is charged before its integrity is checked, over TCP as over UDP.
  With a nonce given to its address, it is charged to the relay its client holds or, if it is an
  Allocate, to its address's allocations; any other request from a client without a relay is
  dropped. With a nonce made up or gone stale, it costs one of its address's answers below. So a
  flood with anyone's username is hashed only within those limits.
- Answers: each address outside gets 64 challenges, then four a second, and as many Binding answers
  over UDP, from separate buckets. Addresses the server gave a relay, and renewals of a stale
  nonce, are answered from a third bucket (256, then four a second) that a spray from forged
  addresses can't drain. The home slot gets 1,024, then eight a second. Over TCP, where addresses
  can't be forged, requests without credentials and Bindings aren't counted. A request that would
  get no answer is dropped before its integrity is checked.
- Relays: one person (a credential's tag) may hold an eighth of them, 128 of 1,024: room for four
  clients each in a six-person call (12 to 24 relays a phone, 28 while it shares its screen) and an
  ICE restart. One address outside may make 512 allocations, then 16 a second, and hold at most
  half of the relays, whoever it holds them for. The server holds at most 1,024, and its own
  connections are held only to that. An Allocate asking for EVEN-PORT, which would hold a second
  port, is dropped.
- Each relay: 32 requests (Allocates sent again for it included), then one every five seconds. It
  may hold 16 peers and 16 channels, named by whole IPv4 or IPv6 addresses only; each is held five
  or ten minutes after it is last asked for, as the crate holds them.
- Data is passed only from clients that hold a relay.
- TCP: the server serves as many clients as it can hold relays. One address outside may have 64
  that hold no relay; past them its new ones are refused, and when all are taken, the one connected
  longest that holds no relay is dropped to make room. A client that stops reading has at most 256
  KiB queued and 256 KiB in its socket; past that its frames are dropped, as over UDP.
- The turn crate's log lines are limited to ten a minute, followed by a count of those not logged.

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
