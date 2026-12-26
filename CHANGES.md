# Changes

Each version of the six crates (galene, galene-config, galene-ice, galene-rtputil,
galene-diskwriter, galenectl), newest first. They are released together, with one version.

## 0.5.2 (2026-12-26)

- Whoever starts watching a stream gets its last whole picture first, as intended. It was sent
  before the connection to the subscriber was ready, and lost, so the video stayed black until
  the subscriber's browser asked for another one.
- A WHIP broadcast may use the codecs an app chooses for a group (`App::codecs`), as the web
  client does. With an app that chose H.264, for example, the video of a broadcast was missing.
- New tests start the real program and take part as people's browsers, broadcasting software and
  administration tools do (`crates/galene/tests`).

## 0.5.1 (2026-12-24)

For calls on shaky connections; no breaking change.

- Video sent to a subscriber carries the time each packet leaves (the abs-send-time header
  extension), if the subscriber accepts it. Without it, Chromium estimates the link from the
  pictures' own times, and a large picture that its sender spread out looked like a slow link: on
  a fast one with no loss, a call could sink from over 1 Mbit/s to under 0.2 and stay there.
- The sender reports a subscriber gets say when the publisher captured its sound and pictures, as
  Galène's do. They said when each passed the server, so when the publisher's link got slow and
  its pictures waited longer than its sound, browsers played the lips late. `TimeOffset` has a new
  field, `received`.
- When a subscriber can take less than before, the publisher is told at once (at most ten times a
  second), no longer up to a second later: what is sent too fast until then waits in a queue on
  the subscriber's link, and the sound waits behind it.

## 0.5.0 (2026-12-21)

Breaking only through the public fields that hold a parking_lot lock.

- parking_lot 0.13 (was 0.12), and tokio 1.55 in Cargo.lock, which uses it too. The public
  fields `DownStats::reception` and `UpTrack::sender_report` hold a parking_lot 0.13 `Mutex`.

## 0.4.1 (2026-12-21)

Documentation, and two small fixes; no API change.

- The switch that logs every signalling message is `GALENE_DEBUG` (it was `TWOGETHER_DEBUG`).
- The `-static` help text no longer promises a built-in web UI: the `galene` program has none,
  and uses Galène's web client from `-static`.
- README: the Quick start clones Galène's repository for its web client as a step of its own;
  what changed is in CHANGES.md, and where galene differs from Galène in
  [docs/differences-from-galene.md](docs/differences-from-galene.md), each claim checked
  against both codes. The release steps are in the right order: the dry run needs the tag.

## 0.4.0 (2026-12-21)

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

## 0.3.0 (2026-12-21)

The code is idiomatic Rust: `parking_lot` locks (no poisoning), no `unsafe` (forbidden in the
workspace), the request's sender passed explicitly, typed errors, enums instead of bool
parameters, named structs instead of tuples, and clippy lints that keep it so. A WHIP or
`/recordings/` Basic login that fails now counts against its sender only.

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

## 0.2.2 (2026-12-21)

- Password guessing: a check counts from its start; when the failure table is full, names that
  aren't accounts' go first. `check_admin` reads the sender in the caller's task.
- Offers with sections other than audio or video are refused; offers, answers, candidates,
  client data, requests and chat history are bounded; a client with more than 4 MB queued is
  dropped.
- `max-clients-per-user` in a group's description, counted over its auto-subgroups.
- TURN: a credential per person (TURN REST scheme, 24 h, secret made at each start), a guard
  that answers and limits requests before the turn crate hashes them, per-person and
  per-address relay caps, bounded TCP queues and connections, whole-address peers, and
  rate-limited turn log lines.
- A lock-order deadlock between an op change and a capped join is fixed, and one in recording.

## 0.2.1 (2026-12-20)

- For a stream labelled `screenshare`, the bitrate asked of the sender follows the viewers'
  packet loss only, not their browsers' receive estimates (REMB): those held every change of a
  shared screen to 200 kbit/s on any link. Cameras keep the estimate as a limit.

## 0.2.0 (2026-12-20)

- TURN over TCP keeps listening after a client's allocation ends; TCP clients silent for five
  minutes are dropped; 1024 at once.
- A stream id belongs to the connection publishing it (`media::Claim`). `claim_stream` and
  `release_stream` are gone.
- A connection publishes at most eight streams, and one that joins no group within twenty
  seconds is closed. The server raises its open-file limit to the hard limit at start.
- The wait after wrong passwords is the sender's own (the peer, or the last `X-Forwarded-For`
  entry behind a proxy on this host), with a second limit over all senders.
- `App::joinable`: an app names the groups clients may join.
- A path with doubled leading slashes redirects to the plain one.
- No addresses in the logs at all.

## 0.1.1 (2026-12-19)

- TURN: the credential only in an authorised WHIP session's answer; the relay sends only to
  this host and the address it advertises.
- No group kept for a request that only looks at one, or for a refused join.
- A stream id stays its publisher's.
- Password guessing limited: after five wrong passwords for an account, waits doubling up to
  15 minutes.
- The admin API refuses changes from other sites' pages.
- No client addresses in the logs; group names quoted.
- Features `group-pages`, `whip`, `admin-api` and `recording` (all default): an app can leave
  them out.
- A directory that isn't there is 404, not 403, as in Galène.
- `TokenStore::all`.

## 0.1.0 (2026-12-18)

Galène in Rust: the server as a library and the `galene` program, with galene-config,
galene-ice, galene-rtputil and galene-diskwriter as its parts and `galenectl` as the
administration tool. Galène's own tests are ported one for one.
