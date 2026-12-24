# Where galene differs from Galène

galene speaks Galène's protocol and reads its files, so Galène's web client, `galenectl` and
WHIP tools work with it unchanged. These are the places where it behaves differently. Most are
limits against abuse that Galène doesn't have.

## Groups and clients

- A request that only looks at a group (its page or status, WHIP's `OPTIONS`) doesn't keep the
  group in memory, nor does a join that is refused. Galène keeps one per name tried, and under a
  group with `auto-subgroups` any name is one, so anyone could fill its memory for hours.
- A group's description may hold each username to a number of clients at once in the group and
  its auto-subgroups together: `max-clients-per-user` (0, the default, for no limit). As with
  `max-clients`, operators may always join, and clients without a username aren't counted. A
  client may publish eight streams, each with ports of its own, and users may open subgroups as
  they like, so without it one user could take all of the server's ports. Galène refuses to read
  a group file that sets it, as it refuses any field it doesn't know.
- A WebSocket connection that is in no group for twenty seconds, before joining or after
  leaving, is closed: each holds an open file. Galène has no limit.
- The data a client gives about itself, in its join and with `setdata`, may take 4 KiB as JSON;
  more is refused with an error. A `request` may name eight labels and a `requestStream` eight
  tracks, a bigger one closing the connection as a malformed one does. A client id (in the
  handshake), a stream's id or label, and a label or track in a request may be 256 bytes long.
  Galène keeps all of these as sent.
- A client with more than 4 MiB waiting to be sent to it is dropped, as one is that can't take a
  message within half a second, and its session ends: else a client reading slowly, but not that
  slowly, or keeping its own session busy, would have the server keep all it's sent for as long
  as it stayed. Galène's queue takes a hundred messages, then makes their senders wait.
- A group's chat history keeps no more than 64 KiB (and still no more than fifty messages),
  counted as the memory it takes rather than as JSON: an array of zeros, two bytes a zero as
  JSON, takes some thirty times that. A message too big for it isn't kept, and pushes out none of
  the others. Galène keeps fifty of any size, up to its 1 MiB limit on a message.
- A `requestStream` for a stream the client doesn't receive, such as one just replaced, is
  ignored. Galène drops the client, which its own web client can bring about: it sends one when
  a video's tile shrinks, as when more people join.
- Some JSON objects, such as a group's status, have their keys in another order (sorted); the
  content is the same.

## Passwords

- Password guessing is limited. After five wrong passwords in a row for an account, its password
  isn't checked for thirty seconds, doubling with each further one up to a quarter of an hour; the
  right one resets it, and failures are forgotten after a day without one. The wait is the
  sender's own, so guessing at an account doesn't lock its owner out, until fifty wrong ones from
  all senders together. An IPv6 sender is its /64. A check counts as a wrong one from its start,
  so guesses sent all at once get no more tries. Galène has no limit.
- The table of failures holds 10,000 entries. When it's full, names that aren't accounts' go
  first (an app may count those too, so that a wait doesn't tell which names exist), so a flood
  of made-up names can't wipe an account's count.
- Behind a reverse proxy on the same host, the sender is the last address in `X-Forwarded-For`,
  which the proxy must set. An address is only compared, as a keyed hash.

## Web and admin API

- Changes through the admin API are refused from other sites' pages, unless `allowAdminOrigin`
  lists them: browsers send cached Basic credentials with them. Galène uses the origin only for
  CORS headers.
- The Go profiling flags `-cpuprofile`, `-memprofile` and `-mutexprofile` are accepted and
  ignored.

## Media and streams

- A WebSocket connection may publish eight streams at once: each takes ports and open files.
  Galène has no limit.
- A stream's id is the connection's publishing it until it closes that stream, so a client
  can't take over, replace or close someone else's stream, whatever client id it gives.
- An offer, first or renegotiated, is refused if it has a section other than audio or video (a
  data channel: nothing would read it, and webrtc keeps up to 256 unread messages on each one),
  or would give a stream more than sixteen media sections (a camera has two). Any offer or
  answer is refused if it is longer than 32 KiB, has more than 1024 lines, or has a line longer
  than 1 KiB (a browser's camera is some 5 kB in 160 lines): webrtc keeps what it parses of one,
  and a transceiver for each section, for as long as the connection lasts. Galène has none of
  these limits.
- ICE candidates longer than 1 KiB are dropped, and those past 64 for a connection still being
  set up. Galène keeps any.
- For a shared screen (a stream labelled `screenshare`), the bitrate asked of the sender follows
  the viewers' packet loss only, not their browsers' receive estimates (REMB). Such an estimate
  follows what the browser receives, and a screen sends next to nothing while it is still, so
  Galène holds each change of a shared screen to its minimum of 200 kbit/s, on any link.
- Video sent to a subscriber carries the time each packet leaves (the abs-send-time header
  extension), from which Chromium estimates its link. Galène sends none, so Chromium compares
  arrivals with the pictures' own times, and can take a large picture for a slow link.
- A publisher is told at once when its subscribers can take less than before. Galène tells it
  once a second, whether they can take more or less.
- Remote mDNS (`.local`) candidates are always resolved, and `-mdns` does nothing. Galène
  resolves them only with `-mdns`.

## TURN

- Each client gets a TURN credential of its own with the `joined` messages that admit it to a
  group (join and change; none with leave or a refused join). It is made as the TURN REST API
  makes them (coturn's use-auth-secret): the username "<expiry>:<tag>", and as password the
  base64 HMAC-SHA1 of the username, with a 32-byte secret made each time the TURN server starts
  and kept only in memory. It lasts a day. The tag is a keyed hash (with another key made at each
  start) of the client's username, or of its id when it has none: TURN runs in the clear and
  shows no name, and a person's clients share one tag. The server's own connections get one of
  their own, sent to no client. Galène gives every client the same credential, valid until it
  restarts.
- A WHIP session gets a credential for its id, in the answer to its authorised `POST` only.
  Galène sends its credential to any `OPTIONS` request.
- A relay outlives its credential, as the turn crate keeps an allocation's key: its refreshes,
  permissions and channels go on, but no new relay is given for an expired credential. A client
  gets a fresh credential with each `joined` message: when it joins, and when its group or its
  permissions change.
- A relay sends only to this host and to the address the server advertises, not to the server's
  network, its loopback or other hosts. Galène's relays send anywhere.
- A guard in front of the turn crate answers requests that lack valid credentials itself. It uses
  a nonce the crate made for the same slot of addresses (4,096 slots by keyed hash; the home
  network and the advertised addresses share one more) and accepts a nonce only from that slot.
  A username whose tag the server never issued is refused without hashing (it keeps 65,536 tags,
  then checks every username of the right form). The key of each username issued is kept, so that
  checking a request costs one HMAC. Galène has no guard.
- Every request with credentials is charged before its integrity is checked, over TCP as over
  UDP. With a nonce given to its slot, it is charged to the relay its client holds or, if it is an
  Allocate, to its slot's allocations; any other request from a client without a relay is
  dropped. With a nonce made up or gone stale, it costs one of its slot's answers below. So a
  flood with anyone's username is hashed only within those limits.
- Answers: each slot outside gets 64 challenges, then four a second, and as many Binding answers
  over UDP, from separate buckets. Addresses the server gave a relay, and renewals of a stale
  nonce, are answered from a third bucket (256, then four a second) that a spray from forged
  addresses can't drain. The home slot gets 1,024, then eight a second. Over TCP, where addresses
  can't be forged, requests without credentials and Bindings aren't counted. A request that would
  get no answer is dropped before its integrity is checked.
- Relays: one person (a credential's tag) may hold an eighth of them, 128 of 1,024: room for
  four clients each in a six-person call (12 to 24 relays a phone, 28 while it shares its screen)
  and an ICE restart. One slot outside may make 512 allocations, then 16 a second, and hold at
  most half of the relays, whoever it holds them for. The server holds at most 1,024, and its own
  connections are held only to that. An Allocate asking for EVEN-PORT, which would hold a second
  port, is dropped.
- Each relay: 32 requests (Allocates sent again for it included), then one every five seconds. It
  may hold 16 peers and 16 channels, named by whole IPv4 or IPv6 addresses only; each is held
  five or ten minutes after it is last asked for, as the crate holds them.
- Data is passed only from clients that hold a relay.
- TCP: each listener serves at most 1,024 clients at once, as many as the server may hold relays.
  One address outside may have 64 that hold no relay; past them its new ones are refused, and
  when all are taken, the one connected longest that holds no relay is dropped to make room. A
  client silent for five minutes is dropped. A client that stops reading has at most 256 KiB
  queued and 256 KiB in its socket; past that its frames are dropped, as over UDP. Galène serves
  any number of TCP clients, for as long as they stay.

## Logging

- No addresses are logged: not clients', not its own, and none inside an error's text.
- The turn crate's log lines are limited to ten a minute, followed by a count of those not
  logged.

## Apps

- An app can name the groups clients may not join (`App::joinable`): they look to clients as if
  they didn't exist, and only the recorder joins them. For a group that only holds accounts, or
  settings for its subgroups.
