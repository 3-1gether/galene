//! A guard in front of the TURN listeners (not in Go Galène). The `turn` crate answers each
//! request it can't authenticate with a fresh nonce, which it keeps for an hour in a map that it
//! scans whole for every request needing or checking one, takes a nonce from any address, puts no
//! limit on what a relay holds, and logs an error for each datagram it can't use: a flood of
//! 20-byte requests from any address (UDP's can be forged) slowed every relayed call, made the
//! server a reflector and filled its log, and anyone with the credential could fill its memory.
//!
//! So the guard answers those requests itself, as the crate would, with a nonce the crate made for
//! an address in the same slot (a keyed hash of the address), and takes a nonce only from that
//! slot: the crate makes at most about two nonces per slot an hour, and limits per address hold
//! for forged addresses too. It limits answers over UDP (over TCP, those it hashes a request for),
//! relays per person (the tag of their credential) and per address, and what one relay may ask
//! for, and passes data and requests for a relay only from clients the crate gave one.

use std::any::Any;
use std::collections::HashMap;
use std::hash::{BuildHasher, RandomState};
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;
use std::{iter, str};

use async_trait::async_trait;
use parking_lot::Mutex;
use ring::hmac;
use tokio::time::Instant;
use webrtc_util::Conn;

use super::turn_server::{self, Holder, Issuer, REALM};

// STUN message types and attributes
const BINDING_REQUEST: u16 = 0x0001;
const ALLOCATE: u16 = 0x0003;
const REFRESH: u16 = 0x0004;
const CREATE_PERMISSION: u16 = 0x0008;
const CHANNEL_BIND: u16 = 0x0009;
const SEND_INDICATION: u16 = 0x0016;
const ALLOCATE_SUCCESS: u16 = 0x0103;
const REFRESH_SUCCESS: u16 = 0x0104;
const ATTR_USERNAME: u16 = 0x0006;
const ATTR_INTEGRITY: u16 = 0x0008;
const ATTR_ERROR_CODE: u16 = 0x0009;
const ATTR_CHANNEL_NUMBER: u16 = 0x000c;
const ATTR_LIFETIME: u16 = 0x000d;
const ATTR_PEER: u16 = 0x0012;
const ATTR_REALM: u16 = 0x0014;
const ATTR_NONCE: u16 = 0x0015;
const ATTR_RELAYED: u16 = 0x0016;
const ATTR_EVEN_PORT: u16 = 0x0018;
const ATTR_INTEGRITY_SHA256: u16 = 0x001c;
const ATTR_PASSWORD_ALGORITHM: u16 = 0x001d;
const ATTR_PASSWORD_ALGORITHMS: u16 = 0x8002;
const COOKIE: [u8; 4] = [0x21, 0x12, 0xa4, 0x42];
/// PASSWORD-ALGORITHM(S) naming MD5, the only one the server offers.
const MD5: [u8; 4] = [0, 1, 0, 0];

/// How long the crate keeps a nonce (its `NONCE_LIFETIME`), from a moment before the guard sees
/// it go out.
const NONCE_LIFETIME: Duration = Duration::from_secs(3600);
/// How long a slot's nonce is handed out before the crate makes a fresh one: whoever gets it has
/// ten minutes before it goes stale, and the crate holds at most about two per slot, 8,194, which
/// it scans in 130-200 µs on an i7-1270P (30 s of flood from one address left 59,000 at first).
const ROTATE: Duration = Duration::from_secs(3000);
/// Slots for addresses outside, indexed by a keyed hash of the address: a flood from many
/// addresses shares them instead of growing the guard's state or the crate's nonces. The home
/// network and the advertised address share one more, which no flood from outside reaches.
const SLOTS: usize = 4096;

// Token buckets, as (burst, per second). A browser opens a relay for each of its connections (a
// phone has six in a six-person call), over UDP and TCP, from each of its addresses: a nonce for
// each, and a few permissions and channels.
/// Answers over UDP to one address outside, where addresses can be forged, from each of two
/// buckets: the guard's, a hundred bytes for a 20-byte request without valid credentials or with a
/// nonce not given there, and the crate's, forty bytes, to Binding requests, which a browser sends
/// with its first requests for a relay and mustn't take their answers. A victim of forged requests
/// gets a few small answers a second. A spray empties the slots past 16,384 requests a second
/// (6 Mbit/s) of a kind, then a caller is answered about as often as that is to the spray's rate,
/// and the answers take up to 26 Mbit/s of the server's upload. Over TCP, where addresses are real,
/// only answers to requests with a nonce not given there are counted: each is hashed first.
const ANSWERS_PER_ADDRESS: (f64, f64) = (64.0, 4.0);
/// The same from a bucket that a spray from forged addresses can't drain: renewals of a stale
/// nonce, and requests from an address the crate gave a relay, whose other connections would
/// otherwise retry all at once against a spray, as would a household's phones rejoining a call.
const ANSWERS_GIVEN: (f64, f64) = (256.0, 4.0);
/// The same in the home slot, where this server's own connections come from, a few dozen at once
/// when a call starts.
const ANSWERS_HOME: (f64, f64) = (1024.0, 8.0);
/// Allocations one address outside may make, so that churning relays can't keep the crate busy:
/// a backstop that a household never meets, six phones in calls (each 12 to 24 relays: one per
/// connection, over UDP and TCP, from one or two networks) rejoining three times at once, then
/// every nine seconds. Each person is held to their own share of relays, but a Galène group that
/// lets anonymous users in gives each of their clients a tag of its own.
const ALLOCATIONS_PER_ADDRESS: (f64, f64) = (512.0, 16.0);
/// One person (a tag) may hold an eighth of the server's relays, 128 of 1,024: a phone in a
/// six-person call holds 12 to 24, 28 while it shares its screen, a person has at most four clients
/// in calls (with `max-clients-per-user` set to four), and an ICE restart briefly holds one
/// connection's twice. The server's own tag is held only to the server's cap.
const PERSON_SHARE: usize = 8;
/// One address outside may hold half of them, whoever it holds them for: a household's people
/// each have their share, and no address takes the whole server.
const ADDRESS_SHARE: usize = 2;
/// Requests one relay may make (`Refresh`, `CreatePermission`, `ChannelBind`), each a scan of the
/// crate's nonces: a few dozen when it starts, then one every few minutes.
const REQUESTS_PER_RELAY: (f64, f64) = (32.0, 0.2);
/// Peer addresses and channels one relay may hold, each a task and ~2 KB in the crate: a
/// browser's relay needs one per address of this server, the server's one per address of the
/// browser.
const PEERS_PER_RELAY: usize = 16;
const CHANNELS_PER_RELAY: usize = 16;
/// How long the crate holds a permission (its `PERMISSION_TIMEOUT`) and a channel (the
/// `channel_bind_timeout` the server leaves at its default) unless they are asked for again.
const PERMISSION_LIFETIME: Duration = Duration::from_secs(300);
const CHANNEL_LIFETIME: Duration = Duration::from_secs(600);

#[derive(Clone, Copy)]
struct Bucket {
    tokens: f64,
    at: Instant,
}

impl Bucket {
    /// A full bucket.
    fn new(now: Instant) -> Self {
        Bucket {
            tokens: f64::INFINITY,
            at: now,
        }
    }

    /// Takes a token if there is one, after adding those earned since the last call.
    fn take(&mut self, (burst, rate): (f64, f64), now: Instant) -> bool {
        self.tokens = (self.tokens + now.duration_since(self.at).as_secs_f64() * rate).min(burst);
        self.at = now;
        if self.tokens < 1.0 {
            return false;
        }
        self.tokens -= 1.0;
        true
    }
}

/// The buckets of the addresses in one slot, and the nonces the crate made for them, newest first.
#[derive(Clone)]
struct Slot {
    anyone: Bucket,
    binding: Bucket,
    /// For those who were given a nonce here.
    given: Bucket,
    allocations: Bucket,
    nonces: Vec<(Instant, Box<[u8]>)>,
    /// The last addresses here the crate gave a relay, and until when: as they were sent the
    /// nonce, they aren't forged.
    holders: Vec<(IpAddr, Instant)>,
    /// The slot of the home network and the advertised addresses.
    home: bool,
}

impl Slot {
    /// How long ago the crate made `nonce` for an address here, if it did.
    fn age(&self, nonce: &[u8], now: Instant) -> Option<Duration> {
        self.nonces
            .iter()
            .find(|n| *n.1 == *nonce)
            .map(|n| now.duration_since(n.0))
    }

    /// The nonce to hand out, unless it is time for a fresh one.
    fn current(&self, now: Instant) -> Option<&[u8]> {
        self.nonces
            .first()
            .filter(|n| now.duration_since(n.0) < ROTATE)
            .map(|n| &*n.1)
    }

    fn made(&mut self, nonce: &[u8], now: Instant) {
        // the UDP and TCP listeners may each have one made at once, and the last ones are in use
        self.nonces.insert(0, (now, nonce.into()));
        self.nonces.truncate(4);
    }

    /// Whether the crate gave the address `ip` a relay that lasts beyond `now`.
    fn holder(&self, ip: IpAddr, now: Instant) -> bool {
        self.holders.iter().any(|h| h.0 == ip && h.1 > now)
    }

    /// Takes a token for an answer to `ip`, about what `about` says: from those given a nonce or a
    /// relay here if it is either, else from anyone's.
    fn answer(&mut self, ip: IpAddr, about: About, now: Instant) -> bool {
        let (bucket, limit) = if about == About::StaleNonce || self.holder(ip, now) {
            (&mut self.given, ANSWERS_GIVEN)
        } else {
            (&mut self.anyone, ANSWERS_PER_ADDRESS)
        };
        bucket.take(if self.home { ANSWERS_HOME } else { limit }, now)
    }

    /// Notes that the crate gave the address `ip` a relay until `until`.
    fn held(&mut self, ip: IpAddr, until: Instant, now: Instant) {
        self.holders.retain(|h| h.0 != ip && h.1 > now);
        self.holders.insert(0, (ip, until));
        self.holders.truncate(4);
    }
}

/// What an answer to a request is about.
#[derive(Clone, Copy, PartialEq, Eq)]
enum About {
    /// A nonce given here that went stale.
    StaleNonce,
    /// Anything else.
    Other,
}

/// A client's relay, as the crate's answers describe it.
struct Relay {
    /// The slot of its client.
    slot: usize,
    /// The username it was given for, whose tag names its holder.
    user: Box<str>,
    /// Its address, by which the crate tells when it drops it.
    relayed: Option<SocketAddr>,
    until: Instant,
    requests: Bucket,
    /// The IPv4 peers and the channel numbers it asked for, and until when the crate holds them.
    peers: Vec<([u8; 4], Instant)>,
    channels: Vec<(u16, Instant)>,
}

impl Relay {
    /// Whether the relay may hold the peers and channels the request `b` names at `now`, which it
    /// then holds as long as the crate does.
    fn holds(&mut self, b: &[u8], now: Instant) -> bool {
        let named = |t| signed(b).filter(move |a| a.1 == t).map(|a| a.2);
        // whole IPv4 (family 1) or IPv6 addresses: the crate pads one to four bytes with zeros, so
        // a short one would name any of millions of peers
        let whole = |v: &[u8]| {
            matches!(
                (v.len(), v.get(..2)),
                (8, Some([0, 1])) | (20, Some([0, 2]))
            )
        };
        if named(ATTR_PEER).count() > PEERS_PER_RELAY || !named(ATTR_PEER).all(whole) {
            return false;
        }
        let mut peers = self.peers.clone();
        peers.retain(|p| p.1 > now);
        // the crate's relays are IPv4 and refuse other peers
        for v in named(ATTR_PEER) {
            if v.len() != 8 {
                continue;
            }
            hold(
                &mut peers,
                [v[4], v[5], v[6], v[7]],
                now + PERMISSION_LIFETIME,
            );
        }
        let mut channels = self.channels.clone();
        channels.retain(|c| c.1 > now);
        for n in named(ATTR_CHANNEL_NUMBER)
            .filter_map(|v| Some(u16::from_be_bytes([*v.first()?, *v.get(1)?])))
        {
            hold(&mut channels, n, now + CHANNEL_LIFETIME);
        }
        if peers.len() > PEERS_PER_RELAY || channels.len() > CHANNELS_PER_RELAY {
            return false;
        }
        (self.peers, self.channels) = (peers, channels);
        true
    }
}

/// Holds `x` in `held` until `until`, which renews it if it was there.
fn hold<T: PartialEq>(held: &mut Vec<(T, Instant)>, x: T, until: Instant) {
    match held.iter_mut().find(|h| h.0 == x) {
        Some(h) => h.1 = until,
        None => held.push((x, until)),
    }
}

/// The holder that the username `user` names.
fn tag(user: &str) -> &str {
    user.split_once(':').map_or(user, |u| u.1)
}

struct State {
    slots: Box<[Slot]>,
    /// The relays, by listener and client address.
    relays: HashMap<(usize, SocketAddr), Relay>,
    /// By listener, the client and username of the last Allocate passed to the crate, which answers
    /// each before it reads the next.
    allocating: HashMap<usize, (SocketAddr, Box<str>)>,
}

/// A request's credentials, as the crate reads them.
#[derive(Debug, PartialEq)]
enum Credentials<'msg> {
    /// None, or not the server's: the crate asks for them (401).
    Missing,
    /// Issued by the server, with this nonce: the crate goes on if it has it, else asks for a fresh
    /// one (438). Once it has expired, the crate takes it only for the relay it gave for it.
    Valid {
        nonce: &'msg [u8],
        user: &'msg str,
        expired: bool,
    },
}

/// What to do with a datagram that came in.
#[derive(Debug, PartialEq)]
pub(super) enum Verdict {
    /// Hand it to the crate.
    Pass,
    /// Drop it unanswered.
    Drop,
    /// Answer it in the crate's place.
    Answer(Vec<u8>),
}

/// How a datagram came in.
#[derive(Clone, Copy, PartialEq)]
pub(super) enum Transport {
    Udp,
    /// Where addresses can't be forged.
    Tcp,
}

#[expect(
    clippy::fn_params_excessive_bools,
    reason = "turns a decision, never a literal, into a verdict"
)]
fn pass(yes: bool) -> Verdict {
    if yes { Verdict::Pass } else { Verdict::Drop }
}

pub(super) struct Guard {
    issuer: Arc<Issuer>,
    /// The tag of the server's own connections.
    server: String,
    /// The addresses the server advertises.
    own: Vec<IpAddr>,
    /// The server's cap on relays.
    max_relays: usize,
    hasher: RandomState,
    state: Mutex<State>,
}

impl Guard {
    /// A guard for a server whose credentials `issuer` gives, that advertises the addresses `own`
    /// and holds at most `max_relays` relays.
    pub(super) fn new(issuer: Arc<Issuer>, own: Vec<IpAddr>, max_relays: usize) -> Self {
        let full = Bucket::new(Instant::now());
        let slot = |home| Slot {
            anyone: full,
            binding: full,
            given: full,
            allocations: full,
            nonces: vec![],
            holders: vec![],
            home,
        };
        let slots = (0..=SLOTS).map(|i| slot(i == SLOTS)).collect();
        let (relays, allocating) = (HashMap::new(), HashMap::new());
        Guard {
            server: issuer.tag(Holder::Server),
            issuer,
            own,
            max_relays,
            hasher: RandomState::new(),
            state: Mutex::new(State {
                slots,
                relays,
                allocating,
            }),
        }
    }

    /// What to do with the datagram `b` that came from `from` to the listener `listener`, over
    /// `transport`.
    pub(super) fn admit(
        &self,
        b: &[u8],
        from: SocketAddr,
        listener: usize,
        transport: Transport,
    ) -> Verdict {
        self.admit_at(b, from, listener, transport, Instant::now())
    }

    fn admit_at(
        &self,
        b: &[u8],
        from: SocketAddr,
        listener: usize,
        transport: Transport,
        now: Instant,
    ) -> Verdict {
        let relayed = || pass(self.holds(listener, from, now));
        match stun_type(b) {
            // the crate answers it, to the address it came from
            Some(BINDING_REQUEST) => {
                let i = self.slot(from.ip().to_canonical());
                let limit = if i == SLOTS {
                    ANSWERS_HOME
                } else {
                    ANSWERS_PER_ADDRESS
                };
                pass(
                    transport == Transport::Tcp
                        || self.state.lock().slots[i].binding.take(limit, now),
                )
            }
            Some(t @ (ALLOCATE | REFRESH | CREATE_PERMISSION | CHANNEL_BIND)) => {
                self.request(b, t, from, listener, transport, now)
            }
            // data for a relay (ChannelData's top bits are 01): from others, an error logged for each
            Some(SEND_INDICATION) => relayed(),
            None if b.first().is_some_and(|x| x >> 6 == 1) => relayed(),
            // what the crate ignores or logs as an error: other methods and indications, responses,
            // malformed messages
            _ => Verdict::Drop,
        }
    }

    /// What to do with the request `b` of type `typ`.
    fn request(
        &self,
        b: &[u8],
        typ: u16,
        from: SocketAddr,
        listener: usize,
        transport: Transport,
        now: Instant,
    ) -> Verdict {
        let ip = from.ip().to_canonical();
        let i = self.slot(ip);
        let home = i == SLOTS;
        // what a request costs is charged before its integrity is checked, whatever its credentials:
        // past the limits, a flood of them costs no hashing
        let integrity =
            attributes(b).any(|a| matches!(a.1, ATTR_INTEGRITY | ATTR_INTEGRITY_SHA256));
        // whether its answer was charged
        let mut answered = false;
        if integrity && let Some(nonce) = signed(b).find(|a| a.1 == ATTR_NONCE) {
            let State { slots, relays, .. } = &mut *self.state.lock();
            let slot = &mut slots[i];
            match slot.age(nonce.2, now) {
                // given here and maybe still held by the crate: the request goes on only for a relay,
                // or for one, as below, so it is charged to the relay, or to the address's allocations
                Some(age) if age < NONCE_LIFETIME => {
                    let charged = match relays.get_mut(&(listener, from)).filter(|r| r.until > now)
                    {
                        Some(relay) => relay.requests.take(REQUESTS_PER_RELAY, now),
                        None => {
                            typ == ALLOCATE
                                && (home || slot.allocations.take(ALLOCATIONS_PER_ADDRESS, now))
                        }
                    };
                    if !charged {
                        return Verdict::Drop;
                    }
                }
                // not given here, or gone stale: answered, as below, and charged for it now, before
                // it is hashed, over TCP too
                age => {
                    let about = if age.is_some() {
                        About::StaleNonce
                    } else {
                        About::Other
                    };
                    if !slot.answer(ip, about, now) {
                        return Verdict::Drop;
                    }
                    answered = true;
                }
            }
        }
        // the crate refuses it as malformed (400)
        let Some(credentials) = self.credentials(b) else {
            return Verdict::Drop;
        };
        let mut state = self.state.lock();
        let State {
            slots,
            relays,
            allocating,
        } = &mut *state;
        let slot = &mut slots[i];
        let relay = relays.get(&(listener, from)).filter(|r| r.until > now);
        // an expired credential holds only the relay given for it: else the crate asks for another
        let credentials = match credentials {
            Credentials::Valid {
                user,
                expired: true,
                ..
            } if relay.is_none_or(|r| *r.user != *user) => Credentials::Missing,
            c @ (Credentials::Missing | Credentials::Valid { .. }) => c,
        };
        // the answer's code, and whether the crate may be handed the request to make a fresh
        // nonce: it would let one made for another slot through
        let (code, fresh) = match credentials {
            Credentials::Missing => (1, true),
            Credentials::Valid { nonce, user, .. } => match slot.age(nonce, now) {
                // made for this slot and maybe still held by the crate: the request goes on
                Some(age) if age < NONCE_LIFETIME && typ == ALLOCATE => {
                    let person = tag(user);
                    let room = |of: &dyn Fn(&Relay) -> bool, share| {
                        relays.values().filter(|r| r.until > now && of(r)).count()
                            < self.max_relays / share
                    };
                    // charged above; the crate gives a client no second relay: it answers this one
                    // again, or refuses it
                    let allowed = relay.is_some()
                        // EVEN-PORT would have it hold a second port, which no limit counts, and
                        // Chromium doesn't ask for it
                        || (attributes(b).all(|a| a.1 != ATTR_EVEN_PORT)
                            && (person == self.server || room(&|r| tag(&r.user) == person, PERSON_SHARE))
                            && (home || room(&|r| r.slot == i, ADDRESS_SHARE)));
                    if allowed {
                        allocating.insert(listener, (from, user.into()));
                    }
                    return pass(allowed);
                }
                Some(age) if age < NONCE_LIFETIME => {
                    // for a relay, charged above: without one the crate refuses it (437)
                    return pass(
                        relays
                            .get_mut(&(listener, from))
                            .is_some_and(|r| r.until > now && r.holds(b, now)),
                    );
                }
                // gone stale: renewed, charged above to a bucket only those who were given it can
                // drain
                Some(_) => (38, true),
                // made up, or made for another slot: forged addresses can't use one taken elsewhere
                None => (38, false),
            },
        };
        // a TCP client is at its address, and no one else can be sent its answers
        if !(answered || transport == Transport::Tcp || slot.answer(ip, About::Other, now)) {
            return Verdict::Drop;
        }
        match slot.current(now) {
            Some(nonce) => Verdict::Answer(challenge(b, code, nonce)),
            // time for a fresh one: the crate makes it, and the guard learns it from its answer
            None => pass(fresh),
        }
    }

    /// The request `b`'s credentials as the crate reads them, or `None` if it refuses them as
    /// malformed (400).
    fn credentials<'msg>(&self, b: &'msg [u8]) -> Option<Credentials<'msg>> {
        let find = |t| attributes(b).find(|a| a.1 == t);
        let (sha256, sha1) = (find(ATTR_INTEGRITY_SHA256), find(ATTR_INTEGRITY));
        if sha256.is_none() && sha1.is_none() {
            return Some(Credentials::Missing);
        }
        let value = |t| signed(b).find(|a| a.1 == t).map(|a| a.2);
        let text = |t| value(t).and_then(|v| str::from_utf8(v).ok());
        let (Some(nonce), Some(user), Some(realm)) =
            (text(ATTR_NONCE), text(ATTR_USERNAME), text(ATTR_REALM))
        else {
            return None;
        };
        let algorithms = (
            value(ATTR_PASSWORD_ALGORITHMS),
            value(ATTR_PASSWORD_ALGORITHM),
        );
        if algorithms != (None, None) && algorithms != (Some(&MD5[..]), Some(&MD5[..])) {
            return None;
        }
        // with the username's key, MESSAGE-INTEGRITY-SHA256, wherever it is, in place of
        // MESSAGE-INTEGRITY
        let verified = |key: &[u8]| match (sha256, sha1) {
            (Some((at, _, tag)), _) => verifies(hmac::HMAC_SHA256, key, b, at, tag),
            (None, Some((at, _, tag))) => {
                verifies(hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY, key, b, at, tag)
            }
            (None, None) => false,
        };
        Some(
            match (realm == REALM).then(|| self.issuer.key(user)).flatten() {
                Some((expiry, key)) if verified(&key) => Credentials::Valid {
                    nonce: nonce.as_bytes(),
                    user,
                    expired: expiry <= turn_server::unix_now(),
                },
                _ => Credentials::Missing,
            },
        )
    }

    /// Whether the address `ip` is at home: this server's own connections, and devices at home
    /// through the router, come from the home network or the advertised address.
    fn home(&self, ip: IpAddr) -> bool {
        matches!(ip, IpAddr::V4(a) if a.is_private() || a.is_link_local()) || self.own.contains(&ip)
    }

    /// The slot of the address `ip`; those at home share the last one.
    fn slot(&self, ip: IpAddr) -> usize {
        if self.home(ip) {
            SLOTS
        } else {
            (self.hasher.hash_one(ip) % SLOTS as u64) as usize
        }
    }

    /// Whether the crate gave the client at `from` on the listener `listener` a relay that lasts
    /// beyond `now`.
    fn holds(&self, listener: usize, from: SocketAddr, now: Instant) -> bool {
        self.state
            .lock()
            .relays
            .get(&(listener, from))
            .is_some_and(|r| r.until > now)
    }

    /// Whether a TCP client at `from` on the listener `listener` is kept when room is wanted: it
    /// holds a relay, or is at home.
    pub(super) fn keeps(&self, listener: usize, from: SocketAddr) -> bool {
        self.home(from.ip().to_canonical()) || self.holds(listener, from, Instant::now())
    }

    /// Learns from the datagram `b` the crate sends to `to` from the listener `listener`: a nonce
    /// it made, or a relay and its lifetime.
    pub(super) fn sent(&self, b: &[u8], to: SocketAddr, listener: usize) {
        self.sent_at(b, to, listener, Instant::now());
    }

    fn sent_at(&self, b: &[u8], to: SocketAddr, listener: usize, now: Instant) {
        let Some(&[x, y]) = b.get(..2) else { return };
        let typ = u16::from_be_bytes([x, y]);
        let value = |t| attributes(b).find(|a| a.1 == t).map(|a| a.2);
        if typ == ALLOCATE_SUCCESS || typ == REFRESH_SUCCESS {
            let Some(&[l0, l1, l2, l3]) = value(ATTR_LIFETIME) else {
                return;
            };
            let until = now + Duration::from_secs(u32::from_be_bytes([l0, l1, l2, l3]).into());
            let State {
                slots,
                relays,
                allocating,
            } = &mut *self.state.lock();
            let key = (listener, to);
            if until == now {
                relays.remove(&key);
            } else if typ == REFRESH_SUCCESS {
                if let Some(r) = relays.get_mut(&key) {
                    r.until = until;
                }
            } else {
                // the cap bounds those alive: drop those that ended
                if relays.len() >= self.max_relays {
                    relays.retain(|_, r| r.until > now);
                }
                let ip = to.ip().to_canonical();
                let slot = self.slot(ip);
                // for the credential of the Allocate it answers
                let user = allocating
                    .get(&listener)
                    .filter(|a| a.0 == to)
                    .map(|a| a.1.clone())
                    .unwrap_or_default();
                let relayed = value(ATTR_RELAYED).and_then(ipv4);
                let (requests, peers, channels) = (Bucket::new(now), Vec::new(), Vec::new());
                // the crate answers an Allocate again for the relay it gave; one given since the last
                // ended is another's
                match relays.get_mut(&key).filter(|r| r.until > now) {
                    Some(r) => r.until = until,
                    None => {
                        _ = relays.insert(
                            key,
                            Relay {
                                slot,
                                user,
                                relayed,
                                until,
                                requests,
                                peers,
                                channels,
                            },
                        )
                    }
                }
                slots[slot].held(ip, until, now);
            }
        } else if typ & 0xc110 == 0x0110
            && let Some(nonce) = value(ATTR_NONCE)
        {
            // an error response: the crate's 401 and 438 carry a fresh nonce
            let slot = self.slot(to.ip().to_canonical());
            self.state.lock().slots[slot].made(nonce, now);
        }
    }

    /// Forgets the relay at `relayed` of the client at `from`, which the crate dropped: one it gives
    /// the client later has another address.
    pub(super) fn closed(&self, from: SocketAddr, relayed: SocketAddr) {
        self.state
            .lock()
            .relays
            .retain(|k, r| k.1 != from || r.relayed != Some(relayed));
    }
}

/// The address in the XOR-RELAYED-ADDRESS value `v`, if IPv4, as the crate's relays are.
fn ipv4(v: &[u8]) -> Option<SocketAddr> {
    let &[_, 1, p0, p1, a, b, c, d] = v else {
        return None;
    };
    let port = u16::from_be_bytes([p0 ^ COOKIE[0], p1 ^ COOKIE[1]]);
    Some(SocketAddr::from((
        [a ^ COOKIE[0], b ^ COOKIE[1], c ^ COOKIE[2], d ^ COOKIE[3]],
        port,
    )))
}

/// The type of the STUN message `b`, if it is one the crate decodes: it ignores or logs as an error
/// what it doesn't.
fn stun_type(b: &[u8]) -> Option<u16> {
    let header = b.get(..20)?;
    let length = usize::from(u16::from_be_bytes([header[2], header[3]]));
    let end = || {
        attributes(b).last().map_or(20, |(at, _, value)| {
            at + 4 + value.len().next_multiple_of(4)
        })
    };
    (header[0] >> 6 == 0 && header[4..8] == COOKIE && b.len() == 20 + length && end() == b.len())
        .then(|| u16::from_be_bytes([header[0], header[1]]))
}

/// The attributes of the STUN message `b` as (offset, type, value), up to one that overruns it.
fn attributes(b: &[u8]) -> impl Iterator<Item = (usize, u16, &[u8])> {
    let mut at = 20;
    iter::from_fn(move || {
        let header = b.get(at..at + 4)?;
        let len = usize::from(u16::from_be_bytes([header[2], header[3]]));
        let attribute = (
            at,
            u16::from_be_bytes([header[0], header[1]]),
            b.get(at + 4..at + 4 + len)?,
        );
        at += 4 + len.next_multiple_of(4);
        Some(attribute)
    })
}

/// The attributes of `b` the crate reads: those before the first integrity one.
fn signed(b: &[u8]) -> impl Iterator<Item = (usize, u16, &[u8])> {
    attributes(b).take_while(|a| !matches!(a.1, ATTR_INTEGRITY | ATTR_INTEGRITY_SHA256))
}

/// Whether `tag`, the value of the attribute at `at` in `b`, is the HMAC `algorithm` with `key` of
/// what precedes that attribute, with the header's length ending at the tag (RFC 8489, sections
/// 14.5 and 14.6).
fn verifies(algorithm: hmac::Algorithm, key: &[u8], b: &[u8], at: usize, tag: &[u8]) -> bool {
    let mut signed = b[..at].to_vec();
    signed[2..4].copy_from_slice(&((at - 20 + 4 + tag.len()) as u16).to_be_bytes());
    hmac::verify(&hmac::Key::new(algorithm, key), &signed, tag).is_ok()
}

/// The crate's answer to the request `b` asking for credentials (401) or a fresh nonce (438),
/// carrying `nonce` (its `respond_with_nonce`).
fn challenge(b: &[u8], code: u8, nonce: &[u8]) -> Vec<u8> {
    // the request's method and transaction, of the error response class
    let mut m = (u16::from_be_bytes([b[0], b[1]]) | 0x0110)
        .to_be_bytes()
        .to_vec();
    m.extend([0, 0]);
    m.extend(&b[4..20]);
    let error: [u8; 4] = [0, 0, 4, code];
    let attributes = [
        (ATTR_ERROR_CODE, &error[..]),
        (ATTR_NONCE, nonce),
        (ATTR_REALM, REALM.as_bytes()),
        (ATTR_PASSWORD_ALGORITHMS, &MD5),
    ];
    for (typ, value) in attributes {
        m.extend(typ.to_be_bytes());
        m.extend((value.len() as u16).to_be_bytes());
        m.extend(value);
        m.resize(m.len().next_multiple_of(4), 0);
    }
    let length = (m.len() - 20) as u16;
    m[2..4].copy_from_slice(&length.to_be_bytes());
    m
}

/// A listener's conn behind the guard: what comes in is checked, and answered or dropped, what
/// goes out is read for nonces and relays.
pub(super) struct Guarded {
    pub(super) conn: Arc<dyn Conn + Send + Sync>,
    pub(super) guard: Arc<Guard>,
    /// This listener's index: a relay belongs to the listener its client asked on.
    pub(super) listener: usize,
    pub(super) transport: Transport,
}

#[async_trait]
impl Conn for Guarded {
    async fn connect(&self, addr: SocketAddr) -> webrtc_util::Result<()> {
        self.conn.connect(addr).await
    }
    async fn recv(&self, buf: &mut [u8]) -> webrtc_util::Result<usize> {
        Ok(self.recv_from(buf).await?.0)
    }
    async fn recv_from(&self, buf: &mut [u8]) -> webrtc_util::Result<(usize, SocketAddr)> {
        loop {
            let (n, from) = self.conn.recv_from(buf).await?;
            match self
                .guard
                .admit(&buf[..n], from, self.listener, self.transport)
            {
                Verdict::Pass => return Ok((n, from)),
                Verdict::Drop => {}
                Verdict::Answer(answer) => {
                    let _ = self.conn.send_to(&answer, from).await;
                }
            }
        }
    }
    /// Unused: the crate sends with `send_to`.
    async fn send(&self, buf: &[u8]) -> webrtc_util::Result<usize> {
        self.conn.send(buf).await
    }
    async fn send_to(&self, buf: &[u8], target: SocketAddr) -> webrtc_util::Result<usize> {
        self.guard.sent(buf, target, self.listener);
        self.conn.send_to(buf, target).await
    }
    fn local_addr(&self) -> webrtc_util::Result<SocketAddr> {
        self.conn.local_addr()
    }
    fn remote_addr(&self) -> Option<SocketAddr> {
        self.conn.remote_addr()
    }
    async fn close(&self) -> webrtc_util::Result<()> {
        self.conn.close().await
    }
    fn as_any(&self) -> &(dyn Any + Send + Sync) {
        self
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;
    use std::net::{Ipv4Addr, Ipv6Addr};

    use stun::agent::TransactionId;
    use stun::attributes as attr;
    use stun::fingerprint::FINGERPRINT;
    use stun::integrity::MessageIntegrity;
    use stun::message::{
        CLASS_INDICATION, CLASS_REQUEST, CLASS_SUCCESS_RESPONSE, METHOD_ALLOCATE, METHOD_BINDING,
        METHOD_CHANNEL_BIND, METHOD_CREATE_PERMISSION, METHOD_REFRESH, METHOD_SEND, Message,
        MessageType, Method, Setter,
    };
    use stun::textattrs::TextAttribute;
    use tokio::net::UdpSocket;
    use turn::auth;
    use turn::proto::PROTO_UDP;
    use turn::proto::channum::ChannelNumber;
    use turn::proto::lifetime::Lifetime;
    use turn::proto::peeraddr::PeerAddress;
    use turn::proto::relayaddr::RelayedAddress;
    use turn::proto::reqtrans::RequestedTransport;

    use super::super::turn_server::Auth;
    use super::Transport::{Tcp, Udp};
    use super::*;
    use crate::IceServer;
    use std::net;
    use std::ops::{Range, RangeInclusive};
    use std::sync::LazyLock;
    use tokio::time;
    use turn::relay::relay_none::RelayAddressGeneratorNone;
    use turn::server::Server;
    use turn::server::config::{ConnConfig, ServerConfig};
    use webrtc_util::vnet::net::Net;

    /// The tests' credentials, and alice's.
    static ISSUER: LazyLock<Arc<Issuer>> = LazyLock::new(|| Arc::new(Issuer::try_new().unwrap()));
    static ALICE: LazyLock<(String, String)> =
        LazyLock::new(|| issued(Holder::User("alice"), 3600));

    /// A credential for `who` that expires `secs` from now, or ago if negative.
    fn issued(who: Holder, secs: i64) -> (String, String) {
        ISSUER.issue(who, turn_server::unix_now().saturating_add_signed(secs))
    }

    fn guard() -> Guard {
        Guard::new(ISSUER.clone(), vec!["203.0.113.1".parse().unwrap()], 1024)
    }

    /// The long-term key of alice's credential.
    fn alice_key() -> Vec<u8> {
        auth::generate_auth_key(&ALICE.0, REALM, &ALICE.1)
    }

    fn build(typ: MessageType, setters: Vec<Box<dyn Setter>>) -> Vec<u8> {
        let mut all: Vec<Box<dyn Setter>> = vec![Box::new(TransactionId::new()), Box::new(typ)];
        all.extend(setters);
        let mut m = Message::new();
        m.build(&all).unwrap();
        m.raw
    }

    fn bare(method: Method) -> Vec<u8> {
        build(MessageType::new(method, CLASS_REQUEST), vec![])
    }

    /// A request by `user` with `attributes`, then credentials for `realm` and `password`, and
    /// `nonce`.
    fn request_by(
        user: &str,
        method: Method,
        mut attributes: Vec<Box<dyn Setter>>,
        realm: &str,
        password: &str,
        nonce: &str,
    ) -> Vec<u8> {
        attributes.push(Box::new(TextAttribute::new(
            attr::ATTR_USERNAME,
            user.into(),
        )));
        attributes.push(Box::new(TextAttribute::new(attr::ATTR_REALM, realm.into())));
        attributes.push(Box::new(TextAttribute::new(attr::ATTR_NONCE, nonce.into())));
        let integrity =
            MessageIntegrity::new_long_term_integrity(user.into(), realm.into(), password.into());
        attributes.push(Box::new(integrity));
        attributes.push(Box::new(FINGERPRINT));
        build(MessageType::new(method, CLASS_REQUEST), attributes)
    }

    /// A request with `attributes` and alice's credential, and `nonce`.
    fn signed(method: Method, attributes: Vec<Box<dyn Setter>>, nonce: &str) -> Vec<u8> {
        request_by(&ALICE.0, method, attributes, REALM, &ALICE.1, nonce)
    }

    /// An Allocate with `credential` and `nonce`.
    fn allocate_by((user, password): &(String, String), nonce: &str) -> Vec<u8> {
        request_by(user, METHOD_ALLOCATE, vec![], REALM, password, nonce)
    }

    /// `b` with MESSAGE-INTEGRITY-SHA256 for `key` in place of its MESSAGE-INTEGRITY and what
    /// follows.
    fn sha256(mut b: Vec<u8>, key: &[u8]) -> Vec<u8> {
        let at = attributes(&b).find(|a| a.1 == ATTR_INTEGRITY).unwrap().0;
        b.truncate(at);
        b[2..4].copy_from_slice(&((at - 20 + 36) as u16).to_be_bytes());
        let tag = hmac::sign(&hmac::Key::new(hmac::HMAC_SHA256, key), &b);
        b.extend([0x00, 0x1c, 0x00, 0x20]);
        b.extend(tag.as_ref());
        b
    }

    /// An attribute of any type and value.
    struct Raw(u16, Vec<u8>);

    impl Setter for Raw {
        fn add_to(&self, m: &mut Message) -> Result<(), stun::Error> {
            m.add(attr::AttrType(self.0), &self.1);
            Ok(())
        }
    }

    fn raw(typ: u16, value: &[u8]) -> Box<dyn Setter> {
        Box::new(Raw(typ, value.to_vec()))
    }

    /// The crate's answer giving out `nonce`.
    fn made(nonce: &str) -> Vec<u8> {
        challenge(&bare(METHOD_ALLOCATE), 1, nonce.as_bytes())
    }

    /// The crate's answer to an Allocate or a Refresh, for a relay of `lifetime` seconds.
    fn granted(method: Method, lifetime: u64) -> Vec<u8> {
        build(
            MessageType::new(method, CLASS_SUCCESS_RESPONSE),
            vec![Box::new(Lifetime(Duration::from_secs(lifetime)))],
        )
    }

    /// The crate's answer to an Allocate, for a relay at `relayed`.
    fn granted_at(relayed: SocketAddr) -> Vec<u8> {
        let lifetime = Box::new(Lifetime(Duration::from_secs(600)));
        let at = Box::new(RelayedAddress {
            ip: relayed.ip(),
            port: relayed.port(),
        });
        build(
            MessageType::new(METHOD_ALLOCATE, CLASS_SUCCESS_RESPONSE),
            vec![at, lifetime],
        )
    }

    /// The code of the error response `b`.
    fn code(b: &[u8]) -> u16 {
        let e = attributes(b).find(|a| a.1 == ATTR_ERROR_CODE).unwrap().2;
        u16::from(e[2]) * 100 + u16::from(e[3])
    }

    fn nonce_of(b: &[u8]) -> Option<&[u8]> {
        attributes(b).find(|a| a.1 == ATTR_NONCE).map(|a| a.2)
    }

    fn addr(s: &str) -> SocketAddr {
        s.parse().unwrap()
    }

    /// As many addresses as wanted, in documentation space.
    fn addresses() -> impl Iterator<Item = SocketAddr> {
        let ip = |i: u32| Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, (i >> 16) as u16, i as u16);
        (1..u32::MAX).map(move |i| SocketAddr::new(ip(i).into(), 5000))
    }

    #[test]
    fn messages_as_the_crate_reads_them() {
        assert_eq!(stun_type(&bare(METHOD_ALLOCATE)), Some(ALLOCATE));
        assert_eq!(
            stun_type(&signed(METHOD_REFRESH, vec![], "n")),
            Some(REFRESH)
        );
        assert_eq!(stun_type(&[0x40, 0, 0, 4, 1, 2, 3, 4]), None, "ChannelData");
        let mut cookie = bare(METHOD_ALLOCATE);
        cookie[4] ^= 1;
        assert_eq!(stun_type(&cookie), None, "a wrong magic cookie");
        let mut longer = bare(METHOD_ALLOCATE);
        longer.extend([0; 4]);
        assert_eq!(stun_type(&longer), None, "more than its length says");
        let mut overrun = signed(METHOD_REFRESH, vec![], "n");
        overrun[22..24].copy_from_slice(&1000u16.to_be_bytes());
        assert_eq!(
            stun_type(&overrun),
            None,
            "an attribute overrunning the message"
        );

        let g = guard();
        let valid = Some(Credentials::Valid {
            nonce: b"n",
            user: &ALICE.0,
            expired: false,
        });
        let missing = Some(Credentials::Missing);
        assert_eq!(g.credentials(&bare(METHOD_ALLOCATE)), missing);
        assert_eq!(g.credentials(&signed(METHOD_ALLOCATE, vec![], "n")), valid);
        let by =
            |user, realm, password| request_by(user, METHOD_ALLOCATE, vec![], realm, password, "n");
        assert_eq!(
            g.credentials(&by(&ALICE.0, REALM, "guess")),
            missing,
            "a wrong password"
        );
        assert_eq!(
            g.credentials(&by(&ALICE.0, "other.example", &ALICE.1)),
            missing,
            "another realm"
        );
        // the credential all clients shared before, made up, malformed, or forged from alice's
        let (expiry, tag) = ALICE.0.split_once(':').unwrap();
        let later = format!("{}:{tag}", expiry.parse::<u64>().unwrap() + 86400);
        let bob = issued(Holder::User("bob"), 3600);
        let bobs = format!("{expiry}:{}", super::tag(&bob.0));
        let (short, plus) = (format!("{expiry}:{}", &tag[1..]), format!("+{}", ALICE.0));
        for user in ["galene", "eve", &short, &plus, &later, &bobs] {
            assert_eq!(g.credentials(&by(user, REALM, &ALICE.1)), missing, "{user}");
        }
        assert_eq!(
            g.credentials(&allocate_by(&bob, "n")),
            Some(Credentials::Valid {
                nonce: b"n",
                user: &bob.0,
                expired: false
            })
        );
        let expired = issued(Holder::User("alice"), 0);
        let user = &expired.0;
        assert_eq!(
            g.credentials(&allocate_by(&expired, "n")),
            Some(Credentials::Valid {
                nonce: b"n",
                user,
                expired: true
            })
        );
        let mut tampered = signed(METHOD_REFRESH, vec![], "n");
        tampered[8] ^= 1;
        assert_eq!(g.credentials(&tampered), missing);
        let key = alice_key();
        let mut b = sha256(by(&ALICE.0, REALM, "guess"), &key);
        assert_eq!(
            g.credentials(&b),
            valid,
            "MESSAGE-INTEGRITY-SHA256 in place of MESSAGE-INTEGRITY"
        );
        let last = b.len() - 1;
        b[last] ^= 1;
        assert_eq!(g.credentials(&b), missing);
        let algorithms = |algorithm: [u8; 4]| {
            vec![
                raw(ATTR_PASSWORD_ALGORITHMS, &MD5),
                raw(ATTR_PASSWORD_ALGORITHM, &algorithm),
            ]
        };
        assert_eq!(
            g.credentials(&signed(METHOD_ALLOCATE, algorithms(MD5), "n")),
            valid,
            "MD5 asked for"
        );

        // what the crate refuses as malformed: no nonce, a username after the integrity attribute
        // (which it doesn't read), text that isn't UTF-8, a password algorithm it doesn't offer
        let integrity = || {
            Box::new(MessageIntegrity::new_long_term_integrity(
                ALICE.0.clone(),
                REALM.into(),
                ALICE.1.clone(),
            )) as Box<dyn Setter>
        };
        let text = |t, v: &str| raw(t, v.as_bytes());
        let typ = MessageType::new(METHOD_ALLOCATE, CLASS_REQUEST);
        for b in [
            build(
                typ,
                vec![
                    text(ATTR_USERNAME, &ALICE.0),
                    text(ATTR_REALM, REALM),
                    integrity(),
                ],
            ),
            build(
                typ,
                vec![
                    text(ATTR_REALM, REALM),
                    text(ATTR_NONCE, "n"),
                    integrity(),
                    text(ATTR_USERNAME, &ALICE.0),
                ],
            ),
            build(
                typ,
                vec![
                    raw(ATTR_USERNAME, &[0xff]),
                    text(ATTR_REALM, REALM),
                    text(ATTR_NONCE, "n"),
                    integrity(),
                ],
            ),
            signed(METHOD_ALLOCATE, algorithms([0, 2, 0, 0]), "n"),
        ] {
            assert_eq!(g.credentials(&b), None);
        }
    }

    /// The guard answers what the crate would answer with a fresh nonce, in the same words but with
    /// the nonce of the slot, and passes or drops what it wouldn't.
    #[tokio::test(flavor = "multi_thread")]
    async fn answers_as_the_crate_would() {
        let key = alice_key();
        // the crate alone
        let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let at = udp.local_addr().unwrap();
        let server = Server::new(ServerConfig {
            conn_configs: vec![ConnConfig {
                conn: Arc::new(udp),
                relay_addr_generator: Box::new(RelayAddressGeneratorNone {
                    address: "127.0.0.1".into(),
                    net: Arc::new(Net::new(None)),
                }),
            }],
            realm: REALM.into(),
            auth_handler: Arc::new(Auth(ISSUER.clone())),
            channel_bind_timeout: Duration::ZERO,
            alloc_close_notify: None,
        })
        .await
        .unwrap();
        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        client.connect(at).await.unwrap();
        let me = client.local_addr().unwrap();
        let ask = async |b: &[u8]| {
            client.send(b).await.unwrap();
            let mut buf = [0u8; 1500];
            let n = time::timeout(Duration::from_millis(500), client.recv(&mut buf))
                .await
                .ok()?
                .ok()?;
            Some(buf[..n].to_vec())
        };
        let g = Guard::new(ISSUER.clone(), vec![], 1024);

        // no nonce for this slot yet: the crate makes one
        let first = bare(METHOD_ALLOCATE);
        assert_eq!(g.admit(&first, me, 0, Udp), Verdict::Pass);
        let answer = ask(&first).await.unwrap();
        g.sent(&answer, me, 0);
        let nonce = str::from_utf8(nonce_of(&answer).unwrap())
            .unwrap()
            .to_owned();
        let transport = || {
            vec![Box::new(RequestedTransport {
                protocol: PROTO_UDP,
            }) as Box<dyn Setter>]
        };
        // Allocates: a request for a relay, which the client doesn't have, is dropped before its
        // credentials are checked
        let by = |user, realm, password| {
            request_by(user, METHOD_ALLOCATE, vec![], realm, password, &nonce)
        };
        let no_nonce = build(
            MessageType::new(METHOD_REFRESH, CLASS_REQUEST),
            vec![
                raw(ATTR_USERNAME, ALICE.0.as_bytes()),
                raw(ATTR_REALM, REALM.as_bytes()),
                Box::new(MessageIntegrity::new_long_term_integrity(
                    ALICE.0.clone(),
                    REALM.into(),
                    ALICE.1.clone(),
                )),
            ],
        );
        let expired = issued(Holder::User("alice"), -1);
        let forged = format!(
            "{}:{}",
            turn_server::unix_now() + 7200,
            super::tag(&ALICE.0)
        );
        let (answered, passed, dropped) = ('a', 'p', 'd');
        for (what, b, expected) in [
            (
                "Binding",
                build(MessageType::new(METHOD_BINDING, CLASS_REQUEST), vec![]),
                passed,
            ),
            ("no credentials", bare(METHOD_REFRESH), answered),
            ("a wrong password", by(&ALICE.0, REALM, "guess"), answered),
            (
                "another realm",
                by(&ALICE.0, "other.example", &ALICE.1),
                answered,
            ),
            ("a made-up user", by("eve", REALM, &ALICE.1), answered),
            (
                "the credential all clients shared before",
                by("galene", REALM, &ALICE.1),
                answered,
            ),
            ("a forged expiry", by(&forged, REALM, &ALICE.1), answered),
            (
                "an expired credential",
                by(&expired.0, REALM, &expired.1),
                answered,
            ),
            (
                "a made-up nonce",
                signed(METHOD_REFRESH, vec![], "made-up"),
                answered,
            ),
            (
                "a made-up nonce, SHA-256",
                sha256(signed(METHOD_REFRESH, vec![], "made-up"), &key),
                answered,
            ),
            ("no nonce", no_nonce, dropped),
            (
                "a Refresh without a relay",
                signed(METHOD_REFRESH, vec![], &nonce),
                dropped,
            ),
            (
                "an Allocate",
                signed(METHOD_ALLOCATE, transport(), &nonce),
                passed,
            ),
            ("a Refresh", signed(METHOD_REFRESH, vec![], &nonce), passed),
            (
                "a Refresh, SHA-256",
                sha256(signed(METHOD_REFRESH, vec![], &nonce), &key),
                passed,
            ),
        ] {
            let verdict = g.admit(&b, me, 0, Udp);
            let mut answer = ask(&b).await.expect(what);
            match verdict {
                Verdict::Answer(a) => {
                    assert_eq!(expected, answered, "{what}");
                    let at = attributes(&answer)
                        .find(|a| a.1 == ATTR_NONCE)
                        .expect(what)
                        .0;
                    let given = nonce_of(&a).unwrap();
                    answer[at + 4..at + 4 + given.len()].copy_from_slice(given);
                    assert_eq!(a, answer, "{what}");
                }
                // the crate answers without a fresh nonce: the guard learns the relay from it
                v @ (Verdict::Pass | Verdict::Drop) => {
                    assert_eq!(
                        expected,
                        if v == Verdict::Pass { passed } else { dropped },
                        "{what}"
                    );
                    assert!(nonce_of(&answer).is_none(), "{what}");
                    g.sent(&answer, me, 0);
                }
            }
        }
        server.close().await.unwrap();
    }

    #[test]
    fn buckets() {
        let t = Instant::now();
        let s = Duration::from_secs;
        let mut b = Bucket::new(t);
        let limit = (2.0, 0.5);
        assert!(
            b.take(limit, t) && b.take(limit, t) && !b.take(limit, t),
            "the burst"
        );
        assert!(!b.take(limit, t + s(1)), "half a token");
        assert!(
            b.take(limit, t + s(2)) && !b.take(limit, t + s(2)),
            "one every two seconds"
        );
        let later = t + s(100);
        assert!(
            b.take(limit, later) && b.take(limit, later) && !b.take(limit, later),
            "no more than the burst"
        );
    }

    /// However many addresses ask, the crate makes one nonce per slot until it is time for fresh
    /// ones, and the others get those.
    #[test]
    fn the_crate_makes_few_nonces() {
        let g = guard();
        let t = Instant::now();
        let spray = |now: Instant, round: usize| {
            let mut made = 0;
            for (i, from) in addresses().take(20_000).enumerate() {
                let b = bare(METHOD_ALLOCATE);
                match g.admit_at(&b, from, 0, Udp, now) {
                    Verdict::Pass => {
                        made += 1;
                        g.sent_at(
                            &challenge(&b, 1, format!("{round}-{i}").as_bytes()),
                            from,
                            0,
                            now,
                        );
                    }
                    Verdict::Answer(a) => {
                        let state = g.state.lock();
                        assert_eq!(nonce_of(&a), state.slots[g.slot(from.ip())].current(now));
                    }
                    Verdict::Drop => panic!("dropped"),
                }
            }
            made
        };
        let slots = addresses()
            .take(20_000)
            .map(|a| g.slot(a.ip()))
            .collect::<HashSet<_>>()
            .len();
        assert_eq!(spray(t, 0), slots);
        assert_eq!(spray(t + ROTATE - Duration::from_secs(1), 1), 0);
        assert_eq!(spray(t + ROTATE, 2), slots, "fresh ones");
    }

    #[test]
    fn nonces_hold_only_where_given() {
        let g = guard();
        let t = Instant::now();
        let a = addr("198.51.100.1:5000");
        let same = |o: &SocketAddr| g.slot(o.ip()) == g.slot(a.ip());
        let (other, mate) = (
            addresses().find(|o| !same(o)).unwrap(),
            addresses().find(same).unwrap(),
        );
        let unknown = addresses()
            .find(|o| !same(o) && g.slot(o.ip()) != g.slot(other.ip()))
            .unwrap();
        g.sent_at(&made("given"), a, 0, t);
        g.sent_at(&made("elsewhere"), other, 0, t);
        let allocate = signed(METHOD_ALLOCATE, vec![], "given");
        assert_eq!(g.admit_at(&allocate, a, 0, Udp, t), Verdict::Pass);
        // from another slot, as from a forged address: told to use its own...
        assert_eq!(
            g.admit_at(&allocate, other, 0, Udp, t),
            Verdict::Answer(challenge(&allocate, 38, b"elsewhere"))
        );
        // ...and not handed to the crate to make one, which would take this one
        assert_eq!(g.admit_at(&allocate, unknown, 0, Udp, t), Verdict::Drop);
        // from the same slot: it shares the address's allocations
        let from = |i: i32| if i % 2 == 0 { mate } else { a };
        let allocated =
            (0..600).filter(|&i| g.admit_at(&allocate, from(i), 0, Udp, t) == Verdict::Pass);
        assert_eq!(allocated.count(), 511);
    }

    #[test]
    fn stale_nonces_are_renewed_during_a_flood() {
        let g = guard();
        let t = Instant::now();
        let a = addr("198.51.100.1:5000");
        g.sent_at(&made("old"), a, 0, t);
        g.sent_at(&made("new"), a, 0, t + ROTATE);
        let later = t + NONCE_LIFETIME;
        // made-up nonces with the credential, from this address or forged as it...
        let made_up = signed(METHOD_REFRESH, vec![], "made-up");
        let answered = (0..100)
            .filter(|_| matches!(g.admit_at(&made_up, a, 0, Udp, later), Verdict::Answer(_)));
        assert_eq!(answered.count(), 64);
        // ...don't keep those given the old one from getting the new one
        let renewal = signed(METHOD_REFRESH, vec![], "old");
        assert_eq!(
            g.admit_at(&renewal, a, 0, Udp, later),
            Verdict::Answer(challenge(&renewal, 38, b"new"))
        );
        // with no fresh one to hand out, the crate makes one
        let b = addresses()
            .find(|o| g.slot(o.ip()) != g.slot(a.ip()))
            .unwrap();
        g.sent_at(&made("old"), b, 0, t);
        assert_eq!(g.admit_at(&renewal, b, 0, Udp, later), Verdict::Pass);
    }

    #[test]
    fn limits() {
        let g = guard();
        let t = Instant::now();
        let (a, own) = (addr("198.51.100.1:5000"), addr("203.0.113.1:5000"));
        for from in [a, own] {
            g.sent_at(&made("n"), from, 0, t);
        }
        let answer = |b: &[u8], from, tcp, now| {
            matches!(g.admit_at(b, from, 0, tcp, now), Verdict::Answer(_))
        };
        let answered =
            |b: &[u8], from, n, now| (0..n).filter(|_| answer(b, from, Udp, now)).count();
        let pass = |b: &[u8], from, now| g.admit_at(b, from, 0, Udp, now) == Verdict::Pass;
        let passed = |b: &[u8], from, n, now| (0..n).filter(|_| pass(b, from, now)).count();
        let (flood, binding) = (
            bare(METHOD_ALLOCATE),
            build(MessageType::new(METHOD_BINDING, CLASS_REQUEST), vec![]),
        );
        assert_eq!(answered(&flood, a, 100, t), 64, "one address's burst");
        assert_eq!(
            passed(&binding, a, 100, t),
            64,
            "Binding from a bucket of its own"
        );
        let t = t + Duration::from_secs(2);
        assert_eq!(
            passed(&binding, a, 100, t) + answered(&flood, a, 100, t),
            16,
            "then four a second each"
        );
        // over TCP, where an address is real, none is counted
        assert!(
            (0..1000).all(|_| answer(&flood, a, Tcp, t)
                && g.admit_at(&binding, a, 0, Tcp, t) == Verdict::Pass)
        );
        let allocate = signed(METHOD_ALLOCATE, vec![], "n");
        assert_eq!(
            passed(&allocate, a, 600, t),
            512,
            "allocations by one address"
        );
        assert_eq!(
            passed(&allocate, a, 600, t + Duration::from_secs(10)),
            160,
            "then 16 a second"
        );
        // the advertised address, like the home network, has more of both
        assert_eq!(answered(&flood, own, 1100, t), 1024);
        assert_eq!(passed(&allocate, own, 300, t), 300);
    }

    /// The phones of a household, behind one address, can rejoin calls, each its person's, but one
    /// address can't hold more than half of the relays.
    #[test]
    fn relays_per_address() {
        let g = guard();
        let t = Instant::now();
        let from = |port: u16| addr(&format!("198.51.100.1:{port}"));
        g.sent_at(&made("n"), from(1), 0, t);
        let names: Vec<String> = (0..8).map(|i| format!("user{i}")).collect();
        let people: Vec<_> = names
            .iter()
            .map(|n| issued(Holder::User(n), 3600))
            .collect();
        let allocated = |person: usize, port: u16, tcp, now| {
            let ok = g.admit_at(&allocate_by(&people[person], "n"), from(port), 0, tcp, now)
                == Verdict::Pass;
            if ok {
                g.sent_at(&granted(METHOD_ALLOCATE, 600), from(port), 0, now);
            }
            ok
        };
        // over UDP or TCP, asked for without credentials first
        let relay = |person, port: u16, now| {
            let tcp = if port.is_multiple_of(2) { Tcp } else { Udp };
            matches!(
                g.admit_at(&bare(METHOD_ALLOCATE), from(port), 0, tcp, now),
                Verdict::Answer(_)
            ) && allocated(person, port, tcp, now)
        };
        let release = |port, now| g.sent_at(&granted(METHOD_REFRESH, 0), from(port), 0, now);
        // six phones, each a person's, in calls with 24 relays each, joining, restarting ICE twice
        // at once, then rejoining every 20 seconds: each round's relays are released once the next
        // has its own
        for (round, secs) in [(0, 0), (1, 1), (2, 2), (3, 22), (4, 42), (5, 62)] {
            let now = t + Duration::from_secs(secs);
            assert!(
                (0..144).all(|k| relay(usize::from(k / 24), 1000 + 200 * round + k, now)),
                "round {round}"
            );
            if round > 0 {
                for k in 0..144 {
                    release(1000 + 200 * (round - 1) + k, now);
                }
            }
        }
        // past half of the relays, with shares to spare, until one is released
        let t = t + Duration::from_secs(1000);
        assert_eq!(
            (0..600)
                .filter(|&k| allocated(usize::from(k / 128), 3000 + k, Udp, t))
                .count(),
            512
        );
        assert!(
            !allocated(7, 4000, Udp, t + Duration::from_secs(100)),
            "with allocations to spare"
        );
        release(3000, t);
        assert!(allocated(7, 4000, Udp, t + Duration::from_secs(100)));
    }

    /// Each person may hold an eighth of the relays, from whichever addresses, and others theirs;
    /// the server's own connections are held only to the server's cap.
    #[test]
    fn each_person_holds_a_share() {
        let g = guard();
        let t = Instant::now();
        let (a, b, own) = (
            addr("198.51.100.1:5000"),
            addr("198.51.100.2:5000"),
            addr("203.0.113.1:5000"),
        );
        for from in [a, b, own] {
            g.sent_at(&made("n"), from, 0, t);
        }
        let (bob, server) = (
            issued(Holder::User("bob"), 3600),
            issued(Holder::Server, 3600),
        );
        let at = |from: SocketAddr, port| SocketAddr::new(from.ip(), port);
        let allocated = |credential, from, relayed: SocketAddr| {
            let ok = g.admit_at(&allocate_by(credential, "n"), from, 0, Udp, t) == Verdict::Pass;
            if ok {
                g.sent_at(&granted_at(relayed), from, 0, t);
            }
            ok
        };
        let relayed = |port| addr(&format!("203.0.113.1:{port}"));
        let count = |credential, from, ports: Range<u16>| {
            ports
                .filter(|&p| allocated(credential, at(from, p), relayed(p)))
                .count()
        };
        let even = request_by(
            &ALICE.0,
            METHOD_ALLOCATE,
            vec![raw(ATTR_EVEN_PORT, &[0x80, 0, 0, 0])],
            REALM,
            &ALICE.1,
            "n",
        );
        assert_eq!(
            g.admit_at(&even, a, 0, Udp, t),
            Verdict::Drop,
            "a second port, held for 30 s"
        );
        assert_eq!(count(&*ALICE, a, 1000..1100), 100);
        assert_eq!(
            count(&*ALICE, b, 1100..1200),
            28,
            "a person's share, from any address"
        );
        let again = allocate_by(&ALICE, "n");
        assert_eq!(
            g.admit_at(&again, at(a, 1001), 0, Udp, t),
            Verdict::Pass,
            "sent again for a relay it has"
        );
        assert_eq!(
            count(&bob, a, 2000..2100),
            100,
            "another's, from the same address"
        );
        let another = issued(Holder::User("alice"), 7200);
        assert_eq!(count(&another, b, 1200..1210), 0, "with another credential");
        assert_eq!(
            count(&server, own, 3000..3300),
            300,
            "the server's own connections"
        );
        // room again once the crate drops a relay
        g.closed(at(a, 1000), relayed(1000));
        assert!(allocated(&ALICE, at(b, 1300), relayed(1300)));
        assert!(!allocated(&ALICE, at(b, 1301), relayed(1301)));
        // a notice the crate sends late, of a relay it dropped before giving the client another
        let since = relayed(1400);
        g.sent_at(&granted(METHOD_REFRESH, 0), at(b, 1300), 0, t);
        assert!(allocated(&ALICE, at(b, 1300), since));
        g.closed(at(b, 1300), relayed(1300));
        assert!(
            !allocated(&ALICE, at(b, 1302), relayed(1302)),
            "the one given since is counted"
        );
        g.closed(at(b, 1300), since);
        assert!(allocated(&ALICE, at(b, 1302), relayed(1302)));
    }

    /// An expired credential gets no relay, as in the crate, but the relay given for it while it
    /// was valid goes on.
    #[test]
    fn an_expired_credential_holds_only_its_relay() {
        let g = guard();
        let t = Instant::now();
        let a = addr("198.51.100.1:5000");
        g.sent_at(&made("n"), a, 0, t);
        let expired = issued(Holder::User("alice"), -1);
        let refresh = request_by(&expired.0, METHOD_REFRESH, vec![], REALM, &expired.1, "n");
        let asked = |b: &[u8], from| matches!(g.admit_at(b, from, 0, Udp, t), Verdict::Answer(c) if code(&c) == 401);
        assert!(asked(&allocate_by(&expired, "n"), a), "a relay");
        assert_eq!(
            g.admit_at(&refresh, a, 0, Udp, t),
            Verdict::Drop,
            "a Refresh without a relay"
        );
        // a relay given for it before it expired
        g.state.lock().allocating.insert(0, (a, expired.0.into()));
        g.sent_at(&granted(METHOD_ALLOCATE, 600), a, 0, t);
        assert_eq!(g.admit_at(&refresh, a, 0, Udp, t), Verdict::Pass);
        let other = issued(Holder::User("alice"), -2);
        assert!(
            asked(
                &request_by(&other.0, METHOD_REFRESH, vec![], REALM, &other.1, "n"),
                a
            ),
            "another credential"
        );
    }

    /// With a nonce given to its address, a request is charged before its integrity is checked,
    /// whatever its credentials: a flood of them, with a wrong password or a person's own, is
    /// hashed only within the limits of the relay it is for, or of the address's allocations.
    #[test]
    fn requests_are_charged_whatever_their_credentials() {
        let g = guard();
        let t = Instant::now();
        let a = addr("198.51.100.1:5000");
        g.sent_at(&made("n"), a, 0, t);
        let guess = |method| request_by(&ALICE.0, method, vec![], REALM, "guess", "n");
        assert_eq!(
            g.admit_at(&guess(METHOD_REFRESH), a, 0, Udp, t),
            Verdict::Drop,
            "for no relay"
        );
        assert_eq!(
            g.admit_at(&allocate_by(&ALICE, "n"), a, 0, Udp, t),
            Verdict::Pass
        );
        for _ in 0..511 {
            g.admit_at(&guess(METHOD_ALLOCATE), a, 0, Udp, t);
        }
        assert_eq!(
            g.admit_at(&allocate_by(&ALICE, "n"), a, 0, Udp, t),
            Verdict::Drop,
            "the address's allocations"
        );
        // a relay's requests, and Allocates sent again for it
        let b = addr("198.51.100.2:5000");
        g.sent_at(&made("m"), b, 0, t);
        g.state
            .lock()
            .allocating
            .insert(0, (b, ALICE.0.clone().into()));
        g.sent_at(&granted(METHOD_ALLOCATE, 600), b, 0, t);
        let again = request_by(&ALICE.0, METHOD_ALLOCATE, vec![], REALM, &ALICE.1, "m");
        assert_eq!(
            (0..40)
                .filter(|_| g.admit_at(&again, b, 0, Udp, t) == Verdict::Pass)
                .count(),
            32
        );
        let refresh = request_by(&ALICE.0, METHOD_REFRESH, vec![], REALM, &ALICE.1, "m");
        assert_eq!(g.admit_at(&refresh, b, 0, Udp, t), Verdict::Drop);
        assert_eq!(
            g.admit_at(&refresh, b, 0, Udp, t + Duration::from_secs(5)),
            Verdict::Pass
        );
    }

    /// A relay given to a client at the address and port of one that ended is the new one's.
    #[test]
    fn a_new_relay_replaces_one_that_ended() {
        let g = guard();
        let t = Instant::now();
        let a = addr("198.51.100.1:5000");
        let bob = issued(Holder::User("bob"), 3600);
        let given = |user: &str, relayed: u16, now| {
            g.state.lock().allocating.insert(0, (a, user.into()));
            g.sent_at(
                &granted_at(addr(&format!("203.0.113.1:{relayed}"))),
                a,
                0,
                now,
            );
        };
        given(&ALICE.0, 1000, t);
        given(&ALICE.0, 1000, t + Duration::from_secs(1)); // answered again
        given(&bob.0, 2000, t + Duration::from_secs(700));
        let state = g.state.lock();
        let relay = &state.relays[&(0, a)];
        assert_eq!(
            (&*relay.user, relay.relayed),
            (&*bob.0, Some(addr("203.0.113.1:2000")))
        );
    }

    #[test]
    fn home_is_a_slot_of_its_own() {
        let g = guard();
        let t = Instant::now();
        let own = addr("203.0.113.1:5000");
        // an address outside that hashes where the advertised one would
        let hashed = |ip: IpAddr| g.hasher.hash_one(ip) % SLOTS as u64;
        let mate = addresses()
            .find(|o| hashed(o.ip()) == hashed(own.ip()))
            .unwrap();
        for from in [mate, own] {
            g.sent_at(&made("n"), from, 0, t);
        }
        let flood = bare(METHOD_ALLOCATE);
        let answer = |from| matches!(g.admit_at(&flood, from, 0, Udp, t), Verdict::Answer(_));
        let answered = |from| (0..2000).filter(|_| answer(from)).count();
        assert_eq!(answered(mate), 64);
        assert_eq!(
            answered(own),
            1024,
            "a flood from outside leaves home its answers"
        );
    }

    /// A browser's connections all ask at once, and again together: during a spray from forged
    /// addresses, once one has a relay the others are answered.
    #[test]
    fn a_relay_holders_other_connections_are_answered() {
        let g = guard();
        let t = Instant::now();
        let a = addr("198.51.100.1:5000");
        let forged = addresses()
            .find(|o| g.slot(o.ip()) == g.slot(a.ip()))
            .unwrap();
        g.sent_at(&made("n"), a, 0, t);
        let flood = bare(METHOD_ALLOCATE);
        let answer = |from| matches!(g.admit_at(&flood, from, 0, Udp, t), Verdict::Answer(_));
        let answered = |from, n| (0..n).filter(|_| answer(from)).count();
        assert_eq!(answered(forged, 100), 64, "the spray empties the slot");
        assert_eq!(answered(a, 1), 0);
        g.sent_at(
            &granted(METHOD_ALLOCATE, 600),
            addr("198.51.100.1:5001"),
            0,
            t,
        );
        assert_eq!(
            answered(a, 300),
            256,
            "its other connections, from a bucket of their own"
        );
        assert_eq!(answered(forged, 1), 0);
        // with a nonce never given: credentials that don't hold, from the same buckets...
        let guess = request_by(&ALICE.0, METHOD_ALLOCATE, vec![], REALM, "guess", "made-up");
        let asked = |b: &[u8], from, t, c| matches!(g.admit_at(b, from, 0, Udp, t), Verdict::Answer(a) if code(&a) == c);
        let t = t + Duration::from_secs(1);
        assert_eq!(
            (0..10).filter(|_| asked(&guess, forged, t, 401)).count(),
            4,
            "four a second"
        );
        assert!(asked(&guess, a, t, 401));
        // ...and credentials that hold, from the same, before they are hashed
        let t = t + Duration::from_secs(1);
        while asked(&guess, a, t, 401) {}
        let made_up = signed(METHOD_ALLOCATE, vec![], "made-up");
        assert_eq!(g.admit_at(&made_up, a, 0, Udp, t), Verdict::Drop);
        assert!(asked(&made_up, forged, t, 438));
    }

    /// A relay holder's requests with a nonce not given there, its own credential's too, are
    /// charged to the bucket that lets them through before they are hashed: past it, a flood of
    /// them from its address costs no hashing.
    #[test]
    fn a_holders_made_up_nonces_are_charged() {
        let g = guard();
        let t = Instant::now();
        let a = addr("198.51.100.1:5000");
        g.sent_at(&made("n"), a, 0, t);
        g.state
            .lock()
            .allocating
            .insert(0, (a, ALICE.0.clone().into()));
        g.sent_at(&granted(METHOD_ALLOCATE, 600), a, 0, t);
        // from another port of the holder's address
        let flood = addr("198.51.100.1:6000");
        let made_up = signed(METHOD_REFRESH, vec![], "made-up");
        let answer = |now| matches!(g.admit_at(&made_up, flood, 0, Udp, now), Verdict::Answer(_));
        assert_eq!((0..5000).filter(|_| answer(t)).count(), 256);
        let mut given = g.state.lock().slots[g.slot(a.ip())].given;
        assert!(!given.take(ANSWERS_GIVEN, t), "charged");
        let t = t + Duration::from_secs(1);
        assert_eq!(
            (0..100).filter(|_| answer(t)).count(),
            4,
            "then four a second"
        );
    }

    /// Over TCP too, where answers aren't counted, a request with a nonce not given to its address
    /// is hashed only within the slot's limits: with a person's tag and an expiry never issued,
    /// each would cost a key's derivation as well as its integrity's HMAC. Renewals of a stale
    /// nonce are still answered.
    #[test]
    fn nonces_not_given_are_limited_over_tcp_too() {
        let g = guard();
        let t = Instant::now();
        let a = addr("198.51.100.1:5000");
        g.sent_at(&made("old"), a, 0, t);
        g.sent_at(&made("new"), a, 0, t + ROTATE);
        let t = t + NONCE_LIFETIME;
        let forged = format!("{}:{}", turn_server::unix_now() + 7777, tag(&ALICE.0));
        assert!(
            !ISSUER.keys.lock().contains_key(&forged),
            "derived for each request"
        );
        let guess = request_by(&forged, METHOD_REFRESH, vec![], REALM, "guess", "made-up");
        let made_up = signed(METHOD_REFRESH, vec![], "made-up");
        let answer = |b: &[u8], now| matches!(g.admit_at(b, a, 0, Tcp, now), Verdict::Answer(_));
        assert_eq!((0..5000).filter(|_| answer(&guess, t)).count(), 64);
        assert_eq!(
            (0..5000).filter(|_| answer(&made_up, t)).count(),
            0,
            "with the right password"
        );
        let t = t + Duration::from_secs(1);
        assert_eq!(
            (0..100).filter(|_| answer(&made_up, t)).count(),
            4,
            "then four a second"
        );
        let renewal = signed(METHOD_REFRESH, vec![], "old");
        assert_eq!(
            g.admit_at(&renewal, a, 0, Tcp, t),
            Verdict::Answer(challenge(&renewal, 38, b"new"))
        );
    }

    #[test]
    fn a_relay_holds_few_peers_and_channels() {
        let g = guard();
        let t = Instant::now();
        let s = Duration::from_secs;
        let a = addr("198.51.100.1:5000");
        g.sent_at(&made("n"), a, 0, t);
        let ok = |b: &[u8], listener, now| g.admit_at(b, a, listener, Udp, now) == Verdict::Pass;
        let refresh = signed(METHOD_REFRESH, vec![], "n");
        assert!(
            !ok(&refresh, 0, t),
            "no relay yet: the crate would refuse it"
        );
        g.sent_at(&granted(METHOD_ALLOCATE, 3600), a, 0, t);
        assert!(ok(&refresh, 0, t));
        assert!(!ok(&refresh, 1, t), "for one on another listener");

        let peer = |i| {
            Box::new(PeerAddress {
                ip: Ipv4Addr::new(203, 0, 113, i).into(),
                port: 9,
            }) as Box<dyn Setter>
        };
        let permit = |peers: Vec<u8>| {
            signed(
                METHOD_CREATE_PERMISSION,
                peers.into_iter().map(peer).collect(),
                "n",
            )
        };
        assert!(!ok(&permit((1..=17).collect()), 0, t), "17 peers at once");
        assert!((1..=16).all(|i| ok(&permit(vec![i]), 0, t)));
        assert!(!ok(&permit(vec![17]), 0, t), "a 17th peer");
        assert!(ok(&permit(vec![1, 16]), 0, t), "peers it has");
        let t = t + s(200);
        let bind = |n: u16| {
            signed(
                METHOD_CHANNEL_BIND,
                vec![Box::new(ChannelNumber(0x4000 + n)), peer(1)],
                "n",
            )
        };
        assert!((0..16).all(|n| ok(&bind(n), 0, t)));
        assert!(!ok(&bind(16), 0, t), "a 17th channel");
        assert!(ok(&bind(0), 0, t), "a channel it has");
        // held as long as the crate holds them: peers 300 s and channels 600 s from when last
        // asked for, peer 1 by the channels
        assert!(!ok(&permit(vec![17]), 0, t + s(99)));
        assert!(
            ok(&permit(vec![17]), 0, t + s(100)),
            "a peer in place of those gone"
        );
        assert!(!ok(&bind(16), 0, t + s(599)));
        assert!(
            ok(&bind(16), 0, t + s(600)),
            "a channel in place of those gone"
        );

        // the crate pads one to four bytes of address with zeros, so a short one names any of
        // millions of peers; it refuses IPv6 peers itself
        let t = t + s(1000);
        let named = |v: &[u8]| signed(METHOD_CREATE_PERMISSION, vec![raw(ATTR_PEER, v)], "n");
        let ipv6 = [&[0, 2, 0, 9][..], &[0x20, 0x01, 0x0d, 0xb8], &[0; 12]].concat();
        let (ipv4, family) = ([0, 1, 0, 9, 1, 2, 3, 4], [1, 1, 0, 9, 1, 2, 3, 4]);
        for v in [
            &ipv4[..7],
            &ipv4[..5],
            &ipv4[..3],
            &ipv4[..1],
            &family,
            &ipv6[..8],
            &ipv6[..19],
            &ipv4.repeat(3),
        ] {
            assert!(!ok(&named(v), 0, t), "{v:?}");
        }
        let channel = |v: &[u8]| {
            signed(
                METHOD_CHANNEL_BIND,
                vec![Box::new(ChannelNumber(0x4000)), raw(ATTR_PEER, v)],
                "n",
            )
        };
        assert!(!ok(&channel(&ipv4[..7]), 0, t));
        assert!(ok(&named(&ipv6), 0, t) && ok(&named(&ipv4), 0, t) && ok(&channel(&ipv4), 0, t));

        // requests: 32 at once, then one every five seconds
        let t = t + s(200);
        assert_eq!((0..40).filter(|_| ok(&refresh, 0, t)).count(), 32);
        assert!(ok(&refresh, 0, t + s(5)));
        // gone when the crate ends it, or when its lifetime does
        g.sent_at(&granted(METHOD_REFRESH, 0), a, 0, t);
        assert!(!ok(&refresh, 0, t + s(60)));
        g.sent_at(&granted(METHOD_ALLOCATE, 600), a, 0, t);
        assert!(ok(&refresh, 0, t + s(60)));
        assert!(!ok(&refresh, 0, t + s(600)));
    }

    #[test]
    fn data_only_from_relays() {
        let g = guard();
        let t = Instant::now();
        let a = addr("198.51.100.1:5000");
        let channel_data = vec![0x40, 0, 0, 4, 1, 2, 3, 4];
        let send = build(MessageType::new(METHOD_SEND, CLASS_INDICATION), vec![]);
        for b in [&channel_data, &send] {
            assert_eq!(g.admit_at(b, a, 0, Udp, t), Verdict::Drop, "no relay");
        }
        // and a TCP client is kept when room is wanted only if it holds one, or is at home
        assert!(!g.keeps(0, a) && g.keeps(0, addr("203.0.113.1:5000")));
        g.sent_at(&granted(METHOD_ALLOCATE, 600), a, 0, t);
        assert!(g.keeps(0, a) && !g.keeps(1, a));
        for b in [&channel_data, &send] {
            assert_eq!(g.admit_at(b, a, 0, Udp, t), Verdict::Pass);
        }
        // what the crate ignores or logs as an error, whoever sends it
        let mut cookie = bare(METHOD_ALLOCATE);
        cookie[4] ^= 1;
        let mut other_method = bare(METHOD_ALLOCATE);
        other_method[1] = 0x0a;
        for b in [
            build(
                MessageType::new(METHOD_BINDING, CLASS_SUCCESS_RESPONSE),
                vec![],
            ),
            build(MessageType::new(METHOD_BINDING, CLASS_INDICATION), vec![]),
            other_method,
            cookie,
            vec![0xc0; 20],
        ] {
            assert_eq!(g.admit_at(&b, a, 0, Udp, t), Verdict::Drop);
        }
        let binding = build(MessageType::new(METHOD_BINDING, CLASS_REQUEST), vec![]);
        assert_eq!(g.admit_at(&binding, a, 0, Udp, t), Verdict::Pass);
    }

    /// A TURN server on a free port, and alice's credential.
    async fn server() -> (crate::TurnServer, IceServer, u16) {
        let port = net::UdpSocket::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        let ts = crate::TurnServer::new(&format!("127.0.0.1:{port}"));
        ts.start().await.unwrap();
        let alice = ts.credential(Holder::User("alice")).unwrap();
        (ts, alice, port)
    }

    /// Sends `b` from `udp` and returns the answer, if any comes within half a second.
    async fn ask(udp: &UdpSocket, b: &[u8]) -> Option<Vec<u8>> {
        udp.send(b).await.unwrap();
        let mut buf = [0u8; 1500];
        let n = time::timeout(Duration::from_millis(500), udp.recv(&mut buf))
            .await
            .ok()?
            .ok()?;
        Some(buf[..n].to_vec())
    }

    async fn socket(from: &str, port: u16) -> UdpSocket {
        let udp = UdpSocket::bind(from).await.unwrap();
        udp.connect(("127.0.0.1", port)).await.unwrap();
        udp
    }

    fn succeeded(answer: Option<&[u8]>) -> bool {
        answer.is_some_and(|b| u16::from_be_bytes([b[0], b[1]]) & 0x0110 == 0x0100)
    }

    /// A nonce taken from one address gets no relay from others, as from forged addresses.
    #[tokio::test(flavor = "multi_thread")]
    async fn forged_addresses_get_no_relay() {
        let (ts, alice, port) = server().await;
        let given = socket("127.0.0.2:0", port).await;
        let nonce = ask(&given, &bare(METHOD_ALLOCATE)).await.unwrap();
        let nonce = str::from_utf8(nonce_of(&nonce).unwrap())
            .unwrap()
            .to_owned();
        let transport = vec![Box::new(RequestedTransport {
            protocol: PROTO_UDP,
        }) as Box<dyn Setter>];
        let allocate = request_by(
            &alice.username,
            METHOD_ALLOCATE,
            transport,
            REALM,
            &alice.credential,
            &nonce,
        );
        let mut relays = 0;
        for i in 10..18 {
            let forged = socket(&format!("127.0.0.{i}:0"), port).await;
            let answer = ask(&forged, &allocate).await;
            relays += usize::from(succeeded(answer.as_deref()));
            // with a nonce made for its slot, it is told to use that one
            ask(&forged, &bare(METHOD_ALLOCATE)).await.unwrap();
            let answer = ask(&forged, &allocate).await;
            assert!(
                answer.as_ref().is_some_and(|b| nonce_of(b).is_some()),
                "told to use its own"
            );
            relays += usize::from(succeeded(answer.as_deref()));
        }
        // none, unless an address shares the slot of 127.0.0.2 (one chance in 4,096 each)
        assert!(relays <= 2, "{relays} relays");
        assert!(
            succeeded(ask(&given, &allocate).await.as_deref()),
            "from the address it was given to"
        );
        ts.stop().await.unwrap();
    }

    /// Past its peers, a relay's requests go unanswered: the crate would hold whatever it is asked.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_relay_holds_few_permissions() {
        let (ts, alice, port) = server().await;
        let udp = socket("127.0.0.2:0", port).await;
        let nonce = ask(&udp, &bare(METHOD_ALLOCATE)).await.unwrap();
        let nonce = str::from_utf8(nonce_of(&nonce).unwrap())
            .unwrap()
            .to_owned();
        let request = |method, attributes| {
            request_by(
                &alice.username,
                method,
                attributes,
                REALM,
                &alice.credential,
                &nonce,
            )
        };
        let transport = vec![Box::new(RequestedTransport {
            protocol: PROTO_UDP,
        }) as Box<dyn Setter>];
        assert!(succeeded(
            ask(&udp, &request(METHOD_ALLOCATE, transport))
                .await
                .as_deref()
        ));
        let permit = |peers: RangeInclusive<u8>| {
            let peer = |i| PeerAddress {
                ip: Ipv4Addr::new(203, 0, 113, i).into(),
                port: 9,
            };
            request(
                METHOD_CREATE_PERMISSION,
                peers
                    .map(|i| Box::new(peer(i)) as Box<dyn Setter>)
                    .collect(),
            )
        };
        assert_eq!(ask(&udp, &permit(1..=17)).await, None);
        // 16 peers of three address bytes each, which the crate would pad with zeros and hold
        let short = |i| raw(ATTR_PEER, &[0, 1, 0, 9, 203, 0, i]);
        assert_eq!(
            ask(
                &udp,
                &request(METHOD_CREATE_PERMISSION, (1..=16).map(short).collect())
            )
            .await,
            None
        );
        assert!(succeeded(ask(&udp, &permit(1..=16)).await.as_deref()));
        assert_eq!(ask(&udp, &permit(17..=17)).await, None);
        assert!(succeeded(ask(&udp, &permit(16..=16)).await.as_deref()));
        ts.stop().await.unwrap();
    }

    /// The nonce a server on `port` gives the address of `udp`.
    async fn nonce(udp: &UdpSocket) -> String {
        let answer = ask(udp, &bare(METHOD_ALLOCATE)).await.unwrap();
        str::from_utf8(nonce_of(&answer).unwrap())
            .unwrap()
            .to_owned()
    }

    /// Whether `credential` gets a relay through `udp`, with `nonce`.
    async fn relay_for(udp: &UdpSocket, credential: &(String, String), nonce: &str) -> bool {
        let transport = vec![Box::new(RequestedTransport {
            protocol: PROTO_UDP,
        }) as Box<dyn Setter>];
        let (user, password) = credential;
        succeeded(
            ask(
                udp,
                &request_by(user, METHOD_ALLOCATE, transport, REALM, password, nonce),
            )
            .await
            .as_deref(),
        )
    }

    /// Against a running server: a person gets their share of relays from any address, then none,
    /// while another gets theirs from the same address; and the credentials it didn't issue, or
    /// that expired, get none.
    #[tokio::test(flavor = "multi_thread")]
    async fn people_have_relays_of_their_own() {
        let (ts, _, port) = server().await;
        let issued = |who, secs: i64| {
            let issuer = ts.issuer.lock();
            issuer
                .as_ref()
                .unwrap()
                .0
                .issue(who, turn_server::unix_now().saturating_add_signed(secs))
        };
        let (alice, bob) = (
            issued(Holder::User("alice"), 3600),
            issued(Holder::User("bob"), 3600),
        );
        let (two, three) = (
            socket("127.0.0.2:0", port).await,
            socket("127.0.0.3:0", port).await,
        );
        let (n2, n3) = (nonce(&two).await, nonce(&three).await);
        let mut held = Vec::new();
        for i in 0..128 {
            let (from, nonce) = if i % 2 == 0 {
                ("127.0.0.2:0", &n2)
            } else {
                ("127.0.0.3:0", &n3)
            };
            let udp = socket(from, port).await;
            assert!(relay_for(&udp, &alice, nonce).await, "relay {i}");
            held.push((udp, nonce.clone()));
        }
        let four = socket("127.0.0.4:0", port).await;
        let n4 = nonce(&four).await;
        assert!(!relay_for(&four, &alice, &n4).await, "past alice's share");
        assert!(
            relay_for(&socket("127.0.0.2:0", port).await, &bob, &n2).await,
            "bob's, from the same address"
        );
        // alice releases one: room for another
        let (udp, n) = &held[0];
        let release = vec![Box::new(Lifetime(Duration::ZERO)) as Box<dyn Setter>];
        assert!(succeeded(
            ask(
                udp,
                &request_by(&alice.0, METHOD_REFRESH, release, REALM, &alice.1, n)
            )
            .await
            .as_deref()
        ));
        assert!(relay_for(&four, &alice, &n4).await);

        let (expiry, tag) = bob.0.split_once(':').unwrap();
        let forged = (
            format!("{}:{tag}", expiry.parse::<u64>().unwrap() + 1),
            bob.1.clone(),
        );
        let elsewhere = (
            bob.0.clone(),
            Issuer::try_new().unwrap().issue(Holder::User("bob"), 0).1,
        );
        let wrong_tag = (format!("{expiry}:{}", super::tag(&alice.0)), bob.1.clone());
        for (what, credential) in [
            ("expired", issued(Holder::User("bob"), -1)),
            ("forged expiry", forged),
            ("another person's tag", wrong_tag),
            ("another server's password", elsewhere),
            ("the old shared username", ("galene".into(), bob.1.clone())),
            ("malformed", (format!("{expiry}:short"), bob.1.clone())),
        ] {
            let udp = socket("127.0.0.5:0", port).await;
            let n5 = nonce(&udp).await;
            let transport = vec![Box::new(RequestedTransport {
                protocol: PROTO_UDP,
            }) as Box<dyn Setter>];
            let answer = ask(
                &udp,
                &request_by(
                    &credential.0,
                    METHOD_ALLOCATE,
                    transport,
                    REALM,
                    &credential.1,
                    &n5,
                ),
            )
            .await;
            assert_eq!(answer.as_deref().map(code), Some(401), "{what}");
        }
        ts.stop().await.unwrap();
    }
}
