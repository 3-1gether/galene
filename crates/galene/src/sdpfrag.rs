//! An incomplete implementation of RFC 8840 Section 9 (sdpfrag/sdpfrag.go): the ICE
//! subset of a session description, as exchanged by WHIP trickle ICE and ICE restarts.

use std::{error, fmt, mem};

use rtc::sdp::description::common::Attribute;
use rtc::sdp::{self, SessionDescription};
use webrtc::peer_connection::RTCIceCandidateInit;

/// The ICE-related subset of a session description (`application/trickle-ice-sdpfrag`), as a
/// WHIP client sends it in a `PATCH` to trickle candidates or restart ICE.
///
/// # Examples
///
/// ```
/// use galene::sdpfrag::SdpFrag;
///
/// let frag = SdpFrag::try_from(
///     &b"a=ice-ufrag:EsAw\r\n\
///        a=ice-pwd:P2uYro0UCOQ4zxjKXaWCBui1\r\n\
///        m=audio 9 RTP/AVP 0\r\n\
///        a=mid:0\r\n\
///        a=candidate:1 1 udp 2122260223 192.0.2.1 61764 typ host\r\n"[..],
/// )?;
/// assert_eq!(frag.ice_credentials().username_fragment, "EsAw");
/// let candidates = frag.all_candidates();
/// assert_eq!(candidates[0].sdp_mid.as_deref(), Some("0"));
/// assert_eq!(candidates[0].username_fragment.as_deref(), Some("EsAw"));
/// # Ok::<(), galene::sdpfrag::ParseError>(())
/// ```
#[derive(Clone, Debug, Default, PartialEq)]
#[non_exhaustive]
pub struct SdpFrag {
    /// The session-level ICE username fragment (`a=ice-ufrag`), or empty.
    pub username_fragment: String,
    /// The session-level ICE password (`a=ice-pwd`), or empty.
    pub password: String,
    /// The candidates before any media section, each with the session's username fragment.
    pub candidates: Vec<RTCIceCandidateInit>,
    /// The media sections, in order.
    pub media_descriptions: Vec<MediaDescription>,
}

/// A media section of an [`SdpFrag`].
#[derive(Clone, Debug, Default, PartialEq)]
#[non_exhaustive]
pub struct MediaDescription {
    /// The `m=` line, without `m=`.
    pub m_line: String,
    /// The section's media id (`a=mid`), or empty.
    pub mid: String,
    /// The section's ICE username fragment, or empty.
    pub username_fragment: String,
    /// The section's ICE password, or empty.
    pub password: String,
    /// The section's candidates, each with the section's mid and index and the session's
    /// username fragment.
    pub candidates: Vec<RTCIceCandidateInit>,
}

/// An ICE username fragment and password (RFC 8445 section 5.3).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct IceCredentials {
    /// The username fragment (`ice-ufrag`), or empty if there is none.
    pub username_fragment: String,
    /// The password (`ice-pwd`), or empty.
    pub password: String,
}

/// Why a fragment can't be read.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum ParseError {
    /// An `a=mid:` line before any `m=` line.
    UnexpectedMid,
}

impl fmt::Display for ParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ParseError::UnexpectedMid => f.write_str("unexpected mid"),
        }
    }
}

impl error::Error for ParseError {}

impl TryFrom<&[u8]> for SdpFrag {
    type Error = ParseError;

    fn try_from(value: &[u8]) -> Result<Self, ParseError> {
        let mut frag = SdpFrag::default();
        frag.unmarshal(value)?;
        Ok(frag)
    }
}

impl SdpFrag {
    /// Adds what the fragment `value` holds (Galène's `Unmarshal`).
    ///
    /// Lines end in LF or CRLF, invalid UTF-8 is replaced, and lines other than `m=`, `a=mid`,
    /// `a=ice-ufrag`, `a=ice-pwd` and `a=candidate` are skipped.
    ///
    /// # Errors
    ///
    /// [`ParseError::UnexpectedMid`] for an `a=mid:` line before any `m=` line; what came before
    /// it is kept.
    pub fn unmarshal(&mut self, value: &[u8]) -> Result<(), ParseError> {
        let value = String::from_utf8_lossy(value);
        let mut media: Option<MediaDescription> = None;
        // Like bufio.ScanLines: split at \n, drop a trailing \r.
        for l in value.split('\n') {
            let l = l.strip_suffix('\r').unwrap_or(l);
            if let Some(ufrag) = l.strip_prefix("a=ice-ufrag:") {
                match &mut media {
                    None => ufrag.clone_into(&mut self.username_fragment),
                    Some(m) => ufrag.clone_into(&mut m.username_fragment),
                }
            } else if let Some(pwd) = l.strip_prefix("a=ice-pwd:") {
                match &mut media {
                    None => pwd.clone_into(&mut self.password),
                    Some(m) => pwd.clone_into(&mut m.password),
                }
            } else if let Some(mline) = l.strip_prefix("m=") {
                self.media_descriptions.extend(media.take());
                media = Some(MediaDescription {
                    m_line: mline.to_owned(),
                    ..Default::default()
                });
            } else if let Some(mid) = l.strip_prefix("a=mid:") {
                let Some(m) = &mut media else {
                    return Err(ParseError::UnexpectedMid);
                };
                mid.clone_into(&mut m.mid);
            } else if let Some(c) = l.strip_prefix("a=candidate:") {
                let mut init = RTCIceCandidateInit {
                    candidate: c.to_owned(),
                    ..Default::default()
                };
                if !self.username_fragment.is_empty() {
                    init.username_fragment = Some(self.username_fragment.clone());
                }
                match &mut media {
                    Some(m) => {
                        init.sdp_mline_index = Some(self.media_descriptions.len() as u16);
                        init.sdp_mid = Some(m.mid.clone());
                        m.candidates.push(init);
                    }
                    None => self.candidates.push(init),
                }
            }
        }
        self.media_descriptions.extend(media);
        Ok(())
    }

    /// The fragment as text (Galène's `Marshal`), with CRLF line ends: the session's lines, then
    /// each media section's.
    #[must_use]
    pub fn marshal(&self) -> String {
        let mut w = String::new();
        let mut line = |l: String| {
            w.push_str(&l);
            w.push_str("\r\n");
        };
        if !self.username_fragment.is_empty() {
            line(format!("a=ice-ufrag:{}", self.username_fragment));
        }
        if !self.password.is_empty() {
            line(format!("a=ice-pwd:{}", self.password));
        }
        for c in &self.candidates {
            line(format!("a=candidate:{}", c.candidate));
        }
        for m in &self.media_descriptions {
            line(format!("m={}", m.m_line));
            line(format!("a=mid:{}", m.mid));
            if !m.username_fragment.is_empty() {
                line(format!("a=ice-ufrag:{}", m.username_fragment));
            }
            if !m.password.is_empty() {
                line(format!("a=ice-pwd:{}", m.password));
            }
            for c in &m.candidates {
                line(format!("a=candidate:{}", c.candidate));
            }
        }
        w
    }

    /// The ICE ufrag and password of a fragment. See [`sdp_ice_credentials`].
    #[must_use]
    pub fn ice_credentials(&self) -> IceCredentials {
        let first = [(&self.username_fragment, &self.password)]
            .into_iter()
            .chain(
                self.media_descriptions
                    .iter()
                    .map(|m| (&m.username_fragment, &m.password)),
            )
            .find(|(ufrag, _)| !ufrag.is_empty());
        first.map_or_else(IceCredentials::default, |(ufrag, pwd)| IceCredentials {
            username_fragment: ufrag.clone(),
            password: pwd.clone(),
        })
    }

    /// Every candidate: the session's, then each media section's in order.
    #[must_use]
    pub fn all_candidates(&self) -> Vec<RTCIceCandidateInit> {
        let media = self.media_descriptions.iter().flat_map(|m| &m.candidates);
        self.candidates.iter().chain(media).cloned().collect()
    }
}

/// What a fragment's candidates do to those of a session description.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Candidates {
    /// Join them: more candidates (trickle ICE).
    Add,
    /// Replace them: an ICE restart.
    Replace,
}

fn patch(
    credentials: &IceCredentials,
    old: Vec<Attribute>,
    cs: &[RTCIceCandidateInit],
    candidates: Candidates,
) -> Vec<Attribute> {
    let (ufrag, pwd) = (&credentials.username_fragment, &credentials.password);
    let mut attrs = vec![];
    for a in old {
        if a.key == "ice-ufrag" {
            if !ufrag.is_empty() {
                attrs.push(Attribute::new("ice-ufrag".into(), Some(ufrag.clone())));
            }
        } else if a.key == "ice-pwd" {
            if !pwd.is_empty() {
                attrs.push(Attribute::new("ice-pwd".into(), Some(pwd.clone())));
            }
        } else if candidates == Candidates::Add || a.key != "candidate" {
            attrs.push(a);
        }
    }
    attrs.extend(
        cs.iter()
            .map(|c| Attribute::new("candidate".into(), Some(c.candidate.clone()))),
    );
    attrs
}

/// The ICE ufrag and password of an SDP: the first pair found, at the session level or in a media
/// section.
///
/// In principle they are at the same place in the frag as in the SDP (RFC 8840 Section 9), but
/// we only do bundle, and some implementations put them at random places.
#[must_use]
pub fn sdp_ice_credentials(s: &SessionDescription) -> IceCredentials {
    let ufrag = s.attribute("ice-ufrag").cloned().unwrap_or_default();
    let pwd = s.attribute("ice-pwd").cloned().unwrap_or_default();
    if !ufrag.is_empty() {
        return IceCredentials {
            username_fragment: ufrag,
            password: pwd,
        };
    }
    for m in &s.media_descriptions {
        let ufrag = media_attribute(m, "ice-ufrag");
        if !ufrag.is_empty() {
            return IceCredentials {
                username_fragment: ufrag,
                password: media_attribute(m, "ice-pwd"),
            };
        }
    }
    IceCredentials::default()
}

fn media_attribute(m: &sdp::MediaDescription, key: &str) -> String {
    m.attribute(key).flatten().unwrap_or_default().to_owned()
}

/// Applies a fragment to a session description, adding candidates if the ufrag and
/// password are unchanged, replacing them (an ICE restart) otherwise. The bool is true for
/// a restart.
#[must_use]
pub fn patch_sdp(mut s: SessionDescription, f: &SdpFrag) -> (SessionDescription, bool) {
    let credentials = f.ice_credentials();
    let restart = sdp_ice_credentials(&s) != credentials;
    let candidates = if restart {
        Candidates::Replace
    } else {
        Candidates::Add
    };

    s.attributes = patch(
        &credentials,
        mem::take(&mut s.attributes),
        &f.candidates,
        candidates,
    );
    for (i, m) in s.media_descriptions.iter_mut().enumerate() {
        let cs = f
            .media_descriptions
            .get(i)
            .map(|mm| &mm.candidates[..])
            .unwrap_or_default();
        m.attributes = patch(&credentials, mem::take(&mut m.attributes), cs, candidates);
    }
    (s, restart)
}

fn candidates_of(
    attrs: &[Attribute],
    mid: Option<&str>,
    index: Option<u16>,
    ufrag: &str,
) -> Vec<RTCIceCandidateInit> {
    attrs
        .iter()
        .filter(|a| a.key == "candidate")
        .map(|a| RTCIceCandidateInit {
            candidate: a.value.clone().unwrap_or_default(),
            sdp_mid: mid.map(str::to_owned),
            sdp_mline_index: index,
            username_fragment: (!ufrag.is_empty()).then(|| ufrag.to_owned()),
            ..Default::default()
        })
        .collect()
}

/// Extracts the ICE information from a session description.
#[must_use]
pub fn from_sdp(s: &SessionDescription) -> SdpFrag {
    let ufrag = s.attribute("ice-ufrag").cloned().unwrap_or_default();
    let mut f = SdpFrag {
        candidates: candidates_of(&s.attributes, None, None, &ufrag),
        password: s.attribute("ice-pwd").cloned().unwrap_or_default(),
        username_fragment: ufrag,
        media_descriptions: vec![],
    };
    for (index, m) in s.media_descriptions.iter().enumerate() {
        let mid = media_attribute(m, "mid");
        let ufrag = media_attribute(m, "ice-ufrag");
        f.media_descriptions.push(MediaDescription {
            m_line: m.media_name.to_string(),
            candidates: candidates_of(&m.attributes, Some(&mid), Some(index as u16), &ufrag),
            mid,
            password: media_attribute(m, "ice-pwd"),
            username_fragment: ufrag,
        });
    }
    f
}

#[cfg(test)]
#[path = "../../../tests/galene/sdpfrag/sdpfrag_test.rs"]
#[expect(clippy::absolute_paths, reason = "Galène's test, kept as ported")]
mod galene_sdpfrag_test;
