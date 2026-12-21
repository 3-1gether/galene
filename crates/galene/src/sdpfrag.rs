//! An incomplete implementation of RFC 8840 Section 9 (sdpfrag/sdpfrag.go): the ICE
//! subset of a session description, as exchanged by WHIP trickle ICE and ICE restarts.

use rtc::sdp::SessionDescription;
use rtc::sdp::description::common::Attribute;
use webrtc::peer_connection::RTCIceCandidateInit;

/// The ICE-related subset of a session description.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct SdpFrag {
    pub username_fragment: String,
    pub password: String,
    pub candidates: Vec<RTCIceCandidateInit>,
    pub media_descriptions: Vec<MediaDescription>,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct MediaDescription {
    pub m_line: String,
    pub mid: String,
    pub username_fragment: String,
    pub password: String,
    pub candidates: Vec<RTCIceCandidateInit>,
}

impl SdpFrag {
    pub fn unmarshal(&mut self, value: &[u8]) -> Result<(), &'static str> {
        let value = String::from_utf8_lossy(value);
        let mut media: Option<MediaDescription> = None;
        // Like bufio.ScanLines: split at \n, drop a trailing \r.
        for l in value.split('\n').map(|l| l.strip_suffix('\r').unwrap_or(l)) {
            if let Some(ufrag) = l.strip_prefix("a=ice-ufrag:") {
                match &mut media {
                    None => self.username_fragment = ufrag.to_owned(),
                    Some(m) => m.username_fragment = ufrag.to_owned(),
                }
            } else if let Some(pwd) = l.strip_prefix("a=ice-pwd:") {
                match &mut media {
                    None => self.password = pwd.to_owned(),
                    Some(m) => m.password = pwd.to_owned(),
                }
            } else if let Some(mline) = l.strip_prefix("m=") {
                self.media_descriptions.extend(media.take());
                media = Some(MediaDescription {
                    m_line: mline.to_owned(),
                    ..Default::default()
                });
            } else if let Some(mid) = l.strip_prefix("a=mid:") {
                let Some(m) = &mut media else {
                    return Err("unexpected mid");
                };
                m.mid = mid.to_owned();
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

    /// The ICE ufrag and password of a fragment. See [`sdp_ufrag_pwd`].
    pub fn ufrag_pwd(&self) -> (String, String) {
        if !self.username_fragment.is_empty() {
            return (self.username_fragment.clone(), self.password.clone());
        }
        for m in &self.media_descriptions {
            if !m.username_fragment.is_empty() {
                return (m.username_fragment.clone(), m.password.clone());
            }
        }
        (String::new(), String::new())
    }

    pub fn all_candidates(&self) -> Vec<RTCIceCandidateInit> {
        let media = self.media_descriptions.iter().flat_map(|m| &m.candidates);
        self.candidates.iter().chain(media).cloned().collect()
    }
}

fn patch(
    ufrag: &str,
    pwd: &str,
    old: Vec<Attribute>,
    cs: &[RTCIceCandidateInit],
    override_: bool,
) -> Vec<Attribute> {
    let mut attrs = vec![];
    for a in old {
        if a.key == "ice-ufrag" {
            if !ufrag.is_empty() {
                attrs.push(Attribute::new("ice-ufrag".into(), Some(ufrag.into())));
            }
        } else if a.key == "ice-pwd" {
            if !pwd.is_empty() {
                attrs.push(Attribute::new("ice-pwd".into(), Some(pwd.into())));
            }
        } else if !override_ || a.key != "candidate" {
            attrs.push(a);
        }
    }
    attrs.extend(
        cs.iter()
            .map(|c| Attribute::new("candidate".into(), Some(c.candidate.clone()))),
    );
    attrs
}

/// The ICE ufrag and password of an SDP. In principle they are at the same place in the
/// frag as in the SDP (RFC 8840 Section 9), but we only do bundle, and some implementations
/// put them at random places, so we take the first pair we find.
pub fn sdp_ufrag_pwd(s: &SessionDescription) -> (String, String) {
    let ufrag = s.attribute("ice-ufrag").cloned().unwrap_or_default();
    let pwd = s.attribute("ice-pwd").cloned().unwrap_or_default();
    if !ufrag.is_empty() {
        return (ufrag, pwd);
    }
    for m in &s.media_descriptions {
        let ufrag = media_attribute(m, "ice-ufrag");
        if !ufrag.is_empty() {
            return (ufrag, media_attribute(m, "ice-pwd"));
        }
    }
    (String::new(), String::new())
}

fn media_attribute(m: &rtc::sdp::MediaDescription, key: &str) -> String {
    m.attribute(key).flatten().unwrap_or_default().to_owned()
}

/// Applies a fragment to a session description, adding candidates if the ufrag and
/// password are unchanged, replacing them (an ICE restart) otherwise. The bool is true for
/// a restart.
pub fn patch_sdp(mut s: SessionDescription, f: &SdpFrag) -> (SessionDescription, bool) {
    let (ufrag, pwd) = sdp_ufrag_pwd(&s);
    let (ufrag1, pwd1) = f.ufrag_pwd();

    let override_ = ufrag != ufrag1 || pwd != pwd1;

    s.attributes = patch(
        &ufrag1,
        &pwd1,
        std::mem::take(&mut s.attributes),
        &f.candidates,
        override_,
    );
    for (i, m) in s.media_descriptions.iter_mut().enumerate() {
        let cs = f
            .media_descriptions
            .get(i)
            .map(|mm| &mm.candidates[..])
            .unwrap_or_default();
        m.attributes = patch(
            &ufrag1,
            &pwd1,
            std::mem::take(&mut m.attributes),
            cs,
            override_,
        );
    }
    (s, override_)
}

fn get_candidates(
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
pub fn from_sdp(s: &SessionDescription) -> SdpFrag {
    let ufrag = s.attribute("ice-ufrag").cloned().unwrap_or_default();
    let mut f = SdpFrag {
        candidates: get_candidates(&s.attributes, None, None, &ufrag),
        password: s.attribute("ice-pwd").cloned().unwrap_or_default(),
        username_fragment: ufrag,
        media_descriptions: vec![],
    };
    for (index, m) in s.media_descriptions.iter().enumerate() {
        let mid = media_attribute(m, "mid");
        let ufrag = media_attribute(m, "ice-ufrag");
        f.media_descriptions.push(MediaDescription {
            m_line: m.media_name.to_string(),
            candidates: get_candidates(&m.attributes, Some(&mid), Some(index as u16), &ufrag),
            mid,
            password: media_attribute(m, "ice-pwd"),
            username_fragment: ufrag,
        });
    }
    f
}

#[cfg(test)]
#[path = "../../../tests/galene/sdpfrag/sdpfrag_test.rs"]
mod galene_sdpfrag_test;
