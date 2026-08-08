//! Session-timer headers (RFC 4028): [`SessionExpires`], [`MinSE`].

use crate::encode::{Encode, impl_display_via_encode, put_u64};
use crate::error::ParseError;
use crate::params::Params;
use crate::parser::Scanner;
use bytes::{BufMut, BytesMut};

/// Who is responsible for sending session refresh requests.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refresher {
    /// `refresher=uac` — the client refreshes.
    Uac,
    /// `refresher=uas` — the server refreshes.
    Uas,
}

impl Refresher {
    /// The wire form.
    pub fn as_str(self) -> &'static str {
        match self {
            Refresher::Uac => "uac",
            Refresher::Uas => "uas",
        }
    }
}

/// The `Session-Expires` header (RFC 4028): session lifetime in seconds and
/// which side refreshes it.
///
/// ```
/// use sip_rs::{Refresher, SessionExpires};
///
/// let se: SessionExpires = "1800;refresher=uac".parse().unwrap();
/// assert_eq!(se.interval, 1800);
/// assert_eq!(se.refresher, Some(Refresher::Uac));
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionExpires {
    /// The session interval in seconds (RFC 4028 requires ≥ 90).
    pub interval: u32,
    /// The `;refresher=` parameter.
    pub refresher: Option<Refresher>,
    /// Any other parameters.
    pub params: Params,
}

impl SessionExpires {
    /// Creates a `Session-Expires` with the given interval.
    pub fn new(interval: u32) -> SessionExpires {
        SessionExpires {
            interval,
            refresher: None,
            params: Params::new(),
        }
    }

    /// Sets `;refresher=`.
    pub fn with_refresher(mut self, refresher: Refresher) -> SessionExpires {
        self.refresher = Some(refresher);
        self
    }

    pub(crate) fn parse(s: &mut Scanner) -> Result<SessionExpires, ParseError> {
        s.skip_lws();
        let interval = s.parse_u32()?;
        let mut params = Params::parse(s)?;
        let refresher = match params.remove("refresher") {
            Some(p) => match p.value().map(|v| v.as_str()) {
                Some(v) if v.eq_ignore_ascii_case("uac") => Some(Refresher::Uac),
                Some(v) if v.eq_ignore_ascii_case("uas") => Some(Refresher::Uas),
                _ => {
                    params.push(p);
                    None
                }
            },
            None => None,
        };
        Ok(SessionExpires {
            interval,
            refresher,
            params,
        })
    }
}

impl Encode for SessionExpires {
    fn encode(&self, out: &mut BytesMut) {
        put_u64(out, u64::from(self.interval));
        if let Some(r) = self.refresher {
            out.put_slice(b";refresher=");
            out.put_slice(r.as_str().as_bytes());
        }
        self.params.encode(out);
    }
}

impl core::str::FromStr for SessionExpires {
    type Err = ParseError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        crate::parser::parse_complete(s, SessionExpires::parse)
    }
}

/// The `Min-SE` header (RFC 4028): the minimum session interval the sender
/// accepts, in seconds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MinSE {
    /// The minimum interval in seconds.
    pub interval: u32,
    /// Any parameters.
    pub params: Params,
}

impl MinSE {
    /// Creates a `Min-SE`.
    pub fn new(interval: u32) -> MinSE {
        MinSE {
            interval,
            params: Params::new(),
        }
    }

    pub(crate) fn parse(s: &mut Scanner) -> Result<MinSE, ParseError> {
        s.skip_lws();
        let interval = s.parse_u32()?;
        let params = Params::parse(s)?;
        Ok(MinSE { interval, params })
    }
}

impl Encode for MinSE {
    fn encode(&self, out: &mut BytesMut) {
        put_u64(out, u64::from(self.interval));
        self.params.encode(out);
    }
}

impl core::str::FromStr for MinSE {
    type Err = ParseError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        crate::parser::parse_complete(s, MinSE::parse)
    }
}

impl_display_via_encode!(SessionExpires, MinSE);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn session_expires() {
        let se: SessionExpires = "4000;refresher=UAS;x=1".parse().unwrap();
        assert_eq!(se.interval, 4000);
        assert_eq!(se.refresher, Some(Refresher::Uas));
        assert_eq!(se.to_string(), "4000;refresher=uas;x=1");
    }

    #[test]
    fn min_se() {
        let m: MinSE = "90".parse().unwrap();
        assert_eq!(m.interval, 90);
        assert_eq!(m.to_string(), "90");
    }

    #[test]
    fn bad_refresher_degrades_to_param() {
        let se: SessionExpires = "1800;refresher=both".parse().unwrap();
        assert_eq!(se.refresher, None);
        assert_eq!(se.params.value_of("refresher"), Some("both"));
    }
}
