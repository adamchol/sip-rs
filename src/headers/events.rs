//! SIP event notification headers (RFC 6665): [`Event`],
//! [`SubscriptionState`].

use crate::ByteStr;
use crate::encode::{Encode, impl_display_via_encode, put_u64};
use crate::error::ParseError;
use crate::params::Params;
use crate::parser::Scanner;
use bytes::{BufMut, BytesMut};

/// The `Event` header (RFC 6665): which event package a SUBSCRIBE/NOTIFY
/// concerns.
///
/// ```
/// use sip_rs::Event;
///
/// let e: Event = "refer;id=93809824".parse().unwrap();
/// assert_eq!(e.package.as_str(), "refer");
/// assert_eq!(e.id.as_deref(), Some("93809824"));
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Event {
    /// The event package, including any templates (`presence`,
    /// `presence.winfo`, `refer`, `dialog`, `message-summary`, …).
    pub package: ByteStr,
    /// The `;id=` parameter distinguishing multiple subscriptions to the
    /// same package.
    pub id: Option<ByteStr>,
    /// Any other parameters.
    pub params: Params,
}

impl Event {
    /// Creates an `Event` for a package.
    pub fn new(package: impl Into<ByteStr>) -> Event {
        Event {
            package: package.into(),
            id: None,
            params: Params::new(),
        }
    }

    /// The `refer` event package (RFC 3515).
    pub fn refer() -> Event {
        Event::new(ByteStr::from_static("refer"))
    }

    /// Sets `;id=`.
    pub fn with_id(mut self, id: impl Into<ByteStr>) -> Event {
        self.id = Some(id.into());
        self
    }

    pub(crate) fn parse(s: &mut Scanner) -> Result<Event, ParseError> {
        s.skip_lws();
        let package = s.take_token()?;
        let mut params = Params::parse(s)?;
        let id = params
            .remove("id")
            .and_then(|p| p.value().map(|v| ByteStr::from(v.as_str())));
        Ok(Event {
            package,
            id,
            params,
        })
    }
}

impl Encode for Event {
    fn encode(&self, out: &mut BytesMut) {
        out.put_slice(self.package.as_bytes());
        if let Some(id) = &self.id {
            out.put_slice(b";id=");
            out.put_slice(id.as_bytes());
        }
        self.params.encode(out);
    }
}

impl core::str::FromStr for Event {
    type Err = ParseError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        crate::parser::parse_complete(s, Event::parse)
    }
}

/// The state token of a [`SubscriptionState`] header.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum SubState {
    /// `active` — the subscription is accepted and in effect.
    Active,
    /// `pending` — received but awaiting authorization.
    Pending,
    /// `terminated` — the subscription is over.
    Terminated,
    /// Any other token.
    Other(ByteStr),
}

impl SubState {
    /// The wire form.
    pub fn as_str(&self) -> &str {
        match self {
            SubState::Active => "active",
            SubState::Pending => "pending",
            SubState::Terminated => "terminated",
            SubState::Other(s) => s.as_str(),
        }
    }

    fn from_token(token: ByteStr) -> SubState {
        if token.eq_ignore_ascii_case("active") {
            SubState::Active
        } else if token.eq_ignore_ascii_case("pending") {
            SubState::Pending
        } else if token.eq_ignore_ascii_case("terminated") {
            SubState::Terminated
        } else {
            SubState::Other(token)
        }
    }
}

/// The `;reason=` of a terminated subscription (RFC 6665 §4.1.3).
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum SubReason {
    /// `deactivated` — resubscribe immediately.
    Deactivated,
    /// `probation` — resubscribe after `retry-after`.
    Probation,
    /// `rejected` — do not resubscribe.
    Rejected,
    /// `timeout` — the subscription expired.
    Timeout,
    /// `giveup` — authorization could not be obtained in time.
    Giveup,
    /// `noresource` — the resource no longer exists.
    Noresource,
    /// `invariant` — the dialog is being destroyed.
    Invariant,
    /// Any other token.
    Other(ByteStr),
}

impl SubReason {
    /// The wire form.
    pub fn as_str(&self) -> &str {
        match self {
            SubReason::Deactivated => "deactivated",
            SubReason::Probation => "probation",
            SubReason::Rejected => "rejected",
            SubReason::Timeout => "timeout",
            SubReason::Giveup => "giveup",
            SubReason::Noresource => "noresource",
            SubReason::Invariant => "invariant",
            SubReason::Other(s) => s.as_str(),
        }
    }

    fn from_token(token: ByteStr) -> SubReason {
        for (text, reason) in [
            ("deactivated", SubReason::Deactivated),
            ("probation", SubReason::Probation),
            ("rejected", SubReason::Rejected),
            ("timeout", SubReason::Timeout),
            ("giveup", SubReason::Giveup),
            ("noresource", SubReason::Noresource),
            ("invariant", SubReason::Invariant),
        ] {
            if token.eq_ignore_ascii_case(text) {
                return reason;
            }
        }
        SubReason::Other(token)
    }
}

/// The `Subscription-State` header (RFC 6665), carried in every NOTIFY.
///
/// ```
/// use sip_rs::{SubReason, SubState, SubscriptionState};
///
/// let s: SubscriptionState = "terminated;reason=noresource".parse().unwrap();
/// assert_eq!(s.state, SubState::Terminated);
/// assert_eq!(s.reason, Some(SubReason::Noresource));
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SubscriptionState {
    /// The subscription state.
    pub state: SubState,
    /// `;expires=` — remaining subscription lifetime in seconds.
    pub expires: Option<u32>,
    /// `;retry-after=` — when to resubscribe, for `probation`/`giveup`.
    pub retry_after: Option<u32>,
    /// `;reason=` — why the subscription terminated.
    pub reason: Option<SubReason>,
    /// Any other parameters.
    pub params: Params,
}

impl SubscriptionState {
    /// An `active` state with a remaining lifetime.
    pub fn active(expires: u32) -> SubscriptionState {
        SubscriptionState {
            state: SubState::Active,
            expires: Some(expires),
            retry_after: None,
            reason: None,
            params: Params::new(),
        }
    }

    /// A `terminated` state with a reason.
    pub fn terminated(reason: SubReason) -> SubscriptionState {
        SubscriptionState {
            state: SubState::Terminated,
            expires: None,
            retry_after: None,
            reason: Some(reason),
            params: Params::new(),
        }
    }

    pub(crate) fn parse(s: &mut Scanner) -> Result<SubscriptionState, ParseError> {
        s.skip_lws();
        let state = SubState::from_token(s.take_token()?);
        let mut params = Params::parse(s)?;
        let expires = take_u32(&mut params, "expires");
        let retry_after = take_u32(&mut params, "retry-after");
        let reason = params.remove("reason").and_then(|p| {
            p.value()
                .map(|v| SubReason::from_token(ByteStr::from(v.as_str())))
        });
        Ok(SubscriptionState {
            state,
            expires,
            retry_after,
            reason,
            params,
        })
    }
}

/// Removes a `;name=<u32>` param, putting it back untyped on parse failure.
fn take_u32(params: &mut Params, name: &str) -> Option<u32> {
    let param = params.remove(name)?;
    match param.value().and_then(|v| v.as_str().parse().ok()) {
        Some(n) => Some(n),
        None => {
            params.push(param);
            None
        }
    }
}

impl Encode for SubscriptionState {
    fn encode(&self, out: &mut BytesMut) {
        out.put_slice(self.state.as_str().as_bytes());
        if let Some(reason) = &self.reason {
            out.put_slice(b";reason=");
            out.put_slice(reason.as_str().as_bytes());
        }
        if let Some(expires) = self.expires {
            out.put_slice(b";expires=");
            put_u64(out, u64::from(expires));
        }
        if let Some(retry_after) = self.retry_after {
            out.put_slice(b";retry-after=");
            put_u64(out, u64::from(retry_after));
        }
        self.params.encode(out);
    }
}

impl core::str::FromStr for SubscriptionState {
    type Err = ParseError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        crate::parser::parse_complete(s, SubscriptionState::parse)
    }
}

impl_display_via_encode!(Event, SubscriptionState);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn event_with_template_and_id() {
        let e: Event = "presence.winfo;id=1234;custom=x".parse().unwrap();
        assert_eq!(e.package.as_str(), "presence.winfo");
        assert_eq!(e.id.as_deref(), Some("1234"));
        assert_eq!(e.params.value_of("custom"), Some("x"));
        assert_eq!(e.to_string(), "presence.winfo;id=1234;custom=x");
    }

    #[test]
    fn subscription_states() {
        let s: SubscriptionState = "active;expires=599".parse().unwrap();
        assert_eq!(s.state, SubState::Active);
        assert_eq!(s.expires, Some(599));
        assert_eq!(s.to_string(), "active;expires=599");

        let s: SubscriptionState = "terminated;reason=probation;retry-after=120"
            .parse()
            .unwrap();
        assert_eq!(s.reason, Some(SubReason::Probation));
        assert_eq!(s.retry_after, Some(120));
    }

    #[test]
    fn unknown_tokens_preserved() {
        let s: SubscriptionState = "frozen;reason=solar-flare".parse().unwrap();
        assert_eq!(s.state, SubState::Other(ByteStr::from("frozen")));
        assert_eq!(
            s.reason,
            Some(SubReason::Other(ByteStr::from("solar-flare")))
        );
    }
}
