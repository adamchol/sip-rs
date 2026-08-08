//! SIP response [`StatusCode`].

use core::fmt;

/// A SIP response status code (100–699).
///
/// The valid range is enforced by [`StatusCode::new`]; well-known codes are
/// available as associated constants, and [`canonical_reason`](StatusCode::canonical_reason)
/// supplies the standard reason phrase so callers never have to type one.
///
/// ```
/// use sip_rs::StatusCode;
///
/// assert_eq!(StatusCode::BUSY_HERE.code(), 486);
/// assert_eq!(StatusCode::BUSY_HERE.canonical_reason(), Some("Busy Here"));
/// assert!(StatusCode::BUSY_HERE.is_final());
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct StatusCode(u16);

/// The class of a [`StatusCode`], per RFC 3261 §7.2.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum StatusKind {
    /// 1xx — request received, continuing to process.
    Provisional,
    /// 2xx — action successfully received, understood and accepted.
    Success,
    /// 3xx — further action needs to be taken to complete the request.
    Redirection,
    /// 4xx — request contains bad syntax or cannot be fulfilled at this server.
    ClientError,
    /// 5xx — server failed to fulfill an apparently valid request.
    ServerError,
    /// 6xx — request cannot be fulfilled at any server.
    GlobalFailure,
}

/// Error returned by [`StatusCode::new`] for codes outside 100–699.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InvalidStatusCode(pub u16);

impl fmt::Display for InvalidStatusCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "invalid SIP status code {}", self.0)
    }
}

impl std::error::Error for InvalidStatusCode {}

macro_rules! status_codes {
    ($($code:literal => $name:ident, $reason:literal;)*) => {
        impl StatusCode {
            $(
                #[doc = concat!("`", stringify!($code), " ", $reason, "`")]
                pub const $name: StatusCode = StatusCode($code);
            )*

            /// The canonical reason phrase for this code, if it is a
            /// registered SIP status code.
            pub fn canonical_reason(self) -> Option<&'static str> {
                match self.0 {
                    $($code => Some($reason),)*
                    _ => None,
                }
            }
        }
    };
}

status_codes! {
    100 => TRYING, "Trying";
    180 => RINGING, "Ringing";
    181 => CALL_IS_BEING_FORWARDED, "Call Is Being Forwarded";
    182 => QUEUED, "Queued";
    183 => SESSION_PROGRESS, "Session Progress";
    199 => EARLY_DIALOG_TERMINATED, "Early Dialog Terminated";

    200 => OK, "OK";
    202 => ACCEPTED, "Accepted";
    204 => NO_NOTIFICATION, "No Notification";

    300 => MULTIPLE_CHOICES, "Multiple Choices";
    301 => MOVED_PERMANENTLY, "Moved Permanently";
    302 => MOVED_TEMPORARILY, "Moved Temporarily";
    305 => USE_PROXY, "Use Proxy";
    380 => ALTERNATIVE_SERVICE, "Alternative Service";

    400 => BAD_REQUEST, "Bad Request";
    401 => UNAUTHORIZED, "Unauthorized";
    402 => PAYMENT_REQUIRED, "Payment Required";
    403 => FORBIDDEN, "Forbidden";
    404 => NOT_FOUND, "Not Found";
    405 => METHOD_NOT_ALLOWED, "Method Not Allowed";
    406 => NOT_ACCEPTABLE, "Not Acceptable";
    407 => PROXY_AUTHENTICATION_REQUIRED, "Proxy Authentication Required";
    408 => REQUEST_TIMEOUT, "Request Timeout";
    409 => CONFLICT, "Conflict";
    410 => GONE, "Gone";
    411 => LENGTH_REQUIRED, "Length Required";
    412 => CONDITIONAL_REQUEST_FAILED, "Conditional Request Failed";
    413 => REQUEST_ENTITY_TOO_LARGE, "Request Entity Too Large";
    414 => REQUEST_URI_TOO_LONG, "Request-URI Too Long";
    415 => UNSUPPORTED_MEDIA_TYPE, "Unsupported Media Type";
    416 => UNSUPPORTED_URI_SCHEME, "Unsupported URI Scheme";
    417 => UNKNOWN_RESOURCE_PRIORITY, "Unknown Resource-Priority";
    420 => BAD_EXTENSION, "Bad Extension";
    421 => EXTENSION_REQUIRED, "Extension Required";
    422 => SESSION_INTERVAL_TOO_SMALL, "Session Interval Too Small";
    423 => INTERVAL_TOO_BRIEF, "Interval Too Brief";
    424 => BAD_LOCATION_INFORMATION, "Bad Location Information";
    428 => USE_IDENTITY_HEADER, "Use Identity Header";
    429 => PROVIDE_REFERRER_IDENTITY, "Provide Referrer Identity";
    430 => FLOW_FAILED, "Flow Failed";
    433 => ANONYMITY_DISALLOWED, "Anonymity Disallowed";
    436 => BAD_IDENTITY_INFO, "Bad Identity-Info";
    437 => UNSUPPORTED_CERTIFICATE, "Unsupported Certificate";
    438 => INVALID_IDENTITY_HEADER, "Invalid Identity Header";
    439 => FIRST_HOP_LACKS_OUTBOUND_SUPPORT, "First Hop Lacks Outbound Support";
    440 => MAX_BREADTH_EXCEEDED, "Max-Breadth Exceeded";
    469 => BAD_INFO_PACKAGE, "Bad Info Package";
    470 => CONSENT_NEEDED, "Consent Needed";
    480 => TEMPORARILY_UNAVAILABLE, "Temporarily Unavailable";
    481 => CALL_OR_TRANSACTION_DOES_NOT_EXIST, "Call/Transaction Does Not Exist";
    482 => LOOP_DETECTED, "Loop Detected";
    483 => TOO_MANY_HOPS, "Too Many Hops";
    484 => ADDRESS_INCOMPLETE, "Address Incomplete";
    485 => AMBIGUOUS, "Ambiguous";
    486 => BUSY_HERE, "Busy Here";
    487 => REQUEST_TERMINATED, "Request Terminated";
    488 => NOT_ACCEPTABLE_HERE, "Not Acceptable Here";
    489 => BAD_EVENT, "Bad Event";
    491 => REQUEST_PENDING, "Request Pending";
    493 => UNDECIPHERABLE, "Undecipherable";
    494 => SECURITY_AGREEMENT_REQUIRED, "Security Agreement Required";

    500 => SERVER_INTERNAL_ERROR, "Server Internal Error";
    501 => NOT_IMPLEMENTED, "Not Implemented";
    502 => BAD_GATEWAY, "Bad Gateway";
    503 => SERVICE_UNAVAILABLE, "Service Unavailable";
    504 => SERVER_TIMEOUT, "Server Time-out";
    505 => VERSION_NOT_SUPPORTED, "Version Not Supported";
    513 => MESSAGE_TOO_LARGE, "Message Too Large";
    555 => PUSH_NOTIFICATION_SERVICE_NOT_SUPPORTED, "Push Notification Service Not Supported";
    580 => PRECONDITION_FAILURE, "Precondition Failure";

    600 => BUSY_EVERYWHERE, "Busy Everywhere";
    603 => DECLINE, "Decline";
    604 => DOES_NOT_EXIST_ANYWHERE, "Does Not Exist Anywhere";
    606 => NOT_ACCEPTABLE_ANYWHERE, "Not Acceptable";
    607 => UNWANTED, "Unwanted";
    608 => REJECTED, "Rejected";
}

impl StatusCode {
    /// Creates a status code, rejecting values outside 100–699.
    pub fn new(code: u16) -> Result<StatusCode, InvalidStatusCode> {
        if (100..=699).contains(&code) {
            Ok(StatusCode(code))
        } else {
            Err(InvalidStatusCode(code))
        }
    }

    /// The numeric code.
    pub fn code(self) -> u16 {
        self.0
    }

    /// The response class this code belongs to.
    pub fn kind(self) -> StatusKind {
        match self.0 / 100 {
            1 => StatusKind::Provisional,
            2 => StatusKind::Success,
            3 => StatusKind::Redirection,
            4 => StatusKind::ClientError,
            5 => StatusKind::ServerError,
            _ => StatusKind::GlobalFailure,
        }
    }

    /// Whether this is a provisional (1xx) response.
    pub fn is_provisional(self) -> bool {
        self.0 < 200
    }

    /// Whether this is a final (non-1xx) response.
    pub fn is_final(self) -> bool {
        self.0 >= 200
    }

    /// Whether this is a 2xx success response.
    pub fn is_success(self) -> bool {
        (200..300).contains(&self.0)
    }
}

impl fmt::Display for StatusCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

impl TryFrom<u16> for StatusCode {
    type Error = InvalidStatusCode;

    fn try_from(code: u16) -> Result<Self, Self::Error> {
        StatusCode::new(code)
    }
}

impl PartialEq<u16> for StatusCode {
    fn eq(&self, other: &u16) -> bool {
        self.0 == *other
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn range_enforced() {
        assert!(StatusCode::new(99).is_err());
        assert!(StatusCode::new(700).is_err());
        assert!(StatusCode::new(100).is_ok());
        assert!(StatusCode::new(699).is_ok());
    }

    #[test]
    fn kinds() {
        assert_eq!(StatusCode::RINGING.kind(), StatusKind::Provisional);
        assert_eq!(StatusCode::OK.kind(), StatusKind::Success);
        assert_eq!(StatusCode::DECLINE.kind(), StatusKind::GlobalFailure);
        assert!(!StatusCode::RINGING.is_final());
        assert!(StatusCode::OK.is_final());
    }

    #[test]
    fn reasons() {
        assert_eq!(StatusCode::OK.canonical_reason(), Some("OK"));
        assert_eq!(StatusCode::new(299).unwrap().canonical_reason(), None);
        assert_eq!(
            StatusCode::SESSION_INTERVAL_TOO_SMALL.canonical_reason(),
            Some("Session Interval Too Small")
        );
    }
}
