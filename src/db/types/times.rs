use std::convert::TryFrom;
use time::{Date, Month, OffsetDateTime, PrimitiveDateTime, Time};

/// Timestamps for a [Group][crate::db::Group] or [Entry][crate::db::Entry]
///
/// As the KeePass file format does not store time zone information and does not store sub-second
/// precision, all times are stored as [PrimitiveDateTime] with second precision.
#[derive(Debug, PartialEq, Eq, Clone)]
#[non_exhaustive]
#[cfg_attr(feature = "serialization", derive(serde::Serialize))]
pub struct Times {
    /// The time of creation
    pub creation: Option<PrimitiveDateTime>,

    /// The time of the last modification
    pub last_modification: Option<PrimitiveDateTime>,

    /// The time of the last access
    pub last_access: Option<PrimitiveDateTime>,

    /// The time of expiration
    pub expiry: PrimitiveDateTime,

    /// The time of the last location change, which is updated when an entry is moved to a different group.
    pub location_changed: Option<PrimitiveDateTime>,

    /// Whether the entry or group expires.
    ///
    /// A `None` value indicates that the expiration status is not set
    pub expires: Option<bool>,

    /// The number of times the entry or group has been accessed.
    pub usage_count: Option<usize>,
}

impl Default for Times {
    fn default() -> Self {
        Self {
            creation: None,
            last_modification: None,
            last_access: None,
            expiry: Self::epoch(),
            location_changed: None,
            expires: None,
            usage_count: None,
        }
    }
}

#[cfg(not(all(target_arch = "wasm32", target_os = "unknown")))]
fn now_timestamp() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
        .unwrap_or(0)
}

#[cfg(all(target_arch = "wasm32", target_os = "unknown"))]
fn now_timestamp() -> i64 {
    // Use JS Date.now() to get the current time in milliseconds, then convert it to seconds.
    let millis = js_sys::Date::now();
    (millis / 1000.0) as i64
}

impl Times {
    /// Returns the current time, without the nanoseconds since the last leap second.
    #[allow(clippy::unwrap_used, clippy::missing_panics_doc)] // current time should always be valid
    pub fn now() -> PrimitiveDateTime {
        let now = now_timestamp();
        let dt = OffsetDateTime::from_unix_timestamp(now).unwrap();
        PrimitiveDateTime::new(dt.date(), dt.time())
    }

    /// Returns the epoch time (January 1, 1970, 00:00:00 UTC) as a `PrimitiveDateTime`.
    #[allow(clippy::unwrap_used, clippy::missing_panics_doc)] // epoch time is always valid
    pub fn epoch() -> PrimitiveDateTime {
        PrimitiveDateTime::new(
            Date::from_calendar_date(1970, Month::January, 1).unwrap(),
            Time::MIDNIGHT,
        )
    }

    /// Creates a new `Times` instance with all timestamps set to the current time, `expires` set
    /// to `false`, and `usage_count` set to `0`.
    pub fn new() -> Self {
        let now = Times::now();
        Times {
            creation: Some(now),
            last_modification: Some(now),
            last_access: Some(now),
            expiry: now,
            location_changed: Some(now),
            expires: Some(false),
            usage_count: Some(0),
        }
    }
}
