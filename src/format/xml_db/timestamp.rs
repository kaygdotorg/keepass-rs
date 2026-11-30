use std::convert::{TryFrom, TryInto};
use base64::{engine::general_purpose as base64_engine, Engine as _};
use serde::{Deserialize, Serialize, Serializer};
use time::{Date, Duration, Month, PrimitiveDateTime, Time};

/// In KDBX4, timestamps are stored as seconds, Base64 encoded, since 0001-01-01 00:00:00.
/// This function returns the epoch baseline used by KDBX for date serialization.
pub fn get_epoch_baseline() -> PrimitiveDateTime {
    #[allow(clippy::unwrap_used)] // This is a known constant, so unwrap is safe here.
    PrimitiveDateTime::new(
        Date::from_calendar_date(1, Month::January, 1).unwrap(),
        Time::MIDNIGHT,
    )
}

/// Parses a strict `YYYY-MM-DDTHH:MM:SSZ` UTC timestamp into a [`PrimitiveDateTime`].
pub(crate) fn parse_iso8601_utc(input: &str) -> Option<PrimitiveDateTime> {
    let bytes = input.as_bytes();
    if bytes.len() != 20
        || bytes.get(4) != Some(&b'-')
        || bytes.get(7) != Some(&b'-')
        || bytes.get(10) != Some(&b'T')
        || bytes.get(13) != Some(&b':')
        || bytes.get(16) != Some(&b':')
        || bytes.get(19) != Some(&b'Z')
    {
        return None;
    }
    let year: i32 = input.get(0..4)?.parse().ok()?;
    let month_u8: u8 = input.get(5..7)?.parse().ok()?;
    let day: u8 = input.get(8..10)?.parse().ok()?;
    let hour: u8 = input.get(11..13)?.parse().ok()?;
    let minute: u8 = input.get(14..16)?.parse().ok()?;
    let second: u8 = input.get(17..19)?.parse().ok()?;
    let month = Month::try_from(month_u8).ok()?;
    let date = Date::from_calendar_date(year, month, day).ok()?;
    let time = Time::from_hms(hour, minute, second).ok()?;
    Some(PrimitiveDateTime::new(date, time))
}

/// Formats a [`PrimitiveDateTime`] as `YYYY-MM-DDTHH:MM:SSZ`.
pub(crate) fn format_iso8601_utc(dt: PrimitiveDateTime) -> String {
    format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z",
        dt.year(),
        u8::from(dt.month()),
        dt.day(),
        dt.hour(),
        dt.minute(),
        dt.second(),
    )
}

#[derive(Debug, Clone, Copy)]
pub enum TimestampMode {
    Base64,
    Iso8601,
}

#[derive(Debug)]
pub struct Timestamp {
    pub mode: TimestampMode,
    pub time: PrimitiveDateTime,
}

impl Timestamp {
    pub fn new_base64(time: PrimitiveDateTime) -> Self {
        Timestamp {
            mode: TimestampMode::Base64,
            time,
        }
    }

    pub fn new_iso8601(time: PrimitiveDateTime) -> Self {
        Timestamp {
            mode: TimestampMode::Iso8601,
            time,
        }
    }
}

impl Default for Timestamp {
    fn default() -> Self {
        Timestamp::new_base64(crate::db::Times::epoch())
    }
}

impl From<Timestamp> for PrimitiveDateTime {
    fn from(t: Timestamp) -> Self {
        t.time
    }
}

impl From<PrimitiveDateTime> for Timestamp {
    fn from(t: PrimitiveDateTime) -> Self {
        // always use base64 for serialization since that seems to be most compatible with keepass
        Timestamp::new_base64(t)
    }
}

impl<'de> Deserialize<'de> for Timestamp {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let t = String::deserialize(deserializer)?;

        if let Some(ndt) = parse_iso8601_utc(&t) {
            return Ok(Timestamp::new_iso8601(ndt));
        }

        // If we don't have a valid ISO 8601 string, assume we have found a Base64 encoded int.
        let v = base64_engine::STANDARD
            .decode(t)
            .map_err(serde::de::Error::custom)?;

        let a: [u8; 8] = v
            .as_slice()
            .try_into()
            .map_err(|_| serde::de::Error::custom("base64 timestamp must be exactly 8 bytes"))?;
        let secs = i64::from_le_bytes(a);
        let ndt = get_epoch_baseline()
            .checked_add(Duration::seconds(secs))
            .ok_or_else(|| serde::de::Error::custom("base64 timestamp out of range"))?;

        Ok(Timestamp::new_base64(ndt))
    }
}

impl Serialize for Timestamp {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        match self.mode {
            TimestampMode::Iso8601 => {
                let s = format_iso8601_utc(self.time);
                serializer.serialize_str(&s)
            }
            TimestampMode::Base64 => {
                let duration = self.time - get_epoch_baseline();
                let seconds = duration.whole_seconds();
                let b = seconds.to_le_bytes();
                let b64 = base64_engine::STANDARD.encode(b);
                serializer.serialize_str(&b64)
            }
        }
    }
}

#[allow(clippy::unwrap_used)]
#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Serialize, Deserialize)]
    struct Test<T>(T);

    #[test]
    fn test_deserialize_timestamp_iso8601() {
        let ts_str = "2023-10-05T12:34:56Z";
        let ts: Timestamp = quick_xml::de::from_str(ts_str).unwrap();
        assert_eq!(ts.time, parse_iso8601_utc("2023-10-05T12:34:56Z").unwrap());
        match ts.mode {
            TimestampMode::Iso8601 => (),
            _ => panic!("Expected Iso8601 mode"),
        }
    }

    #[test]
    fn test_deserialize_timestamp_base64() {
        let ts_str = "AQAAAAAAAAA="; // Base64 for 1 second since epoch
        let ts: Timestamp = quick_xml::de::from_str(ts_str).unwrap();
        assert_eq!(ts.time, get_epoch_baseline() + Duration::seconds(1));
        match ts.mode {
            TimestampMode::Base64 => (),
            _ => panic!("Expected Base64 mode"),
        }
    }

    #[test]
    fn test_serialize_timestamp_iso8601() {
        let ts = Timestamp {
            mode: TimestampMode::Iso8601,
            time: parse_iso8601_utc("2023-10-05T12:34:56Z").unwrap(),
        };
        let serialized = quick_xml::se::to_string(&Test(ts)).unwrap();
        assert_eq!(serialized, "<Test>2023-10-05T12:34:56Z</Test>");
    }

    #[test]
    fn test_serialize_timestamp_base64() {
        let ts = Timestamp {
            mode: TimestampMode::Base64,
            time: get_epoch_baseline() + Duration::seconds(1),
        };

        let serialized = quick_xml::se::to_string(&Test(ts)).unwrap();
        assert_eq!(serialized, "<Test>AQAAAAAAAAA=</Test>");
    }
}
