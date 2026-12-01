// SPDX-License-Identifier: MIT

//! Request rate limits written as `<requests>/<duration>` (`5/30s`, `20/1m`)
//! (docs/architecture/plugins.md#source-context).

use std::time::Duration;

/// At most `requests` requests per `per`, to one host.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RateLimit {
    /// Requests allowed in each `per`.
    pub requests: u32,
    /// The window.
    pub per: Duration,
}

impl RateLimit {
    /// Parses `5/30s`, `20/1m`, `1/2h`, or `10/1d`: a positive request count, a slash, and a
    /// positive whole number of seconds, minutes, hours, or days.
    pub fn parse(text: &str) -> Result<Self, String> {
        let bad = || format!("rate `{text}` is not a limit such as 5/30s or 20/1m");
        let (requests, per) = text.trim().split_once('/').ok_or_else(bad)?;
        let requests: u32 = requests.parse().map_err(|_| bad())?;
        let unit = per.chars().last().ok_or_else(bad)?;
        let number: u64 = per[..per.len() - unit.len_utf8()]
            .parse()
            .map_err(|_| bad())?;
        let seconds_per_unit = match unit {
            's' => 1,
            'm' => 60,
            'h' => 3_600,
            'd' => 86_400,
            _ => return Err(bad()),
        };
        if requests == 0 || number == 0 {
            return Err(format!(
                "rate `{text}` must have a positive count and window"
            ));
        }
        let seconds = number
            .checked_mul(seconds_per_unit)
            .ok_or_else(|| format!("rate `{text}` is too large"))?;
        Ok(Self {
            requests,
            per: Duration::from_secs(seconds),
        })
    }

    /// The even spacing between two requests that keeps to the limit: `per / requests`.
    pub fn interval(&self) -> Duration {
        self.per / self.requests
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn documented_forms_are_parsed_with_even_spacing() {
        // plugins.md#source-context: "5/30s" is one request every 6 seconds.
        let cases = [
            ("5/30s", 5, 30, 6_000),
            ("20/1m", 20, 60, 3_000),
            ("1/2h", 1, 7_200, 7_200_000),
            ("10/1d", 10, 86_400, 8_640_000),
        ];
        for (text, requests, seconds, interval_ms) in cases {
            let rate = RateLimit::parse(text).unwrap();
            assert_eq!(rate.requests, requests, "{text}");
            assert_eq!(rate.per, Duration::from_secs(seconds), "{text}");
            assert_eq!(
                rate.interval(),
                Duration::from_millis(interval_ms),
                "{text}"
            );
        }
    }

    #[test]
    fn malformed_rates_are_rejected() {
        for text in [
            "", "5", "/30s", "5/", "5/30", "0/30s", "5/0s", "5/30w", "-1/30s", "5/1.5m", "a/b",
            "5/30s/1",
        ] {
            assert!(RateLimit::parse(text).is_err(), "{text:?} must be rejected");
        }
    }
}
