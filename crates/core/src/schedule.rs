// SPDX-License-Identifier: MIT

//! When a notification is due, from the subscriber's delivery preferences
//! (docs/architecture/delivery.md#per-severity-modes-and-quiet-hours).

use std::fmt;
use std::str::FromStr;

use cybersecurity_notify_bot_model::SeverityLevel;
use jiff::civil::Time;
use jiff::tz::TimeZone;
use jiff::{RoundMode, Timestamp, Unit, ZonedRound};

/// A malformed delivery mode or time of day.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("invalid delivery setting: {0}")]
pub struct ScheduleError(pub String);

/// How a severity level is delivered.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum DeliveryMode {
    /// One message per story, as soon as it is eligible.
    #[default]
    Instant,
    /// A digest at the top of every hour.
    Hourly,
    /// A digest every day at the given hour and minute, in the subscriber's timezone.
    Daily(u8, u8),
    /// Nothing is delivered.
    Off,
}

impl DeliveryMode {
    /// A daily digest at `hour:minute`; `None` for an invalid time.
    pub fn daily(hour: u8, minute: u8) -> Option<Self> {
        (hour < 24 && minute < 60).then_some(Self::Daily(hour, minute))
    }
}

impl fmt::Display for DeliveryMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Instant => f.write_str("instant"),
            Self::Hourly => f.write_str("hourly"),
            Self::Daily(h, m) => write!(f, "daily@{h:02}:{m:02}"),
            Self::Off => f.write_str("off"),
        }
    }
}

impl FromStr for DeliveryMode {
    type Err = ScheduleError;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        match text {
            "instant" => Ok(Self::Instant),
            "hourly" => Ok(Self::Hourly),
            "off" => Ok(Self::Off),
            _ => {
                let time = text
                    .strip_prefix("daily@")
                    .ok_or_else(|| ScheduleError(text.to_string()))?;
                let (h, m) = parse_time_of_day(time)?;
                Ok(Self::Daily(h, m))
            }
        }
    }
}

/// Parses `HH:MM` (24-hour clock) into hour and minute.
pub fn parse_time_of_day(text: &str) -> Result<(u8, u8), ScheduleError> {
    let bad = || ScheduleError(text.to_string());
    let (h, m) = text.split_once(':').ok_or_else(bad)?;
    if h.len() != 2 || m.len() != 2 {
        return Err(bad());
    }
    let (h, m): (u8, u8) = (h.parse().map_err(|_| bad())?, m.parse().map_err(|_| bad())?);
    if h < 24 && m < 60 {
        Ok((h, m))
    } else {
        Err(bad())
    }
}

/// Formats hour and minute as `HH:MM`.
pub fn format_time_of_day(hour: u8, minute: u8) -> String {
    format!("{hour:02}:{minute:02}")
}

/// A time of day; an error when out of range.
fn civil_time((hour, minute): (u8, u8)) -> Result<Time, jiff::Error> {
    let clamp = |v: u8| i8::try_from(v).unwrap_or(i8::MAX);
    Time::new(clamp(hour), clamp(minute), 0, 0)
}

/// A daily window in which non-excepted notifications are held back.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QuietHours {
    /// Start, `(hour, minute)`.
    pub from: (u8, u8),
    /// End, `(hour, minute)`; earlier than `from` when the window wraps midnight.
    pub to: (u8, u8),
    /// Levels that ignore the quiet hours.
    pub except: Vec<SeverityLevel>,
}

impl QuietHours {
    fn times(&self) -> Result<(Time, Time), jiff::Error> {
        Ok((civil_time(self.from)?, civil_time(self.to)?))
    }
}

/// The delivery preferences of a subscriber. The default delivers everything instantly.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct DeliveryPrefs {
    modes: [DeliveryMode; 5],
    /// Quiet hours, if any.
    pub quiet: Option<QuietHours>,
}

fn index(level: SeverityLevel) -> usize {
    match level {
        SeverityLevel::Critical => 0,
        SeverityLevel::High => 1,
        SeverityLevel::Medium => 2,
        SeverityLevel::Low => 3,
        SeverityLevel::Unknown => 4,
    }
}

/// The severity levels, most severe first.
pub const LEVELS: [SeverityLevel; 5] = [
    SeverityLevel::Critical,
    SeverityLevel::High,
    SeverityLevel::Medium,
    SeverityLevel::Low,
    SeverityLevel::Unknown,
];

impl DeliveryPrefs {
    /// The mode of a level.
    pub fn mode(&self, level: SeverityLevel) -> DeliveryMode {
        self.modes[index(level)]
    }

    /// Sets the mode of a level.
    pub fn set_mode(&mut self, level: SeverityLevel, mode: DeliveryMode) {
        self.modes[index(level)] = mode;
    }
}

/// When a notification of `severity` is due and whether it goes in a digest; `None` when the
/// level is `off`. Stories flagged `exploited` use the `critical` mode. The slot is the first one
/// of the mode at or after `eligible_at` and `now`, moved to the end of the quiet window when it
/// falls inside one the level is not excepted from.
pub fn due_at(
    prefs: &DeliveryPrefs,
    severity: SeverityLevel,
    exploited: bool,
    eligible_at: Timestamp,
    now: Timestamp,
    tz: &TimeZone,
) -> Option<(Timestamp, bool)> {
    let effective = if exploited {
        SeverityLevel::Critical
    } else {
        severity
    };
    let mode = prefs.mode(effective);
    let base = eligible_at.max(now);
    let (slot, digest) = match mode {
        DeliveryMode::Off => return None,
        DeliveryMode::Instant => (base, false),
        DeliveryMode::Hourly => (next_hour(base, tz).unwrap_or(base), true),
        DeliveryMode::Daily(h, m) => (next_daily(base, h, m, tz).unwrap_or(base), true),
    };
    let slot = match &prefs.quiet {
        Some(quiet) if !quiet.except.contains(&effective) => {
            quiet_end(quiet, slot, tz).unwrap_or(slot)
        }
        _ => slot,
    };
    Some((slot, digest))
}

/// A queued, unsent notification as the rescheduling sees it: the story's current facts and the
/// item's current schedule.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QueuedStory {
    /// Queue row ID.
    pub id: i64,
    /// The story's current severity.
    pub severity: SeverityLevel,
    /// The story is known to be exploited.
    pub exploited: bool,
    /// When the grace window of the story ends.
    pub eligible_at: Timestamp,
    /// The item's current due time.
    pub due_at: Timestamp,
    /// The item is currently set to go in a digest.
    pub digest: bool,
}

/// What a preference change does to one queued item.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reschedule {
    /// The level is now `off`: the item is removed.
    Delete(i64),
    /// The item gets a new due time and digest flag.
    Move {
        /// Queue row ID.
        id: i64,
        /// The new due time.
        due_at: Timestamp,
        /// The new digest flag.
        digest: bool,
    },
}

/// What to do with each queued item of a subscriber after a preference change: the due time is
/// recomputed from the story's current severity, unlike at enqueue, where an earlier slot wins,
/// so an explicit change may also move an item later. Items that stay as they are are left out.
pub fn plan_reschedule(
    prefs: &DeliveryPrefs,
    items: &[QueuedStory],
    now: Timestamp,
    tz: &TimeZone,
) -> Vec<Reschedule> {
    items
        .iter()
        .filter_map(|item| {
            match due_at(
                prefs,
                item.severity,
                item.exploited,
                item.eligible_at,
                now,
                tz,
            ) {
                None => Some(Reschedule::Delete(item.id)),
                Some((due_at, digest)) => (due_at != item.due_at || digest != item.digest)
                    .then_some(Reschedule::Move {
                        id: item.id,
                        due_at,
                        digest,
                    }),
            }
        })
        .collect()
}

/// The first top of the hour, in `tz`, at or after `base`.
fn next_hour(base: Timestamp, tz: &TimeZone) -> Result<Timestamp, jiff::Error> {
    let round = ZonedRound::new().smallest(Unit::Hour).mode(RoundMode::Ceil);
    Ok(base.to_zoned(tz.clone()).round(round)?.timestamp())
}

/// The first `hour:minute` in `tz` at or after `base`.
fn next_daily(
    base: Timestamp,
    hour: u8,
    minute: u8,
    tz: &TimeZone,
) -> Result<Timestamp, jiff::Error> {
    let zoned = base.to_zoned(tz.clone());
    let at = |date: jiff::civil::Date| -> Result<Timestamp, jiff::Error> {
        Ok(date
            .to_datetime(civil_time((hour, minute))?)
            .to_zoned(tz.clone())?
            .timestamp())
    };
    let today = at(zoned.date())?;
    if today >= base {
        Ok(today)
    } else {
        at(zoned.date().tomorrow()?)
    }
}

/// `slot` itself outside the quiet window, else the end of the window.
fn quiet_end(quiet: &QuietHours, slot: Timestamp, tz: &TimeZone) -> Result<Timestamp, jiff::Error> {
    let (from, to) = quiet.times()?;
    let zoned = slot.to_zoned(tz.clone());
    let t = zoned.time();
    let (inside, ends_tomorrow) = if from <= to {
        (from <= t && t < to, false)
    } else {
        (t >= from || t < to, t >= from)
    };
    if !inside {
        return Ok(slot);
    }
    let date = if ends_tomorrow {
        zoned.date().tomorrow()?
    } else {
        zoned.date()
    };
    Ok(date.to_datetime(to).to_zoned(tz.clone())?.timestamp())
}

#[cfg(test)]
mod tests {
    use super::*;

    const UTC: TimeZone = TimeZone::UTC;

    fn ts(text: &str) -> Timestamp {
        text.parse().unwrap()
    }

    fn zone(name: &str) -> TimeZone {
        TimeZone::get(name).unwrap()
    }

    fn prefs(level: SeverityLevel, mode: DeliveryMode) -> DeliveryPrefs {
        let mut prefs = DeliveryPrefs::default();
        prefs.set_mode(level, mode);
        prefs
    }

    fn with_quiet(quiet: QuietHours) -> DeliveryPrefs {
        DeliveryPrefs {
            quiet: Some(quiet),
            ..DeliveryPrefs::default()
        }
    }

    fn quiet(from: (u8, u8), to: (u8, u8), except: &[SeverityLevel]) -> QuietHours {
        QuietHours {
            from,
            to,
            except: except.to_vec(),
        }
    }

    fn due(
        prefs: &DeliveryPrefs,
        level: SeverityLevel,
        exploited: bool,
        eligible: &str,
        now: &str,
        tz: &TimeZone,
    ) -> Option<(Timestamp, bool)> {
        due_at(prefs, level, exploited, ts(eligible), ts(now), tz)
    }

    #[test]
    fn rescheduling_follows_the_new_preferences() {
        let story = |id, severity, due: &str, digest| QueuedStory {
            id,
            severity,
            exploited: false,
            eligible_at: ts("2026-12-02T10:00:00Z"),
            due_at: ts(due),
            digest,
        };
        let now = ts("2026-12-02T10:30:00Z");
        let items = [
            story(1, SeverityLevel::Medium, "2026-12-02T10:30:00Z", false),
            story(2, SeverityLevel::Low, "2026-12-02T10:30:00Z", false),
            story(3, SeverityLevel::High, "2026-12-02T10:30:00Z", false),
        ];
        let mut prefs = DeliveryPrefs::default();
        prefs.set_mode(SeverityLevel::Medium, DeliveryMode::Daily(9, 0));
        prefs.set_mode(SeverityLevel::Low, DeliveryMode::Off);
        // Medium moves later and becomes a digest item, low is removed, high stays.
        assert_eq!(
            plan_reschedule(&prefs, &items, now, &UTC),
            vec![
                Reschedule::Move {
                    id: 1,
                    due_at: ts("2026-12-03T09:00:00Z"),
                    digest: true
                },
                Reschedule::Delete(2),
            ]
        );
        // Back to instant: a digest item at 09:00 tomorrow is due now again, as a message.
        let back = [story(
            1,
            SeverityLevel::Medium,
            "2026-12-03T09:00:00Z",
            true,
        )];
        assert_eq!(
            plan_reschedule(&DeliveryPrefs::default(), &back, now, &UTC),
            vec![Reschedule::Move {
                id: 1,
                due_at: now,
                digest: false
            }]
        );
    }

    #[test]
    fn rescheduling_uses_the_critical_mode_for_exploited_stories() {
        let item = QueuedStory {
            id: 1,
            severity: SeverityLevel::Low,
            exploited: true,
            eligible_at: ts("2026-12-02T10:00:00Z"),
            due_at: ts("2026-12-02T10:30:00Z"),
            digest: false,
        };
        let mut prefs = DeliveryPrefs::default();
        prefs.set_mode(SeverityLevel::Low, DeliveryMode::Off);
        assert!(
            plan_reschedule(
                &prefs,
                std::slice::from_ref(&item),
                ts("2026-12-02T10:30:00Z"),
                &UTC
            )
            .is_empty()
        );
        prefs.set_mode(SeverityLevel::Critical, DeliveryMode::Off);
        assert_eq!(
            plan_reschedule(&prefs, &[item], ts("2026-12-02T10:30:00Z"), &UTC),
            vec![Reschedule::Delete(1)]
        );
    }

    #[test]
    fn modes_round_trip_through_text() {
        for text in ["instant", "hourly", "off", "daily@09:00", "daily@23:59"] {
            assert_eq!(text.parse::<DeliveryMode>().unwrap().to_string(), text);
        }
        for bad in [
            "",
            "daily",
            "daily@9:00",
            "daily@24:00",
            "daily@09:60",
            "weekly",
            "Instant",
        ] {
            assert!(bad.parse::<DeliveryMode>().is_err(), "{bad}");
        }
        assert_eq!(
            DeliveryMode::daily(7, 5).unwrap().to_string(),
            "daily@07:05"
        );
        assert_eq!(DeliveryMode::daily(24, 0), None);
    }

    #[test]
    fn the_default_is_instant_without_quiet_hours() {
        let prefs = DeliveryPrefs::default();
        for level in LEVELS {
            assert_eq!(prefs.mode(level), DeliveryMode::Instant);
        }
        assert_eq!(prefs.quiet, None);
        let now = "2026-12-02T12:00:30Z";
        assert_eq!(
            due(
                &prefs,
                SeverityLevel::Low,
                false,
                "2026-12-02T11:00:00Z",
                now,
                &UTC
            ),
            Some((ts(now), false))
        );
        // The grace window can be later than now.
        assert_eq!(
            due(
                &prefs,
                SeverityLevel::Low,
                false,
                "2026-12-02T12:05:00Z",
                now,
                &UTC
            ),
            Some((ts("2026-12-02T12:05:00Z"), false))
        );
    }

    #[test]
    fn off_is_never_due() {
        let prefs = prefs(SeverityLevel::Low, DeliveryMode::Off);
        let args = ("2026-12-02T11:00:00Z", "2026-12-02T12:00:00Z");
        assert_eq!(
            due(&prefs, SeverityLevel::Low, false, args.0, args.1, &UTC),
            None
        );
        assert!(due(&prefs, SeverityLevel::High, false, args.0, args.1, &UTC).is_some());
    }

    #[test]
    fn hourly_waits_for_the_next_top_of_the_hour() {
        let prefs = prefs(SeverityLevel::High, DeliveryMode::Hourly);
        let at = |eligible, now| due(&prefs, SeverityLevel::High, false, eligible, now, &UTC);
        assert_eq!(
            at("2026-12-02T11:00:00Z", "2026-12-02T12:10:00Z"),
            Some((ts("2026-12-02T13:00:00Z"), true))
        );
        // Exactly on the hour is already a slot.
        assert_eq!(
            at("2026-12-02T11:00:00Z", "2026-12-02T12:00:00Z"),
            Some((ts("2026-12-02T12:00:00Z"), true))
        );
        // Grace window later than now.
        assert_eq!(
            at("2026-12-02T12:30:00Z", "2026-12-02T12:10:00Z"),
            Some((ts("2026-12-02T13:00:00Z"), true))
        );
    }

    #[test]
    fn hourly_follows_zones_with_a_half_hour_offset() {
        let prefs = prefs(SeverityLevel::High, DeliveryMode::Hourly);
        // 12:10 UTC is 17:40 in Kolkata; the next local top of the hour is 18:00 = 12:30 UTC.
        assert_eq!(
            due(
                &prefs,
                SeverityLevel::High,
                false,
                "2026-12-02T12:00:00Z",
                "2026-12-02T12:10:00Z",
                &zone("Asia/Kolkata")
            ),
            Some((ts("2026-12-02T12:30:00Z"), true))
        );
    }

    #[test]
    fn daily_picks_today_before_the_slot_and_tomorrow_after_it() {
        let prefs = prefs(SeverityLevel::Medium, DeliveryMode::Daily(9, 0));
        let at = |now, tz: &TimeZone| {
            due(
                &prefs,
                SeverityLevel::Medium,
                false,
                "2026-12-02T00:00:00Z",
                now,
                tz,
            )
        };
        assert_eq!(
            at("2026-12-02T08:59:00Z", &UTC),
            Some((ts("2026-12-02T09:00:00Z"), true))
        );
        assert_eq!(
            at("2026-12-02T09:00:00Z", &UTC),
            Some((ts("2026-12-02T09:00:00Z"), true))
        );
        assert_eq!(
            at("2026-12-02T09:00:01Z", &UTC),
            Some((ts("2026-12-03T09:00:00Z"), true))
        );
        // Buenos Aires is UTC-3: 09:00 local is 12:00 UTC.
        let ba = zone("America/Argentina/Buenos_Aires");
        assert_eq!(
            at("2026-12-02T11:00:00Z", &ba),
            Some((ts("2026-12-02T12:00:00Z"), true))
        );
        assert_eq!(
            at("2026-12-02T13:00:00Z", &ba),
            Some((ts("2026-12-03T12:00:00Z"), true))
        );
    }

    #[test]
    fn daily_keeps_the_local_time_across_daylight_saving_changes() {
        let ny = zone("America/New_York");
        let prefs = prefs(SeverityLevel::Medium, DeliveryMode::Daily(9, 0));
        let at = |now| {
            due(
                &prefs,
                SeverityLevel::Medium,
                false,
                "2026-01-01T00:00:00Z",
                now,
                &ny,
            )
        };
        // Before the spring-forward of 2026-03-08 (EST, UTC-5): 09:00 local is 14:00 UTC.
        assert_eq!(
            at("2026-03-07T15:00:00Z"),
            Some((ts("2026-03-08T13:00:00Z"), true))
        );
        // After it (EDT, UTC-4): 09:00 local is 13:00 UTC.
        assert_eq!(
            at("2026-03-08T14:00:00Z"),
            Some((ts("2026-03-09T13:00:00Z"), true))
        );
        // Fall back on 2026-11-01: the day after, 09:00 local is 14:00 UTC again.
        assert_eq!(
            at("2026-11-01T15:00:00Z"),
            Some((ts("2026-11-02T14:00:00Z"), true))
        );
    }

    #[test]
    fn daily_in_a_skipped_local_time_lands_after_the_gap() {
        let ny = zone("America/New_York");
        let prefs = prefs(SeverityLevel::Medium, DeliveryMode::Daily(2, 30));
        // 02:30 does not exist on 2026-03-08; the slot is 03:30 EDT = 07:30 UTC.
        assert_eq!(
            due(
                &prefs,
                SeverityLevel::Medium,
                false,
                "2026-03-08T00:00:00Z",
                "2026-03-08T00:00:00Z",
                &ny
            ),
            Some((ts("2026-03-08T07:30:00Z"), true))
        );
    }

    #[test]
    fn quiet_hours_postpone_to_the_end_of_the_window() {
        let prefs = with_quiet(quiet((9, 0), (17, 0), &[]));
        let at = |now| {
            due(
                &prefs,
                SeverityLevel::High,
                false,
                "2026-12-02T00:00:00Z",
                now,
                &UTC,
            )
        };
        assert_eq!(
            at("2026-12-02T10:00:00Z"),
            Some((ts("2026-12-02T17:00:00Z"), false))
        );
        // The window starts at `from` and ends before `to`.
        assert_eq!(
            at("2026-12-02T09:00:00Z"),
            Some((ts("2026-12-02T17:00:00Z"), false))
        );
        assert_eq!(
            at("2026-12-02T17:00:00Z"),
            Some((ts("2026-12-02T17:00:00Z"), false))
        );
        assert_eq!(
            at("2026-12-02T08:59:00Z"),
            Some((ts("2026-12-02T08:59:00Z"), false))
        );
    }

    #[test]
    fn quiet_hours_wrap_midnight() {
        let prefs = with_quiet(quiet((23, 0), (8, 0), &[]));
        let at = |now| {
            due(
                &prefs,
                SeverityLevel::High,
                false,
                "2026-12-02T00:00:00Z",
                now,
                &UTC,
            )
        };
        // Before midnight: ends the next morning.
        assert_eq!(
            at("2026-12-02T23:30:00Z"),
            Some((ts("2026-12-03T08:00:00Z"), false))
        );
        // After midnight: ends the same morning.
        assert_eq!(
            at("2026-12-02T03:00:00Z"),
            Some((ts("2026-12-02T08:00:00Z"), false))
        );
        assert_eq!(
            at("2026-12-02T12:00:00Z"),
            Some((ts("2026-12-02T12:00:00Z"), false))
        );
    }

    #[test]
    fn quiet_hours_use_the_subscriber_timezone() {
        let ba = zone("America/Argentina/Buenos_Aires");
        let prefs = with_quiet(quiet((23, 0), (8, 0), &[]));
        // 02:00 UTC is 23:00 in Buenos Aires: quiet until 08:00 local = 11:00 UTC.
        assert_eq!(
            due(
                &prefs,
                SeverityLevel::High,
                false,
                "2026-12-02T00:00:00Z",
                "2026-12-02T02:00:00Z",
                &ba
            ),
            Some((ts("2026-12-02T11:00:00Z"), false))
        );
        // 12:00 UTC is 09:00 local: not quiet.
        assert_eq!(
            due(
                &prefs,
                SeverityLevel::High,
                false,
                "2026-12-02T00:00:00Z",
                "2026-12-02T12:00:00Z",
                &ba
            ),
            Some((ts("2026-12-02T12:00:00Z"), false))
        );
    }

    #[test]
    fn excepted_levels_ignore_quiet_hours() {
        let prefs = with_quiet(quiet((23, 0), (8, 0), &[SeverityLevel::Critical]));
        let now = "2026-12-02T23:30:00Z";
        let eligible = "2026-12-02T00:00:00Z";
        assert_eq!(
            due(&prefs, SeverityLevel::Critical, false, eligible, now, &UTC),
            Some((ts(now), false))
        );
        assert_eq!(
            due(&prefs, SeverityLevel::High, false, eligible, now, &UTC),
            Some((ts("2026-12-03T08:00:00Z"), false))
        );
    }

    #[test]
    fn a_digest_slot_inside_quiet_hours_moves_to_the_window_end() {
        let mut prefs = prefs(SeverityLevel::Medium, DeliveryMode::Daily(23, 30));
        prefs.quiet = Some(quiet((23, 0), (8, 0), &[]));
        assert_eq!(
            due(
                &prefs,
                SeverityLevel::Medium,
                false,
                "2026-12-02T00:00:00Z",
                "2026-12-02T10:00:00Z",
                &UTC
            ),
            Some((ts("2026-12-03T08:00:00Z"), true))
        );
    }

    #[test]
    fn exploited_stories_use_the_critical_mode_and_exception() {
        let mut prefs = DeliveryPrefs::default();
        prefs.set_mode(SeverityLevel::Critical, DeliveryMode::Instant);
        prefs.set_mode(SeverityLevel::Low, DeliveryMode::Daily(9, 0));
        prefs.quiet = Some(quiet((23, 0), (8, 0), &[SeverityLevel::Critical]));
        let now = "2026-12-02T23:30:00Z";
        let eligible = "2026-12-02T00:00:00Z";
        assert_eq!(
            due(&prefs, SeverityLevel::Low, true, eligible, now, &UTC),
            Some((ts(now), false))
        );
        assert_eq!(
            due(&prefs, SeverityLevel::Low, false, eligible, now, &UTC),
            Some((ts("2026-12-03T09:00:00Z"), true))
        );
        // An exploited story is off only when the critical level is.
        prefs.set_mode(SeverityLevel::Critical, DeliveryMode::Off);
        assert_eq!(
            due(&prefs, SeverityLevel::Low, true, eligible, now, &UTC),
            None
        );
    }
}
