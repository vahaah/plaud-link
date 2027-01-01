//! Timestamp and size formatting for the TUI. No I/O.

const MIN_PLAUSIBLE_UNIX: u32 = 1_262_304_000; // 2010-01-01 UTC
const MAX_PLAUSIBLE_UNIX: u32 = 4_102_444_800; // 2100-01-01 UTC

pub fn format_bytes(bytes: u64) -> String {
    const KB: f64 = 1024.0;
    const MB: f64 = 1024.0 * 1024.0;
    const GB: f64 = 1024.0 * 1024.0 * 1024.0;
    let n = bytes as f64;
    if bytes < 1024 {
        format!("{bytes} B")
    } else if n < MB {
        format!("{:.1} KB", n / KB)
    } else if n < GB {
        format!("{:.1} MB", n / MB)
    } else {
        format!("{:.1} GB", n / GB)
    }
}

/// Session ids on Plaud devices are unix timestamps. Implausible values render as `-`.
pub fn format_recorded_at(session_id: u32) -> String {
    if !(MIN_PLAUSIBLE_UNIX..=MAX_PLAUSIBLE_UNIX).contains(&session_id) {
        return "-".into();
    }
    format_unix_utc(session_id)
}

pub fn format_unix_utc(secs: u32) -> String {
    let days = (secs / 86_400) as i64;
    let tod = secs % 86_400;
    let hour = tod / 3600;
    let min = (tod % 3600) / 60;
    let sec = tod % 60;
    let (year, month, day) = civil_from_days(days);
    format!("{year:04}-{month:02}-{day:02} {hour:02}:{min:02}:{sec:02} UTC")
}

/// Howard Hinnant civil-from-days, Unix epoch.
fn civil_from_days(days: i64) -> (i32, u32, u32) {
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if m <= 2 { y + 1 } else { y };
    (year as i32, m as u32, d as u32)
}

pub fn throughput_kb_s(bytes: u64, elapsed_ms: u64) -> String {
    if elapsed_ms == 0 {
        return "0.0 KB/s".into();
    }
    let kb_s = (bytes as f64 / 1024.0) / (elapsed_ms as f64 / 1000.0);
    format!("{kb_s:.1} KB/s")
}

pub fn progress_ratio(transferred: u32, total: u32) -> f64 {
    if total == 0 {
        0.0
    } else {
        (transferred as f64 / total as f64).clamp(0.0, 1.0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn human_bytes_match_cli_examples() {
        assert_eq!(format_bytes(512), "512 B");
        assert_eq!(format_bytes(99_552), "97.2 KB");
        assert_eq!(format_bytes(1_468_006), "1.4 MB");
    }

    #[test]
    fn session_timestamp_formats_live_nb100_id() {
        assert_eq!(format_recorded_at(1_798_830_417), "2027-01-01 19:06:57 UTC");
        assert_eq!(format_recorded_at(7), "-");
        assert_eq!(format_recorded_at(0), "-");
    }

    #[test]
    fn progress_ratio_clamps() {
        assert_eq!(progress_ratio(0, 0), 0.0);
        assert_eq!(progress_ratio(50, 100), 0.5);
        assert_eq!(progress_ratio(200, 100), 1.0);
    }
}
