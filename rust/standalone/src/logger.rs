use std::io::Write;
use std::sync::atomic::{AtomicU8, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
#[repr(u8)]
pub enum LogLevel {
    Off = 0,
    Info = 1,
    Debug = 2,
}

static GLOBAL_LOG_LEVEL: AtomicU8 = AtomicU8::new(LogLevel::Info as u8);

pub fn set_log_level(level: LogLevel) {
    GLOBAL_LOG_LEVEL.store(level as u8, Ordering::Relaxed);
}

pub fn get_log_level() -> LogLevel {
    match GLOBAL_LOG_LEVEL.load(Ordering::Relaxed) {
        0 => LogLevel::Off,
        2 => LogLevel::Debug,
        _ => LogLevel::Info,
    }
}

pub fn log_enabled(min_level: LogLevel) -> bool {
    get_log_level() as u8 >= min_level as u8
}

pub fn parse_log_level(raw: &str) -> Result<LogLevel, String> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "off" | "false" | "0" | "no" | "none" | "quiet" | "disable" | "disabled" => {
            Ok(LogLevel::Off)
        }
        "on" | "true" | "1" | "yes" | "info" | "normal" | "enable" | "enabled" => {
            Ok(LogLevel::Info)
        }
        "debug" | "trace" | "verbose" | "2" => Ok(LogLevel::Debug),
        other => Err(format!(
            "Invalid log setting '{other}' (expected: off | on | info | debug)"
        )),
    }
}

pub fn log_level_name(level: LogLevel) -> &'static str {
    match level {
        LogLevel::Off => "off",
        LogLevel::Info => "info",
        LogLevel::Debug => "debug",
    }
}

pub fn init_log_from_env() {
    for key in ["LOG", "LOG_LEVEL", "ENABLE_LOG"] {
        if let Ok(val) = std::env::var(key) {
            if !val.trim().is_empty() {
                if let Ok(lvl) = parse_log_level(&val) {
                    set_log_level(lvl);
                    return;
                }
            }
        }
    }
}

fn civil_from_days(days: i64) -> (i64, u32, u32) {
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = y + if m <= 2 { 1 } else { 0 };
    (year, m as u32, d as u32)
}

pub fn format_utc_now() -> String {
    let dur = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    let total_secs = dur.as_secs() as i64;
    let millis = dur.subsec_millis();
    let days = total_secs.div_euclid(86_400);
    let rem = total_secs.rem_euclid(86_400);
    let hour = rem / 3600;
    let min = (rem % 3600) / 60;
    let sec = rem % 60;
    let (year, month, day) = civil_from_days(days);
    format!("{year:04}-{month:02}-{day:02} {hour:02}:{min:02}:{sec:02}.{millis:03}Z")
}

pub fn emit_log(tag: &str, module: &str, msg: &str) {
    let ts = format_utc_now();
    let mut out = std::io::stdout().lock();
    let _ = writeln!(out, "[{ts} {tag:<5}] [{module}] {msg}");
    let _ = out.flush();
}

#[macro_export]
macro_rules! log_info {
    ($mod:expr, $($arg:tt)*) => {{
        if $crate::logger::log_enabled($crate::logger::LogLevel::Info) {
            $crate::logger::emit_log("INFO", $mod, &format!($($arg)*));
        }
    }};
}

#[macro_export]
macro_rules! log_warn {
    ($mod:expr, $($arg:tt)*) => {{
        if $crate::logger::log_enabled($crate::logger::LogLevel::Info) {
            $crate::logger::emit_log("WARN", $mod, &format!($($arg)*));
        }
    }};
}

#[macro_export]
macro_rules! log_err {
    ($mod:expr, $($arg:tt)*) => {{
        if $crate::logger::log_enabled($crate::logger::LogLevel::Info) {
            $crate::logger::emit_log("ERROR", $mod, &format!($($arg)*));
        }
    }};
}

#[macro_export]
macro_rules! log_debug {
    ($mod:expr, $($arg:tt)*) => {{
        if $crate::logger::log_enabled($crate::logger::LogLevel::Debug) {
            $crate::logger::emit_log("DEBUG", $mod, &format!($($arg)*));
        }
    }};
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_log_level_parsing_and_civil_date() {
        assert_eq!(parse_log_level("off").unwrap(), LogLevel::Off);
        assert_eq!(parse_log_level("FALSE").unwrap(), LogLevel::Off);
        assert_eq!(parse_log_level("0").unwrap(), LogLevel::Off);
        assert_eq!(parse_log_level("on").unwrap(), LogLevel::Info);
        assert_eq!(parse_log_level("info").unwrap(), LogLevel::Info);
        assert_eq!(parse_log_level("debug").unwrap(), LogLevel::Debug);
        assert_eq!(parse_log_level("verbose").unwrap(), LogLevel::Debug);
        assert!(parse_log_level("invalid").is_err());

        assert_eq!(civil_from_days(0), (1970, 1, 1));
        assert_eq!(civil_from_days(19723), (2024, 1, 1));
    }
}
