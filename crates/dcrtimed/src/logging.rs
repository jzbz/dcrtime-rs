// Copyright (c) 2026 The dcrtime-rs developers
// Copyright (c) 2017-2020 The Decred developers
// Use of this source code is governed by an ISC license that can be found in
// the LICENSE file.

//! Subsystem logger (`DCRT`, `DCRW`, `FSBE`) with gzip-rotating log files
//! matching upstream `dcrtimed` logging semantics.

use std::fmt;
use std::io::{self, Write};
use std::path::Path;
use std::sync::atomic::{AtomicU8, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{SystemTime, UNIX_EPOCH};

use dcrtime_api::format_unix_date_utc;
use purse_logging::rotator::Rotator;

/// Supported logging subsystem names matching upstream `dcrtimed`.
pub const SUBSYSTEMS: [&str; 3] = ["DCRT", "DCRW", "FSBE"];

/// Subsystem identifier for `dcrtimed` logging.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Subsystem {
    /// Core HTTP daemon and proxy (`DCRT`).
    Dcrt = 0,
    /// Wallet anchoring client (`DCRW`).
    Dcrw = 1,
    /// Storage backend and flusher (`FSBE`).
    Fsbe = 2,
}

impl Subsystem {
    /// Returns the 4-character subsystem tag.
    #[must_use]
    pub const fn tag(self) -> &'static str {
        match self {
            Self::Dcrt => "DCRT",
            Self::Dcrw => "DCRW",
            Self::Fsbe => "FSBE",
        }
    }

    /// Parses a subsystem tag (case-insensitive).
    #[must_use]
    pub fn parse(s: &str) -> Option<Self> {
        match s.trim().to_ascii_uppercase().as_str() {
            "DCRT" => Some(Self::Dcrt),
            "DCRW" => Some(Self::Dcrw),
            "FSBE" => Some(Self::Fsbe),
            _ => None,
        }
    }
}

/// Ordered log severity levels matching `decred/slog`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
#[repr(u8)]
pub enum Level {
    /// Most verbose tracing.
    Trace = 0,
    /// Debug diagnostics.
    Debug = 1,
    /// Default informational logging.
    Info = 2,
    /// Recoverable warnings.
    Warn = 3,
    /// Operational errors.
    Error = 4,
    /// Fatal / critical errors.
    Critical = 5,
    /// Logging disabled.
    Off = 6,
}

impl Level {
    /// Parses a level name (case-insensitive).
    #[must_use]
    pub fn parse(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "trace" | "trc" => Some(Self::Trace),
            "debug" | "dbg" => Some(Self::Debug),
            "info" | "inf" => Some(Self::Info),
            "warn" | "wrn" => Some(Self::Warn),
            "error" | "err" => Some(Self::Error),
            "critical" | "crt" => Some(Self::Critical),
            "off" => Some(Self::Off),
            _ => None,
        }
    }

    /// Returns the 3-character level code emitted in log lines.
    #[must_use]
    pub const fn short_tag(self) -> &'static str {
        match self {
            Self::Trace => "TRC",
            Self::Debug => "DBG",
            Self::Info => "INF",
            Self::Warn => "WRN",
            Self::Error => "ERR",
            Self::Critical => "CRT",
            Self::Off => "OFF",
        }
    }
}

impl fmt::Display for Level {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.short_tag())
    }
}

struct SinkState {
    write_stdout: bool,
    rotator: Option<Rotator>,
}

/// Shared multi-subsystem logger with optional 10 MiB / 3-file gzip rotation.
pub struct Logger {
    levels: [AtomicU8; 3],
    sink: Mutex<SinkState>,
}

impl Default for Logger {
    fn default() -> Self {
        Self::new(true)
    }
}

impl Logger {
    /// Creates a new logger at default `info` level for all subsystems.
    #[must_use]
    pub fn new(write_stdout: bool) -> Self {
        Self {
            levels: [
                AtomicU8::new(Level::Info as u8),
                AtomicU8::new(Level::Info as u8),
                AtomicU8::new(Level::Info as u8),
            ],
            sink: Mutex::new(SinkState {
                write_stdout,
                rotator: None,
            }),
        }
    }

    /// Creates a quiet logger suitable for tests.
    #[must_use]
    pub fn silent() -> Arc<Self> {
        let l = Self::new(false);
        for slot in &l.levels {
            slot.store(Level::Off as u8, Ordering::Relaxed);
        }
        Arc::new(l)
    }

    /// Validates and applies a `--debuglevel` specification (`<level>` or
    /// `<SUBSYS>=<level>,<SUBSYS>=<level>`).
    ///
    /// # Errors
    ///
    /// Returns an error if any subsystem or level name is unrecognized.
    pub fn apply_debug_level(&self, spec: &str) -> Result<(), String> {
        let trimmed = spec.trim();
        if trimmed.is_empty() {
            return Ok(());
        }
        if !trimmed.contains('=') && !trimmed.contains(',') {
            let level =
                Level::parse(trimmed).ok_or_else(|| format!("invalid log level '{trimmed}'"))?;
            for slot in &self.levels {
                slot.store(level as u8, Ordering::Relaxed);
            }
            return Ok(());
        }

        for part in trimmed.split(',') {
            let part = part.trim();
            if part.is_empty() {
                continue;
            }
            let Some((sub_str, lvl_str)) = part.split_once('=') else {
                return Err(format!(
                    "invalid subsystem log specification '{part}' (expected SUBSYS=level)"
                ));
            };
            let sub = Subsystem::parse(sub_str)
                .ok_or_else(|| format!("unknown logging subsystem '{sub_str}'"))?;
            let level = Level::parse(lvl_str)
                .ok_or_else(|| format!("invalid log level '{lvl_str}' for '{sub_str}'"))?;
            self.levels[sub as usize].store(level as u8, Ordering::Relaxed);
        }
        Ok(())
    }

    /// Initializes the 10 MiB / 3-file gzip rotating log file at `log_file`.
    ///
    /// # Errors
    ///
    /// Returns an I/O error if the log directory or file cannot be opened.
    pub fn init_rotator(&self, log_file: &Path) -> io::Result<()> {
        let rot = Rotator::new(log_file, 10 * 1024, 3)?;
        let mut sink = self.sink.lock().unwrap_or_else(PoisonError::into_inner);
        sink.rotator = Some(rot);
        Ok(())
    }

    /// Flushes and closes the rotating log file, waiting for pending gzip work.
    pub fn close_rotator(&self) {
        let mut rot = {
            let mut sink = self.sink.lock().unwrap_or_else(PoisonError::into_inner);
            sink.rotator.take()
        };
        if let Some(ref mut r) = rot {
            let _ = r.close();
        }
    }

    /// Returns `true` if `level` meets or exceeds `sub`'s configured threshold.
    #[must_use]
    pub fn is_enabled(&self, sub: Subsystem, level: Level) -> bool {
        let min_lvl = self.levels[sub as usize].load(Ordering::Relaxed);
        (level as u8) >= min_lvl
    }

    /// Emits a formatted log line if `level` meets or exceeds `sub`'s threshold.
    pub fn log(&self, sub: Subsystem, level: Level, msg: &str) {
        if !self.is_enabled(sub, level) {
            return;
        }
        let now_secs = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
            .unwrap_or(0);
        let ts = format_unix_date_utc(now_secs);
        let line = format!("{ts} [{}] {}: {msg}\n", level.short_tag(), sub.tag());

        let mut sink = self.sink.lock().unwrap_or_else(PoisonError::into_inner);
        if sink.write_stdout {
            let mut out = io::stdout();
            let _ = out.write_all(line.as_bytes());
        }
        if let Some(ref mut rot) = sink.rotator {
            let _ = rot.write_log(line.as_bytes());
        }
    }

    /// Logs at `INFO` level for `sub`.
    pub fn info(&self, sub: Subsystem, msg: &str) {
        self.log(sub, Level::Info, msg);
    }

    /// Logs at `DEBUG` level for `sub`.
    pub fn debug(&self, sub: Subsystem, msg: &str) {
        self.log(sub, Level::Debug, msg);
    }

    /// Logs at `WARN` level for `sub`.
    pub fn warn(&self, sub: Subsystem, msg: &str) {
        self.log(sub, Level::Warn, msg);
    }

    /// Logs at `ERROR` level for `sub`.
    pub fn error(&self, sub: Subsystem, msg: &str) {
        self.log(sub, Level::Error, msg);
    }
}

/// Validates a `--debuglevel` string without mutating any logger.
///
/// # Errors
///
/// Returns an error if the specification is invalid.
pub fn validate_debug_level(spec: &str) -> Result<(), String> {
    let tmp = Logger::new(false);
    tmp.apply_debug_level(spec)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn is_enabled_tracks_per_subsystem_thresholds() {
        let logger = Logger::new(false);
        assert!(!logger.is_enabled(Subsystem::Dcrt, Level::Debug));
        assert!(logger.is_enabled(Subsystem::Dcrt, Level::Info));
        logger.apply_debug_level("DCRT=debug").expect("apply");
        assert!(logger.is_enabled(Subsystem::Dcrt, Level::Debug));
        assert!(!logger.is_enabled(Subsystem::Fsbe, Level::Debug));
    }
}
