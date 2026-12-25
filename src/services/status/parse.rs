//! Pure cross-platform parsers and mappers for Service 7 (`status`).
#![allow(dead_code)]

use crate::protocol::{StatusPower, StatusThermal};

/// Maps Linux `/proc/pressure/memory` PSI `avg10` lines to pressure levels
/// (1 = normal, 2 = warn, 3 = critical).
pub fn parse_linux_psi_pressure(text: &str) -> Option<u8> {
    let mut some_avg10: Option<f64> = None;
    let mut full_avg10: Option<f64> = None;
    for line in text.lines() {
        let mut parts = line.split_whitespace();
        let kind = parts.next();
        let avg10 = parts
            .find_map(|tok| tok.strip_prefix("avg10="))
            .and_then(|v| v.parse::<f64>().ok())
            .filter(|v| v.is_finite() && *v >= 0.0);
        match (kind, avg10) {
            (Some("some"), Some(v)) => some_avg10 = Some(v),
            (Some("full"), Some(v)) => full_avg10 = Some(v),
            _ => {}
        }
    }
    if some_avg10.is_none() && full_avg10.is_none() {
        return None;
    }
    let some = some_avg10.unwrap_or(0.0);
    let full = full_avg10.unwrap_or(0.0);
    if full >= 5.0 || some >= 25.0 {
        Some(3)
    } else if full >= 0.5 || some >= 5.0 {
        Some(2)
    } else {
        Some(1)
    }
}

/// Parses a `systemd-logind` session file (`/run/systemd/sessions/<id>`) for
/// `expected_uid`, returning `LOCKED_HINT` when the session is an active user
/// session.
pub fn parse_systemd_session_locked(text: &str, expected_uid: u32) -> Option<bool> {
    let mut uid_ok = false;
    let mut active = false;
    let mut class_ok = false;
    let mut type_ok = true;
    let mut locked_hint: Option<bool> = None;
    for line in text.lines() {
        let Some((k, v)) = line.split_once('=') else {
            continue;
        };
        match k.trim() {
            "UID" => uid_ok = v.trim().parse::<u32>().ok() == Some(expected_uid),
            "CLASS" => class_ok = v.trim() == "user",
            "TYPE" => type_ok = matches!(v.trim(), "x11" | "wayland" | "mir"),
            "ACTIVE" if v.trim() == "1" => active = true,
            "STATE" if v.trim() == "active" => active = true,
            "LOCKED_HINT" => {
                locked_hint = match v.trim() {
                    "1" | "yes" | "true" => Some(true),
                    "0" | "no" | "false" => Some(false),
                    _ => None,
                };
            }
            _ => {}
        }
    }
    (uid_ok && class_ok && type_ok && active)
        .then_some(locked_hint)
        .flatten()
}

/// Converts a Linux thermal zone millidegree Celsius reading into
/// `StatusThermal` (tenths of °C plus 1..=4 severity state).
pub fn linux_thermal_from_millideg(millideg: i32) -> StatusThermal {
    if !(1..=150_000).contains(&millideg) {
        return StatusThermal::default();
    }
    let temp_x10 = (millideg / 100) as i16;
    let state = if temp_x10 >= 950 {
        4
    } else if temp_x10 >= 850 {
        3
    } else if temp_x10 >= 750 {
        2
    } else {
        1
    };
    StatusThermal {
        thermal_state: Some(state),
        cpu_temp_c_x10: Some(temp_x10),
    }
}

/// Formats `RtlGetVersion` major/minor/build numbers into a concise OS string.
pub fn format_windows_version(major: u32, minor: u32, build: u32) -> Option<String> {
    if major == 0 {
        return None;
    }
    if major == 10 && build >= 22_000 {
        Some(format!("Windows 11 (build {build})"))
    } else if major == 10 {
        Some(format!("Windows 10 (build {build})"))
    } else {
        Some(format!("Windows {major}.{minor} (build {build})"))
    }
}

/// Maps Win32 `MEMORYSTATUSEX.dwMemoryLoad` (0..=100) to pressure level 1..=3.
pub fn windows_mem_load_pressure(memory_load: u32) -> Option<u8> {
    if memory_load > 100 {
        return None;
    }
    if memory_load >= 92 {
        Some(3)
    } else if memory_load >= 80 {
        Some(2)
    } else {
        Some(1)
    }
}

/// Maps Win32 `SYSTEM_POWER_STATUS` fields into `StatusPower`.
pub fn parse_windows_power(ac_line: u8, battery_flag: u8, battery_pct: u8) -> StatusPower {
    let on_ac = match ac_line {
        0 => Some(false),
        1 => Some(true),
        _ => None,
    };
    let no_battery = battery_flag == 255 || (battery_flag & 128) != 0;
    let charging = (!no_battery).then_some((battery_flag & 8) != 0);
    let battery_pct = (!no_battery && battery_pct <= 100).then_some(battery_pct);
    StatusPower {
        on_ac,
        charging,
        battery_pct,
    }
}

/// Maps Win32 `MIB_IFROW.dwType` to Service 7 wire `ifaceType`.
pub fn windows_iftype_to_wire(if_type: u32) -> u8 {
    match if_type {
        6 => 1,
        71 => 2,
        53 | 131 => 4,
        _ => 0,
    }
}

/// Sanitizes a process name into a basename-only token without path separators
/// or whitespace, capped at 64 UTF-8 bytes.
pub fn clean_proc_basename(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.eq_ignore_ascii_case("System Idle Process")
        || trimmed.eq_ignore_ascii_case("[System Process]")
    {
        return None;
    }
    let base = trimmed.rsplit(['/', '\\']).next().unwrap_or(trimmed).trim();
    if base.is_empty() {
        return None;
    }
    let mut out = String::with_capacity(base.len().min(64));
    for ch in base.chars() {
        let mapped = if ch.is_whitespace() { '_' } else { ch };
        if out.len() + mapped.len_utf8() > 64 {
            break;
        }
        out.push(mapped);
    }
    (!out.is_empty()).then_some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn linux_psi_levels() {
        let normal = "some avg10=0.10 avg60=0.05 avg300=0.01 total=10\nfull avg10=0.00 avg60=0.00 avg300=0.00 total=0\n";
        assert_eq!(parse_linux_psi_pressure(normal), Some(1));
        let warn = "some avg10=6.20 avg60=2.00 avg300=1.00 total=50\nfull avg10=0.10 avg60=0.00 avg300=0.00 total=1\n";
        assert_eq!(parse_linux_psi_pressure(warn), Some(2));
        let crit = "some avg10=3.00 avg60=1.00 avg300=0.50 total=10\nfull avg10=5.50 avg60=2.00 avg300=1.00 total=99\n";
        assert_eq!(parse_linux_psi_pressure(crit), Some(3));
        assert_eq!(parse_linux_psi_pressure("invalid"), None);
    }

    #[test]
    fn systemd_session_parsing() {
        let locked = "UID=1000\nCLASS=user\nTYPE=wayland\nSTATE=active\nLOCKED_HINT=1\n";
        assert_eq!(parse_systemd_session_locked(locked, 1000), Some(true));
        assert_eq!(parse_systemd_session_locked(locked, 1001), None);
        let unlocked = "UID=1000\nCLASS=user\nACTIVE=1\nLOCKED_HINT=0\n";
        assert_eq!(parse_systemd_session_locked(unlocked, 1000), Some(false));
        let greeter = "UID=1000\nCLASS=greeter\nACTIVE=1\nLOCKED_HINT=1\n";
        assert_eq!(parse_systemd_session_locked(greeter, 1000), None);
        let missing_class = "UID=1000\nACTIVE=1\nLOCKED_HINT=0\n";
        assert_eq!(parse_systemd_session_locked(missing_class, 1000), None);
        let ssh_tty = "UID=1000\nCLASS=user\nTYPE=tty\nACTIVE=1\nLOCKED_HINT=0\n";
        assert_eq!(parse_systemd_session_locked(ssh_tty, 1000), None);
    }

    #[test]
    fn linux_thermal_mapping() {
        assert_eq!(
            linux_thermal_from_millideg(48_200),
            StatusThermal {
                thermal_state: Some(1),
                cpu_temp_c_x10: Some(482),
            }
        );
        assert_eq!(linux_thermal_from_millideg(79_000).thermal_state, Some(2));
        assert_eq!(linux_thermal_from_millideg(88_500).thermal_state, Some(3));
        assert_eq!(linux_thermal_from_millideg(96_000).thermal_state, Some(4));
        assert_eq!(linux_thermal_from_millideg(-1), StatusThermal::default());
    }

    #[test]
    fn windows_helpers() {
        assert_eq!(
            format_windows_version(10, 0, 26_100).as_deref(),
            Some("Windows 11 (build 26100)")
        );
        assert_eq!(
            format_windows_version(10, 0, 19_045).as_deref(),
            Some("Windows 10 (build 19045)")
        );
        assert_eq!(format_windows_version(0, 0, 0), None);
        assert_eq!(windows_mem_load_pressure(60), Some(1));
        assert_eq!(windows_mem_load_pressure(85), Some(2));
        assert_eq!(windows_mem_load_pressure(95), Some(3));
        assert_eq!(windows_mem_load_pressure(101), None);
        assert_eq!(
            parse_windows_power(1, 128, 255),
            StatusPower {
                on_ac: Some(true),
                charging: None,
                battery_pct: None,
            }
        );
        assert_eq!(
            parse_windows_power(1, 9, 82),
            StatusPower {
                on_ac: Some(true),
                charging: Some(true),
                battery_pct: Some(82),
            }
        );
        assert_eq!(windows_iftype_to_wire(6), 1);
        assert_eq!(windows_iftype_to_wire(71), 2);
        assert_eq!(windows_iftype_to_wire(131), 4);
        assert_eq!(windows_iftype_to_wire(24), 0);
    }

    #[test]
    fn proc_basename_sanitization() {
        assert_eq!(
            clean_proc_basename(r"C:\Windows\System32\svchost.exe").as_deref(),
            Some("svchost.exe")
        );
        assert_eq!(
            clean_proc_basename("/Applications/Google Chrome.app/Contents/MacOS/Google Chrome")
                .as_deref(),
            Some("Google_Chrome")
        );
        assert_eq!(clean_proc_basename("System Idle Process"), None);
        assert_eq!(clean_proc_basename("   "), None);
    }
}
