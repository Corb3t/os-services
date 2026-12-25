//! Platform-specific unprivileged sensors for Service 7 (`status`).

#[cfg(target_os = "macos")]
use crate::protocol::StatusStorageEntry;
use crate::protocol::{StatusPower, StatusThermal};

#[cfg(target_os = "macos")]
extern "C" {
    fn macos_status_session(locked_out: *mut i32, sensitive_out: *mut i32);
    fn macos_status_thermal_state() -> i32;
    fn macos_status_power(on_ac_out: *mut i32, charging_out: *mut i32, battery_pct_out: *mut i32);
    fn macos_status_default_iface(buf: *mut libc::c_char, cap: usize) -> i32;
    fn macos_status_net_counters(
        ifname: *const libc::c_char,
        rx_bytes: *mut u64,
        tx_bytes: *mut u64,
    ) -> i32;
    fn macos_status_local_volumes(
        mounts_out: *mut [libc::c_char; 256],
        used_out: *mut u64,
        total_out: *mut u64,
        max_entries: i32,
    ) -> i32;
}

#[cfg(target_os = "macos")]
pub fn macos_storage() -> Vec<StatusStorageEntry> {
    let mut mounts = [[0_i8; 256]; 4];
    let mut used = [0_u64; 4];
    let mut total = [0_u64; 4];
    let n = unsafe {
        macos_status_local_volumes(
            mounts.as_mut_ptr(),
            used.as_mut_ptr(),
            total.as_mut_ptr(),
            4,
        )
    };
    let mut out = Vec::new();
    for i in 0..usize::try_from(n).unwrap_or(0).min(4) {
        let end = mounts[i].iter().position(|&b| b == 0).unwrap_or(256);
        let bytes: Vec<u8> = mounts[i][..end].iter().map(|&b| b as u8).collect();
        if let Ok(mount) = String::from_utf8(bytes) {
            if !mount.is_empty() && total[i] > 0 {
                out.push(StatusStorageEntry {
                    used_bytes: used[i],
                    total_bytes: total[i],
                    mount,
                });
            }
        }
    }
    out
}

#[cfg(target_os = "macos")]
pub fn session_flags() -> (Option<bool>, Option<bool>) {
    let (mut locked, mut sensitive) = (-1_i32, -1_i32);
    unsafe { macos_status_session(&mut locked, &mut sensitive) };
    let to_opt = |v: i32| (v >= 0).then_some(v != 0);
    (to_opt(locked), to_opt(sensitive))
}

#[cfg(target_os = "linux")]
pub fn session_flags() -> (Option<bool>, Option<bool>) {
    let uid = unsafe { libc::geteuid() };
    let mut any_unlocked = false;
    if let Ok(entries) = std::fs::read_dir("/run/systemd/sessions") {
        for entry in entries.flatten() {
            if let Ok(text) = std::fs::read_to_string(entry.path()) {
                match super::parse::parse_systemd_session_locked(&text, uid) {
                    Some(true) => return (Some(true), Some(true)),
                    Some(false) => any_unlocked = true,
                    None => {}
                }
            }
        }
    }
    if any_unlocked {
        return (Some(false), None);
    }
    let locked = std::env::var("XDG_SESSION_ID")
        .ok()
        .filter(|id| !id.is_empty())
        .and_then(|id| {
            let out = std::process::Command::new("loginctl")
                .args(["show-session", &id, "-p", "LockedHint", "--value"])
                .output()
                .ok()?;
            if !out.status.success() {
                return None;
            }
            match String::from_utf8_lossy(&out.stdout).trim() {
                "yes" => Some(true),
                "no" => Some(false),
                _ => None,
            }
        });
    let sensitive = (locked == Some(true)).then_some(true);
    (locked, sensitive)
}

#[cfg(windows)]
pub fn session_flags() -> (Option<bool>, Option<bool>) {
    super::windows::session_flags()
}

#[cfg(not(any(target_os = "macos", target_os = "linux", windows)))]
pub fn session_flags() -> (Option<bool>, Option<bool>) {
    (None, None)
}

#[cfg(target_os = "macos")]
pub fn mem_pressure() -> Option<u8> {
    let cname = std::ffi::CString::new("kern.memorystatus_vm_pressure_level").ok()?;
    let mut val = 0_i32;
    let mut len = std::mem::size_of::<i32>();
    let rc = unsafe {
        libc::sysctlbyname(
            cname.as_ptr(),
            (&mut val as *mut i32).cast(),
            &mut len,
            std::ptr::null_mut(),
            0,
        )
    };
    if rc != 0 {
        return None;
    }
    match val {
        1 => Some(1),
        2 => Some(2),
        4 => Some(3),
        _ => None,
    }
}

#[cfg(target_os = "linux")]
pub fn mem_pressure() -> Option<u8> {
    let text = std::fs::read_to_string("/proc/pressure/memory").ok()?;
    super::parse::parse_linux_psi_pressure(&text)
}

#[cfg(windows)]
pub fn mem_pressure() -> Option<u8> {
    super::windows::mem_pressure()
}

#[cfg(not(any(target_os = "macos", target_os = "linux", windows)))]
pub fn mem_pressure() -> Option<u8> {
    None
}

#[cfg(target_os = "macos")]
pub fn power() -> StatusPower {
    let (mut on_ac, mut charging, mut pct) = (-1_i32, -1_i32, -1_i32);
    unsafe { macos_status_power(&mut on_ac, &mut charging, &mut pct) };
    StatusPower {
        on_ac: (on_ac >= 0).then_some(on_ac != 0),
        charging: (charging >= 0).then_some(charging != 0),
        battery_pct: u8::try_from(pct).ok().filter(|&v| v <= 100),
    }
}

#[cfg(target_os = "linux")]
pub fn power() -> StatusPower {
    let Ok(entries) = std::fs::read_dir("/sys/class/power_supply") else {
        return StatusPower::default();
    };
    let mut out = StatusPower::default();
    for entry in entries.flatten() {
        let p = entry.path();
        let kind = std::fs::read_to_string(p.join("type")).unwrap_or_default();
        match kind.trim() {
            "Mains" => {
                if let Ok(v) = std::fs::read_to_string(p.join("online")) {
                    let online = v.trim() == "1";
                    out.on_ac = Some(out.on_ac.unwrap_or(false) || online);
                }
            }
            "Battery" => {
                let scope = std::fs::read_to_string(p.join("scope")).unwrap_or_default();
                if scope.trim().eq_ignore_ascii_case("Device") {
                    continue;
                }
                if let Ok(v) = std::fs::read_to_string(p.join("capacity")) {
                    out.battery_pct = v.trim().parse::<u8>().ok().filter(|&n| n <= 100);
                }
                if let Ok(v) = std::fs::read_to_string(p.join("status")) {
                    out.charging = Some(v.trim() == "Charging");
                }
            }
            _ => {}
        }
    }
    out
}

#[cfg(windows)]
pub fn power() -> StatusPower {
    super::windows::power()
}

#[cfg(not(any(target_os = "macos", target_os = "linux", windows)))]
pub fn power() -> StatusPower {
    StatusPower::default()
}

#[cfg(target_os = "macos")]
pub fn thermal() -> StatusThermal {
    let state = unsafe { macos_status_thermal_state() };
    StatusThermal {
        thermal_state: u8::try_from(state).ok().filter(|&v| v > 0),
        cpu_temp_c_x10: None,
    }
}

#[cfg(target_os = "linux")]
pub fn thermal() -> StatusThermal {
    let Some(millideg) = std::fs::read_to_string("/sys/class/thermal/thermal_zone0/temp")
        .ok()
        .and_then(|s| s.trim().parse::<i32>().ok())
    else {
        return StatusThermal::default();
    };
    super::parse::linux_thermal_from_millideg(millideg)
}

#[cfg(not(any(target_os = "macos", target_os = "linux")))]
pub fn thermal() -> StatusThermal {
    StatusThermal::default()
}

#[cfg(target_os = "macos")]
pub fn default_iface() -> Option<String> {
    let mut buf = [0_u8; 64];
    let ok = unsafe { macos_status_default_iface(buf.as_mut_ptr().cast(), buf.len()) };
    if ok == 0 {
        return None;
    }
    let end = buf.iter().position(|&b| b == 0).unwrap_or(buf.len());
    let name = std::str::from_utf8(&buf[..end]).ok()?.trim();
    (!name.is_empty()).then(|| name.to_owned())
}

#[cfg(target_os = "linux")]
pub fn default_iface() -> Option<String> {
    let text = std::fs::read_to_string("/proc/net/route").ok()?;
    let mut best: Option<(u32, String)> = None;
    for line in text.lines().skip(1) {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() < 7 || cols[1] != "00000000" {
            continue;
        }
        let flags = u32::from_str_radix(cols[3], 16).unwrap_or(0);
        if (flags & 0x1) == 0 {
            continue;
        }
        let metric = cols[6].parse::<u32>().unwrap_or(u32::MAX);
        if best.as_ref().is_none_or(|(m, _)| metric < *m) {
            best = Some((metric, cols[0].to_owned()));
        }
    }
    best.map(|(_, iface)| iface)
}

#[cfg(not(any(target_os = "macos", target_os = "linux")))]
pub fn default_iface() -> Option<String> {
    None
}

#[cfg(target_os = "macos")]
pub fn iface_bytes(ifname: &str) -> Option<(u64, u64)> {
    let cname = std::ffi::CString::new(ifname).ok()?;
    let (mut rx, mut tx) = (0_u64, 0_u64);
    let ok = unsafe { macos_status_net_counters(cname.as_ptr(), &mut rx, &mut tx) };
    (ok != 0).then_some((rx, tx))
}

#[cfg(target_os = "linux")]
pub fn iface_bytes(ifname: &str) -> Option<(u64, u64)> {
    let text = std::fs::read_to_string("/proc/net/dev").ok()?;
    for line in text.lines().skip(2) {
        let Some((name, rest)) = line.split_once(':') else {
            continue;
        };
        if name.trim() != ifname {
            continue;
        }
        let cols: Vec<&str> = rest.split_whitespace().collect();
        let rx = cols.first()?.parse::<u64>().ok()?;
        let tx = cols.get(8)?.parse::<u64>().ok()?;
        return Some((rx, tx));
    }
    None
}

#[cfg(windows)]
pub fn iface_bytes(ifname: &str) -> Option<(u64, u64)> {
    super::windows::iface_bytes(ifname)
}

#[cfg(not(any(target_os = "macos", target_os = "linux", windows)))]
pub fn iface_bytes(_ifname: &str) -> Option<(u64, u64)> {
    None
}
