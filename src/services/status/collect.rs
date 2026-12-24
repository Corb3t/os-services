//! Unprivileged host telemetry collection for Service 7 (`status`).

use crate::protocol::{
    StatusCompute, StatusNetworkEntry, StatusPower, StatusProcEntry, StatusRecord,
    StatusStorageEntry, StatusSystem, StatusThermal, STATUS_GROUPS_DEFAULT, STATUS_GROUP_COMPUTE,
    STATUS_GROUP_NETWORK, STATUS_GROUP_POWER, STATUS_GROUP_STORAGE, STATUS_GROUP_SYSTEM,
    STATUS_GROUP_THERMAL, STATUS_GROUP_TOP_PROCS,
};
use std::time::{Duration, Instant};

/// Raw cumulative CPU ticks for computing utilization deltas.
#[derive(Clone, Copy, Debug)]
pub struct CpuSample {
    pub active: u64,
    pub total: u64,
    pub at: Instant,
}

#[derive(Default)]
pub struct CollectorState {
    pub last_cpu: Option<CpuSample>,
}

pub fn supported_groups() -> u32 {
    if cfg!(any(target_os = "macos", target_os = "linux")) {
        STATUS_GROUP_SYSTEM
            | STATUS_GROUP_COMPUTE
            | STATUS_GROUP_STORAGE
            | STATUS_GROUP_NETWORK
            | STATUS_GROUP_TOP_PROCS
    } else {
        STATUS_GROUP_SYSTEM
    }
}

/// Collects the requested metric groups. When `requested == 0`, collects all
/// advertised groups except `TOP_PROCS`.
pub fn collect(
    requested: u32,
    state: &mut CollectorState,
    time_limit: Duration,
) -> (Vec<StatusRecord>, u16, bool) {
    let deadline = Instant::now() + time_limit;
    let supported = supported_groups();
    let mask = if requested == 0 {
        supported & STATUS_GROUPS_DEFAULT
    } else {
        requested & supported
    };
    let mut records = Vec::new();
    let mut window_ms = 0_u16;
    let mut partial = requested != 0 && (requested & !supported) != 0;

    if (mask & STATUS_GROUP_SYSTEM) != 0 {
        records.push(StatusRecord::System(collect_system()));
    }
    if (mask & STATUS_GROUP_COMPUTE) != 0 {
        let (compute, win) = collect_compute(state, deadline);
        window_ms = win;
        records.push(StatusRecord::Compute(compute));
    }
    if (mask & STATUS_GROUP_STORAGE) != 0 {
        records.push(StatusRecord::Storage(collect_storage()));
    }
    if (mask & STATUS_GROUP_NETWORK) != 0 {
        records.push(StatusRecord::Network(collect_network()));
    }
    if (mask & STATUS_GROUP_POWER) != 0 {
        records.push(StatusRecord::Power(StatusPower::default()));
    }
    if (mask & STATUS_GROUP_THERMAL) != 0 {
        records.push(StatusRecord::Thermal(StatusThermal::default()));
    }
    if (mask & STATUS_GROUP_TOP_PROCS) != 0 {
        if Instant::now() < deadline {
            records.push(StatusRecord::TopProcs(collect_top_procs()));
        } else {
            partial = true;
        }
    }
    (records, window_ms, partial)
}

fn collect_system() -> StatusSystem {
    StatusSystem {
        uptime_sec: read_uptime_sec(),
        session_locked: None,
        sensitive_context: None,
        hostname: read_hostname(),
        os_version: read_os_version(),
    }
}

fn collect_compute(state: &mut CollectorState, deadline: Instant) -> (StatusCompute, u16) {
    let (cpu_x10, window_ms) = sample_cpu_pct(state, deadline);
    let compute = StatusCompute {
        cpu_x10,
        load1m_x100: read_load1m_x100(),
        mem_bytes: read_mem_bytes(),
        mem_pressure: None,
        gpu_x10: None,
    };
    (compute, window_ms)
}

fn sample_cpu_pct(state: &mut CollectorState, deadline: Instant) -> (Option<u16>, u16) {
    let Some(first) = read_cpu_sample() else {
        return (None, 0);
    };
    if let Some(prev) = state.last_cpu {
        let elapsed = first.at.saturating_duration_since(prev.at);
        if elapsed >= Duration::from_millis(50) && elapsed <= Duration::from_secs(60) {
            state.last_cpu = Some(first);
            return compute_cpu_delta(prev, first, elapsed);
        }
    }
    // Cold pull: take a short 100 ms delta if time_limit allows.
    let wait = Duration::from_millis(100);
    if Instant::now() + wait < deadline {
        std::thread::sleep(wait);
        if let Some(second) = read_cpu_sample() {
            let elapsed = second.at.saturating_duration_since(first.at);
            state.last_cpu = Some(second);
            return compute_cpu_delta(first, second, elapsed);
        }
    }
    state.last_cpu = Some(first);
    (None, 0)
}

fn compute_cpu_delta(prev: CpuSample, cur: CpuSample, elapsed: Duration) -> (Option<u16>, u16) {
    let dt = cur.total.saturating_sub(prev.total);
    let da = cur.active.saturating_sub(prev.active);
    let win = u16::try_from(elapsed.as_millis()).unwrap_or(u16::MAX);
    if dt == 0 {
        return (None, 0);
    }
    let pct_x10 = ((da.saturating_mul(1000)) / dt).min(1000) as u16;
    (Some(pct_x10), win)
}

#[cfg(unix)]
fn read_hostname() -> Option<String> {
    let mut buf = [0_u8; 256];
    let rc = unsafe { libc::gethostname(buf.as_mut_ptr().cast(), buf.len()) };
    if rc != 0 {
        return None;
    }
    let end = buf.iter().position(|&b| b == 0).unwrap_or(buf.len());
    let name = std::str::from_utf8(&buf[..end]).ok()?.trim();
    (!name.is_empty()).then(|| name.to_owned())
}

#[cfg(not(unix))]
fn read_hostname() -> Option<String> {
    std::env::var("COMPUTERNAME").ok().filter(|s| !s.is_empty())
}

#[cfg(target_os = "macos")]
fn read_os_version() -> Option<String> {
    let ver = sysctl_string("kern.osproductversion")?;
    Some(format!("macOS {ver}"))
}

#[cfg(target_os = "linux")]
fn read_os_version() -> Option<String> {
    let content = std::fs::read_to_string("/etc/os-release").ok()?;
    for line in content.lines() {
        if let Some(val) = line.strip_prefix("PRETTY_NAME=") {
            return Some(val.trim_matches('"').to_owned());
        }
    }
    None
}

#[cfg(not(any(target_os = "macos", target_os = "linux")))]
fn read_os_version() -> Option<String> {
    Some(std::env::consts::OS.to_owned())
}

#[cfg(target_os = "macos")]
fn read_uptime_sec() -> Option<u64> {
    let mut tv = libc::timeval {
        tv_sec: 0,
        tv_usec: 0,
    };
    let mut len = std::mem::size_of::<libc::timeval>();
    let name = std::ffi::CString::new("kern.boottime").ok()?;
    let rc = unsafe {
        libc::sysctlbyname(
            name.as_ptr(),
            (&mut tv as *mut libc::timeval).cast(),
            &mut len,
            std::ptr::null_mut(),
            0,
        )
    };
    if rc != 0 || tv.tv_sec <= 0 {
        return None;
    }
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .ok()?
        .as_secs();
    Some(now.saturating_sub(tv.tv_sec as u64))
}

#[cfg(target_os = "linux")]
fn read_uptime_sec() -> Option<u64> {
    let text = std::fs::read_to_string("/proc/uptime").ok()?;
    let secs: f64 = text.split_whitespace().next()?.parse().ok()?;
    (secs >= 0.0).then_some(secs as u64)
}

#[cfg(not(any(target_os = "macos", target_os = "linux")))]
fn read_uptime_sec() -> Option<u64> {
    None
}

#[cfg(unix)]
fn read_load1m_x100() -> Option<u32> {
    let mut load = [0.0_f64; 1];
    let rc = unsafe { libc::getloadavg(load.as_mut_ptr(), 1) };
    if rc < 1 || !load[0].is_finite() || load[0] < 0.0 {
        return None;
    }
    Some((load[0] * 100.0).round() as u32)
}

#[cfg(not(unix))]
fn read_load1m_x100() -> Option<u32> {
    None
}

#[cfg(target_os = "macos")]
fn read_cpu_sample() -> Option<CpuSample> {
    #[repr(C)]
    struct HostCpuLoadInfo {
        cpu_ticks: [u32; 4],
    }
    extern "C" {
        fn mach_host_self() -> u32;
        fn host_statistics(
            host_priv: u32,
            flavor: i32,
            host_info_out: *mut i32,
            host_info_out_cnt: *mut u32,
        ) -> i32;
    }
    const HOST_CPU_LOAD_INFO: i32 = 3;
    let mut info = HostCpuLoadInfo { cpu_ticks: [0; 4] };
    let mut count = 4_u32;
    let kr = unsafe {
        host_statistics(
            mach_host_self(),
            HOST_CPU_LOAD_INFO,
            (&mut info as *mut HostCpuLoadInfo).cast(),
            &mut count,
        )
    };
    if kr != 0 {
        return None;
    }
    let user = u64::from(info.cpu_ticks[0]);
    let sys = u64::from(info.cpu_ticks[1]);
    let idle = u64::from(info.cpu_ticks[2]);
    let nice = u64::from(info.cpu_ticks[3]);
    let active = user + sys + nice;
    Some(CpuSample {
        active,
        total: active + idle,
        at: Instant::now(),
    })
}

#[cfg(target_os = "linux")]
fn read_cpu_sample() -> Option<CpuSample> {
    let text = std::fs::read_to_string("/proc/stat").ok()?;
    let line = text.lines().next()?;
    let nums: Vec<u64> = line
        .split_whitespace()
        .skip(1)
        .filter_map(|s| s.parse().ok())
        .collect();
    if nums.len() < 4 {
        return None;
    }
    let idle = nums[3] + nums.get(4).copied().unwrap_or(0);
    let total: u64 = nums.iter().sum();
    Some(CpuSample {
        active: total.saturating_sub(idle),
        total,
        at: Instant::now(),
    })
}

#[cfg(not(any(target_os = "macos", target_os = "linux")))]
fn read_cpu_sample() -> Option<CpuSample> {
    None
}

#[cfg(target_os = "macos")]
fn read_mem_bytes() -> Option<(u64, u64)> {
    let total = sysctl_u64("hw.memsize")?;
    let page_size = unsafe { libc::sysconf(libc::_SC_PAGESIZE) } as u64;
    let (active, wired, compressed) = read_macos_vm_pages()?;
    let used = (active + wired + compressed).saturating_mul(page_size);
    Some((used.min(total), total))
}

#[cfg(target_os = "macos")]
fn read_macos_vm_pages() -> Option<(u64, u64, u64)> {
    #[repr(C)]
    #[derive(Default)]
    struct VmStatistics64 {
        free_count: u32,
        active_count: u32,
        inactive_count: u32,
        wire_count: u32,
        zero_fill_count: u64,
        reactivations: u64,
        pageins: u64,
        pageouts: u64,
        faults: u64,
        cow_faults: u64,
        lookups: u64,
        hits: u64,
        purges: u64,
        purgeable_count: u32,
        speculative_count: u32,
        decompressions: u64,
        compressions: u64,
        swapins: u64,
        swapouts: u64,
        compressor_page_count: u32,
        throttled_count: u32,
        external_page_count: u32,
        internal_page_count: u32,
        total_uncompressed_pages_in_compressor: u64,
    }
    extern "C" {
        fn mach_host_self() -> u32;
        fn host_statistics64(
            host_priv: u32,
            flavor: i32,
            host_info_out: *mut i32,
            host_info_out_cnt: *mut u32,
        ) -> i32;
    }
    const HOST_VM_INFO64: i32 = 4;
    let mut info = VmStatistics64::default();
    let mut count = (std::mem::size_of::<VmStatistics64>() / 4) as u32;
    let kr = unsafe {
        host_statistics64(
            mach_host_self(),
            HOST_VM_INFO64,
            (&mut info as *mut VmStatistics64).cast(),
            &mut count,
        )
    };
    if kr != 0 {
        return None;
    }
    Some((
        u64::from(info.active_count),
        u64::from(info.wire_count),
        u64::from(info.compressor_page_count),
    ))
}

#[cfg(target_os = "linux")]
fn read_mem_bytes() -> Option<(u64, u64)> {
    let text = std::fs::read_to_string("/proc/meminfo").ok()?;
    let mut total = None;
    let mut avail = None;
    for line in text.lines() {
        if let Some(rest) = line.strip_prefix("MemTotal:") {
            total = parse_kib_bytes(rest);
        } else if let Some(rest) = line.strip_prefix("MemAvailable:") {
            avail = parse_kib_bytes(rest);
        }
    }
    let total = total?;
    let used = total.saturating_sub(avail?);
    Some((used, total))
}

#[cfg(target_os = "linux")]
fn parse_kib_bytes(rest: &str) -> Option<u64> {
    let kib: u64 = rest.split_whitespace().next()?.parse().ok()?;
    Some(kib.saturating_mul(1024))
}

#[cfg(not(any(target_os = "macos", target_os = "linux")))]
fn read_mem_bytes() -> Option<(u64, u64)> {
    None
}

#[cfg(unix)]
fn collect_storage() -> Vec<StatusStorageEntry> {
    let mut entries = Vec::new();
    if let Some(root) = statvfs_entry("/") {
        entries.push(root);
    }
    entries
}

#[cfg(unix)]
fn statvfs_entry(path: &str) -> Option<StatusStorageEntry> {
    let cpath = std::ffi::CString::new(path).ok()?;
    let mut st: libc::statvfs = unsafe { std::mem::zeroed() };
    if unsafe { libc::statvfs(cpath.as_ptr(), &mut st) } != 0 {
        return None;
    }
    #[allow(clippy::unnecessary_cast)]
    let block = st.f_frsize as u64;
    #[allow(clippy::unnecessary_cast)]
    let total = (st.f_blocks as u64).saturating_mul(block);
    #[allow(clippy::unnecessary_cast)]
    let avail = (st.f_bavail as u64).saturating_mul(block);
    Some(StatusStorageEntry {
        used_bytes: total.saturating_sub(avail),
        total_bytes: total,
        mount: path.to_owned(),
    })
}

#[cfg(not(unix))]
fn collect_storage() -> Vec<StatusStorageEntry> {
    Vec::new()
}

#[cfg(unix)]
fn collect_network() -> Vec<StatusNetworkEntry> {
    let mut head: *mut libc::ifaddrs = std::ptr::null_mut();
    if unsafe { libc::getifaddrs(&mut head) } != 0 || head.is_null() {
        return Vec::new();
    }
    let mut entries = Vec::new();
    let mut cur = head;
    while !cur.is_null() && entries.len() < 3 {
        let ifa = unsafe { &*cur };
        if let Some(entry) = parse_ifaddr(ifa) {
            if !entries
                .iter()
                .any(|e: &StatusNetworkEntry| e.ip == entry.ip)
            {
                entries.push(entry);
            }
        }
        cur = ifa.ifa_next;
    }
    unsafe { libc::freeifaddrs(head) };
    entries
}

#[cfg(unix)]
fn parse_ifaddr(ifa: &libc::ifaddrs) -> Option<StatusNetworkEntry> {
    let flags = ifa.ifa_flags as i32;
    if (flags & libc::IFF_UP) == 0 || (flags & libc::IFF_LOOPBACK) != 0 || ifa.ifa_addr.is_null() {
        return None;
    }
    let sa = unsafe { &*ifa.ifa_addr };
    let ip = match i32::from(sa.sa_family) {
        libc::AF_INET => {
            let sin = unsafe { &*(ifa.ifa_addr.cast::<libc::sockaddr_in>()) };
            std::net::Ipv4Addr::from(u32::from_be(sin.sin_addr.s_addr)).to_string()
        }
        _ => return None,
    };
    let name = unsafe { std::ffi::CStr::from_ptr(ifa.ifa_name) }
        .to_str()
        .unwrap_or("");
    let iface_type =
        if name.starts_with("utun") || name.starts_with("tun") || name.starts_with("wg") {
            4
        } else if name.starts_with("en") || name.starts_with("eth") {
            1
        } else if name.starts_with("wl") {
            2
        } else {
            0
        };
    Some(StatusNetworkEntry {
        iface_type,
        link_up: (flags & libc::IFF_RUNNING) != 0,
        default_route: false,
        rates_bps: None,
        ip: Some(ip),
    })
}

#[cfg(not(unix))]
fn collect_network() -> Vec<StatusNetworkEntry> {
    Vec::new()
}

#[cfg(unix)]
fn collect_top_procs() -> Vec<StatusProcEntry> {
    let output = match std::process::Command::new("ps")
        .args(["-axo", "%cpu=,rss=,comm="])
        .output()
    {
        Ok(out) if out.status.success() => out,
        _ => return Vec::new(),
    };
    let mut procs: Vec<StatusProcEntry> = String::from_utf8_lossy(&output.stdout)
        .lines()
        .filter_map(parse_ps_line)
        .collect();
    procs.sort_by(|a, b| {
        b.cpu_x10
            .cmp(&a.cpu_x10)
            .then(b.mem_bytes.cmp(&a.mem_bytes))
    });
    procs.truncate(3);
    procs
}

#[cfg(unix)]
fn parse_ps_line(line: &str) -> Option<StatusProcEntry> {
    let mut parts = line.split_whitespace();
    let cpu: f32 = parts.next()?.parse().ok()?;
    let rss_kib: u64 = parts.next()?.parse().ok()?;
    let comm = parts.next()?;
    let name = std::path::Path::new(comm)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or(comm);
    Some(StatusProcEntry {
        cpu_x10: (cpu.clamp(0.0, 100.0) * 10.0).round() as u16,
        mem_bytes: rss_kib.saturating_mul(1024),
        name: name.to_owned(),
    })
}

#[cfg(not(unix))]
fn collect_top_procs() -> Vec<StatusProcEntry> {
    Vec::new()
}

#[cfg(target_os = "macos")]
fn sysctl_string(key: &str) -> Option<String> {
    let cname = std::ffi::CString::new(key).ok()?;
    let mut len = 0_usize;
    if unsafe {
        libc::sysctlbyname(
            cname.as_ptr(),
            std::ptr::null_mut(),
            &mut len,
            std::ptr::null_mut(),
            0,
        )
    } != 0
        || len == 0
    {
        return None;
    }
    let mut buf = vec![0_u8; len];
    if unsafe {
        libc::sysctlbyname(
            cname.as_ptr(),
            buf.as_mut_ptr().cast(),
            &mut len,
            std::ptr::null_mut(),
            0,
        )
    } != 0
    {
        return None;
    }
    let end = buf.iter().position(|&b| b == 0).unwrap_or(buf.len());
    std::str::from_utf8(&buf[..end]).ok().map(str::to_owned)
}

#[cfg(target_os = "macos")]
fn sysctl_u64(key: &str) -> Option<u64> {
    let cname = std::ffi::CString::new(key).ok()?;
    let mut val = 0_u64;
    let mut len = std::mem::size_of::<u64>();
    let rc = unsafe {
        libc::sysctlbyname(
            cname.as_ptr(),
            (&mut val as *mut u64).cast(),
            &mut len,
            std::ptr::null_mut(),
            0,
        )
    };
    (rc == 0).then_some(val)
}
