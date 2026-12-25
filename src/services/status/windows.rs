//! Unprivileged Win32 sensors for Service 7 (`status`).

use super::{collect::CpuSample, parse};
use crate::protocol::{StatusNetworkEntry, StatusPower, StatusProcEntry, StatusStorageEntry};
use std::{
    collections::HashMap,
    ffi::c_void,
    mem::size_of,
    net::Ipv4Addr,
    ptr,
    time::{Duration, Instant},
};

const DRIVE_FIXED: u32 = 3;
const DESKTOP_READOBJECTS: u32 = 0x0001;
const UOI_NAME: i32 = 2;
const TH32CS_SNAPPROCESS: u32 = 0x0000_0002;
const PROCESS_QUERY_LIMITED_INFORMATION: u32 = 0x1000;
const INVALID_HANDLE: *mut c_void = -1_isize as *mut c_void;

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct FileTime {
    low: u32,
    high: u32,
}

impl FileTime {
    fn as_u64(self) -> u64 {
        (u64::from(self.high) << 32) | u64::from(self.low)
    }
}

#[repr(C)]
struct OsVersionInfoW {
    os_version_info_size: u32,
    major_version: u32,
    minor_version: u32,
    build_number: u32,
    platform_id: u32,
    csd_version: [u16; 128],
}

#[repr(C)]
struct MemoryStatusEx {
    length: u32,
    memory_load: u32,
    total_phys: u64,
    avail_phys: u64,
    total_page_file: u64,
    avail_page_file: u64,
    total_virtual: u64,
    avail_virtual: u64,
    avail_extended_virtual: u64,
}

#[repr(C)]
#[derive(Default)]
struct SystemPowerStatus {
    ac_line_status: u8,
    battery_flag: u8,
    battery_life_percent: u8,
    system_status_flag: u8,
    battery_life_time: u32,
    battery_full_life_time: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct MibIpAddrRow {
    dw_addr: u32,
    dw_index: u32,
    dw_mask: u32,
    dw_bcast_addr: u32,
    dw_reasm_size: u32,
    unused1: u16,
    w_type: u16,
}

#[repr(C)]
struct MibIfRow {
    wsz_name: [u16; 256],
    dw_index: u32,
    dw_type: u32,
    dw_mtu: u32,
    dw_speed: u32,
    dw_phys_addr_len: u32,
    b_phys_addr: [u8; 8],
    dw_admin_status: u32,
    dw_oper_status: u32,
    dw_last_change: u32,
    dw_in_octets: u32,
    dw_in_ucast_pkts: u32,
    dw_in_nucast_pkts: u32,
    dw_in_discards: u32,
    dw_in_errors: u32,
    dw_in_unknown_protos: u32,
    dw_out_octets: u32,
    dw_out_ucast_pkts: u32,
    dw_out_nucast_pkts: u32,
    dw_out_discards: u32,
    dw_out_errors: u32,
    dw_out_qlen: u32,
    dw_descr_len: u32,
    b_descr: [u8; 256],
}

#[repr(C)]
struct ProcessEntry32W {
    dw_size: u32,
    cnt_usage: u32,
    th32_process_id: u32,
    th32_default_heap_id: usize,
    th32_module_id: u32,
    cnt_threads: u32,
    th32_parent_process_id: u32,
    pc_pri_class_base: i32,
    dw_flags: u32,
    sz_exe_file: [u16; 260],
}

#[repr(C)]
#[derive(Default)]
struct ProcessMemoryCounters {
    cb: u32,
    page_fault_count: u32,
    peak_working_set_size: usize,
    working_set_size: usize,
    quota_peak_paged_pool_usage: usize,
    quota_paged_pool_usage: usize,
    quota_peak_non_paged_pool_usage: usize,
    quota_non_paged_pool_usage: usize,
    pagefile_usage: usize,
    peak_pagefile_usage: usize,
}

const _: [(); 64] = [(); size_of::<MemoryStatusEx>()];
const _: [(); 12] = [(); size_of::<SystemPowerStatus>()];
const _: [(); 24] = [(); size_of::<MibIpAddrRow>()];
const _: [(); 860] = [(); size_of::<MibIfRow>()];
#[cfg(target_pointer_width = "64")]
const _: [(); 568] = [(); size_of::<ProcessEntry32W>()];
#[cfg(target_pointer_width = "32")]
const _: [(); 556] = [(); size_of::<ProcessEntry32W>()];

#[link(name = "kernel32")]
extern "system" {
    fn GetTickCount64() -> u64;
    fn GetSystemTimes(idle: *mut FileTime, kernel: *mut FileTime, user: *mut FileTime) -> i32;
    fn GlobalMemoryStatusEx(buf: *mut MemoryStatusEx) -> i32;
    fn GetSystemPowerStatus(status: *mut SystemPowerStatus) -> i32;
    fn GetLogicalDrives() -> u32;
    fn GetDriveTypeW(root: *const u16) -> u32;
    fn GetDiskFreeSpaceExW(
        dir: *const u16,
        free_avail: *mut u64,
        total_bytes: *mut u64,
        total_free: *mut u64,
    ) -> i32;
    fn CreateToolhelp32Snapshot(flags: u32, pid: u32) -> *mut c_void;
    fn Process32FirstW(snap: *mut c_void, entry: *mut ProcessEntry32W) -> i32;
    fn Process32NextW(snap: *mut c_void, entry: *mut ProcessEntry32W) -> i32;
    fn OpenProcess(access: u32, inherit: i32, pid: u32) -> *mut c_void;
    fn GetProcessTimes(
        proc_handle: *mut c_void,
        creation: *mut FileTime,
        exit: *mut FileTime,
        kernel: *mut FileTime,
        user: *mut FileTime,
    ) -> i32;
    fn K32GetProcessMemoryInfo(
        proc_handle: *mut c_void,
        counters: *mut ProcessMemoryCounters,
        cb: u32,
    ) -> i32;
    fn CloseHandle(handle: *mut c_void) -> i32;
}

#[link(name = "ntdll")]
extern "system" {
    fn RtlGetVersion(info: *mut OsVersionInfoW) -> i32;
}

#[link(name = "user32")]
extern "system" {
    fn OpenInputDesktop(flags: u32, inherit: i32, access: u32) -> *mut c_void;
    fn GetUserObjectInformationW(
        obj: *mut c_void,
        index: i32,
        info: *mut c_void,
        len: u32,
        needed: *mut u32,
    ) -> i32;
    fn CloseDesktop(desk: *mut c_void) -> i32;
    fn GetForegroundWindow() -> *mut c_void;
    fn GetClassNameW(hwnd: *mut c_void, class_name: *mut u16, max_count: i32) -> i32;
}

#[link(name = "iphlpapi")]
extern "system" {
    fn GetBestInterface(dest_addr: u32, best_if_index: *mut u32) -> u32;
    fn GetIpAddrTable(table: *mut u8, size: *mut u32, order: i32) -> u32;
    fn GetIfEntry(row: *mut MibIfRow) -> u32;
}

pub fn uptime_sec() -> Option<u64> {
    Some(unsafe { GetTickCount64() } / 1000)
}

pub fn os_version() -> Option<String> {
    let mut info = OsVersionInfoW {
        os_version_info_size: size_of::<OsVersionInfoW>() as u32,
        major_version: 0,
        minor_version: 0,
        build_number: 0,
        platform_id: 0,
        csd_version: [0; 128],
    };
    if unsafe { RtlGetVersion(&mut info) } != 0 {
        return None;
    }
    parse::format_windows_version(info.major_version, info.minor_version, info.build_number)
}

pub fn cpu_sample() -> Option<CpuSample> {
    let (mut idle, mut kernel, mut user) = (
        FileTime::default(),
        FileTime::default(),
        FileTime::default(),
    );
    if unsafe { GetSystemTimes(&mut idle, &mut kernel, &mut user) } == 0 {
        return None;
    }
    let total = kernel.as_u64().saturating_add(user.as_u64());
    let active = total.saturating_sub(idle.as_u64());
    Some(CpuSample {
        active,
        total,
        at: Instant::now(),
    })
}

fn memory_status() -> Option<MemoryStatusEx> {
    let mut st = MemoryStatusEx {
        length: size_of::<MemoryStatusEx>() as u32,
        memory_load: 0,
        total_phys: 0,
        avail_phys: 0,
        total_page_file: 0,
        avail_page_file: 0,
        total_virtual: 0,
        avail_virtual: 0,
        avail_extended_virtual: 0,
    };
    (unsafe { GlobalMemoryStatusEx(&mut st) } != 0).then_some(st)
}

pub fn mem_bytes() -> Option<(u64, u64)> {
    let st = memory_status()?;
    Some((st.total_phys.saturating_sub(st.avail_phys), st.total_phys))
}

pub fn mem_pressure() -> Option<u8> {
    parse::windows_mem_load_pressure(memory_status()?.memory_load)
}

pub fn power() -> StatusPower {
    let mut st = SystemPowerStatus::default();
    if unsafe { GetSystemPowerStatus(&mut st) } == 0 {
        return StatusPower::default();
    }
    parse::parse_windows_power(st.ac_line_status, st.battery_flag, st.battery_life_percent)
}

pub fn storage() -> Vec<StatusStorageEntry> {
    let mask = unsafe { GetLogicalDrives() };
    let mut out = Vec::new();
    for bit in 0..26_u32 {
        if (mask & (1 << bit)) == 0 || out.len() >= 4 {
            continue;
        }
        let letter = (b'A' + bit as u8) as char;
        let root_w = [letter as u16, b':' as u16, b'\\' as u16, 0];
        if unsafe { GetDriveTypeW(root_w.as_ptr()) } != DRIVE_FIXED {
            continue;
        }
        let (mut avail, mut total, mut free) = (0_u64, 0_u64, 0_u64);
        if unsafe { GetDiskFreeSpaceExW(root_w.as_ptr(), &mut avail, &mut total, &mut free) } != 0
            && total > 0
        {
            out.push(StatusStorageEntry {
                used_bytes: total.saturating_sub(free),
                total_bytes: total,
                mount: format!("{letter}:\\"),
            });
        }
    }
    out
}

pub fn session_flags() -> (Option<bool>, Option<bool>) {
    let desk = unsafe { OpenInputDesktop(0, 0, DESKTOP_READOBJECTS) };
    if !desk.is_null() {
        let name = desktop_name(desk);
        unsafe { CloseDesktop(desk) };
        if name
            .as_deref()
            .is_some_and(|n| n.eq_ignore_ascii_case("Default"))
        {
            return (Some(false), Some(foreground_is_credential_prompt()));
        }
    }
    if process_exists("LogonUI.exe") {
        (Some(true), Some(true))
    } else if process_exists("consent.exe") {
        (Some(false), Some(true))
    } else {
        (None, None)
    }
}

fn desktop_name(desk: *mut c_void) -> Option<String> {
    let mut buf = [0_u16; 128];
    let mut needed = 0_u32;
    let ok = unsafe {
        GetUserObjectInformationW(
            desk,
            UOI_NAME,
            buf.as_mut_ptr().cast(),
            (buf.len() * 2) as u32,
            &mut needed,
        )
    };
    if ok == 0 {
        return None;
    }
    let end = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
    String::from_utf16(&buf[..end]).ok()
}

fn foreground_is_credential_prompt() -> bool {
    let hwnd = unsafe { GetForegroundWindow() };
    if hwnd.is_null() {
        return false;
    }
    let mut buf = [0_u16; 128];
    let len = unsafe { GetClassNameW(hwnd, buf.as_mut_ptr(), buf.len() as i32) };
    if len <= 0 {
        return false;
    }
    let class = String::from_utf16_lossy(&buf[..len as usize]);
    class.eq_ignore_ascii_case("Credential Dialog Xaml Host")
}

fn read_if_row(index: u32) -> Option<MibIfRow> {
    let mut row: MibIfRow = unsafe { std::mem::zeroed() };
    row.dw_index = index;
    (unsafe { GetIfEntry(&mut row) } == 0).then_some(row)
}

pub fn iface_bytes(ifname: &str) -> Option<(u64, u64)> {
    let idx: u32 = ifname.strip_prefix("if:")?.parse().ok()?;
    let row = read_if_row(idx)?;
    Some((u64::from(row.dw_in_octets), u64::from(row.dw_out_octets)))
}

const ERROR_INSUFFICIENT_BUFFER: u32 = 122;

fn read_ip_addr_table() -> Option<Vec<u32>> {
    let mut size = 0_u32;
    let first = unsafe { GetIpAddrTable(ptr::null_mut(), &mut size, 0) };
    if first != ERROR_INSUFFICIENT_BUFFER || size < 4 {
        return None;
    }
    for _ in 0..3 {
        let words = (size as usize).div_ceil(size_of::<u32>());
        let mut buf = vec![0_u32; words];
        let mut cap = (words * size_of::<u32>()) as u32;
        let rc = unsafe { GetIpAddrTable(buf.as_mut_ptr().cast::<u8>(), &mut cap, 0) };
        if rc == 0 {
            return Some(buf);
        }
        if rc != ERROR_INSUFFICIENT_BUFFER || cap < 4 {
            return None;
        }
        size = cap;
    }
    None
}

pub fn network_entries() -> (Vec<StatusNetworkEntry>, Option<String>) {
    let mut best_idx = 0_u32;
    let has_best = unsafe { GetBestInterface(0x0101_0101, &mut best_idx) } == 0;
    let Some(buf) = read_ip_addr_table() else {
        return (Vec::new(), None);
    };
    let byte_len = buf.len() * size_of::<u32>();
    let count = buf[0] as usize;
    let base = buf.as_ptr().cast::<u8>();
    let mut found: Vec<(u32, StatusNetworkEntry)> = Vec::new();
    for i in 0..count {
        let off = 4 + i * size_of::<MibIpAddrRow>();
        if off + size_of::<MibIpAddrRow>() > byte_len {
            break;
        }
        let row = unsafe { ptr::read_unaligned(base.add(off).cast::<MibIpAddrRow>()) };
        if let Some(entry) = build_net_entry(row, has_best.then_some(best_idx)) {
            if !found.iter().any(|(_, e)| e.ip == entry.ip) {
                found.push((row.dw_index, entry));
            }
        }
    }
    found.sort_by_key(|(_, e)| !e.default_route);
    found.truncate(3);
    let primary = found.first().map(|(idx, _)| format!("if:{idx}"));
    (found.into_iter().map(|(_, e)| e).collect(), primary)
}

fn build_net_entry(row: MibIpAddrRow, best_idx: Option<u32>) -> Option<StatusNetworkEntry> {
    let ip = Ipv4Addr::from(u32::from_be(row.dw_addr));
    if ip.is_unspecified() || ip.is_loopback() {
        return None;
    }
    let if_row = read_if_row(row.dw_index)?;
    if if_row.dw_type == 24 {
        return None;
    }
    Some(StatusNetworkEntry {
        iface_type: parse::windows_iftype_to_wire(if_row.dw_type),
        link_up: if_row.dw_oper_status >= 4,
        default_route: best_idx == Some(row.dw_index),
        rates_bps: None,
        ip: Some(ip.to_string()),
    })
}

fn enum_processes() -> Vec<(u32, String)> {
    let snap = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) };
    if snap.is_null() || snap == INVALID_HANDLE {
        return Vec::new();
    }
    let mut entry: ProcessEntry32W = unsafe { std::mem::zeroed() };
    entry.dw_size = size_of::<ProcessEntry32W>() as u32;
    let mut out = Vec::new();
    if unsafe { Process32FirstW(snap, &mut entry) } != 0 {
        loop {
            let end = entry
                .sz_exe_file
                .iter()
                .position(|&c| c == 0)
                .unwrap_or(entry.sz_exe_file.len());
            let name = String::from_utf16_lossy(&entry.sz_exe_file[..end]);
            out.push((entry.th32_process_id, name));
            if unsafe { Process32NextW(snap, &mut entry) } == 0 {
                break;
            }
        }
    }
    unsafe { CloseHandle(snap) };
    out
}

fn process_exists(target: &str) -> bool {
    enum_processes()
        .iter()
        .any(|(_, name)| name.eq_ignore_ascii_case(target))
}

fn sample_proc_times_and_mem(pid: u32) -> Option<(u64, u64)> {
    let h = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
    if h.is_null() {
        return None;
    }
    let (mut c, mut e, mut k, mut u) = (
        FileTime::default(),
        FileTime::default(),
        FileTime::default(),
        FileTime::default(),
    );
    let ok_t = unsafe { GetProcessTimes(h, &mut c, &mut e, &mut k, &mut u) } != 0;
    let mut mem = ProcessMemoryCounters {
        cb: size_of::<ProcessMemoryCounters>() as u32,
        ..Default::default()
    };
    let ok_m = unsafe { K32GetProcessMemoryInfo(h, &mut mem, mem.cb) } != 0;
    unsafe { CloseHandle(h) };
    ok_t.then_some((
        k.as_u64().saturating_add(u.as_u64()),
        if ok_m { mem.working_set_size as u64 } else { 0 },
    ))
}

pub fn top_procs() -> Vec<StatusProcEntry> {
    let Some(sys1) = cpu_sample() else {
        return Vec::new();
    };
    let procs = enum_processes();
    let mut first: HashMap<u32, (String, u64)> = HashMap::new();
    for (pid, raw_name) in procs {
        if pid == 0 {
            continue;
        }
        let Some(name) = parse::clean_proc_basename(&raw_name) else {
            continue;
        };
        if let Some((cpu_t, _)) = sample_proc_times_and_mem(pid) {
            first.insert(pid, (name, cpu_t));
        }
    }
    std::thread::sleep(Duration::from_millis(60));
    let Some(sys2) = cpu_sample() else {
        return Vec::new();
    };
    let sys_dt = sys2.total.saturating_sub(sys1.total).max(1);
    let mut ranked = Vec::new();
    for (pid, (name, cpu1)) in first {
        if let Some((cpu2, mem_bytes)) = sample_proc_times_and_mem(pid) {
            let dp = cpu2.saturating_sub(cpu1);
            let cpu_x10 = (dp.saturating_mul(1000) / sys_dt).min(1000) as u16;
            ranked.push(StatusProcEntry {
                cpu_x10,
                mem_bytes,
                name,
            });
        }
    }
    ranked.sort_by(|a, b| {
        b.cpu_x10
            .cmp(&a.cpu_x10)
            .then(b.mem_bytes.cmp(&a.mem_bytes))
    });
    ranked.truncate(3);
    ranked
}
