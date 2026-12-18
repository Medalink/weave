#![allow(
    unsafe_code,
    reason = "Win32 Toolhelp, process memory, time and I/O counters require native handles"
)]

use std::collections::HashMap;
use std::mem::{size_of, zeroed};
use std::os::windows::io::{AsRawHandle, HandleOrInvalid, HandleOrNull, OwnedHandle};
use std::sync::Mutex;
use std::thread;
use std::time::Instant;

use serde_json::{Value, json};
use windows_sys::Win32::{
    Foundation::FILETIME,
    System::{
        Diagnostics::ToolHelp::{
            CreateToolhelp32Snapshot, PROCESSENTRY32W, Process32FirstW, Process32NextW,
            TH32CS_SNAPPROCESS,
        },
        ProcessStatus::{
            GetProcessMemoryInfo, PROCESS_MEMORY_COUNTERS_EX, PROCESS_MEMORY_COUNTERS_EX2,
        },
        SystemInformation::GetSystemTimePreciseAsFileTime,
        Threading::{
            GetProcessIoCounters, GetProcessTimes, IO_COUNTERS, OpenProcess,
            PROCESS_QUERY_LIMITED_INFORMATION,
        },
    },
};

const FILETIME_TICKS_PER_SEC: u64 = 10_000_000;
const NO_TIME: FILETIME = FILETIME {
    dwLowDateTime: 0,
    dwHighDateTime: 0,
};

pub struct RuntimeMeter(Mutex<Meter>);

struct Meter {
    root: u32,
    cores: f64,
    started: Instant,
    sampled: Option<Instant>,
    cpu_ticks: HashMap<(u32, u64), u64>,
}

struct ProcessEntry {
    pid: u32,
    parent: u32,
    threads: u32,
}

struct Snapshot {
    processes: Vec<ProcessEntry>,
    taken: u64,
}

struct Member {
    pid: u32,
    handle: OwnedHandle,
    created: u64,
    cpu_ticks: u64,
    threads: u32,
}

fn ticks(time: FILETIME) -> u64 {
    (u64::from(time.dwHighDateTime) << 32) | u64::from(time.dwLowDateTime)
}

fn system_ticks() -> u64 {
    let mut now = NO_TIME;
    // SAFETY: The pointer refers to a writable FILETIME.
    unsafe { GetSystemTimePreciseAsFileTime(&mut now) };
    ticks(now)
}

fn snapshot() -> Snapshot {
    let taken = system_ticks();
    // SAFETY: CreateToolhelp32Snapshot returns a new handle the caller owns, or INVALID_HANDLE_VALUE.
    let snapshot = unsafe {
        HandleOrInvalid::from_raw_handle(CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0))
    };
    let mut processes = Vec::new();
    let Ok(snapshot) = OwnedHandle::try_from(snapshot) else {
        return Snapshot { processes, taken };
    };
    // SAFETY: PROCESSENTRY32W is plain data, dwSize is set before the first call, and the snapshot stays open.
    unsafe {
        let mut entry: PROCESSENTRY32W = zeroed();
        entry.dwSize = size_of::<PROCESSENTRY32W>() as u32;
        let mut more = Process32FirstW(snapshot.as_raw_handle(), &mut entry) != 0;
        while more {
            processes.push(ProcessEntry {
                pid: entry.th32ProcessID,
                parent: entry.th32ParentProcessID,
                threads: entry.cntThreads,
            });
            more = Process32NextW(snapshot.as_raw_handle(), &mut entry) != 0;
        }
    }
    Snapshot { processes, taken }
}

impl Member {
    fn open(entry: &ProcessEntry) -> Option<Self> {
        // SAFETY: OpenProcess returns a new handle the caller owns, or null.
        let handle = unsafe {
            HandleOrNull::from_raw_handle(OpenProcess(
                PROCESS_QUERY_LIMITED_INFORMATION,
                0,
                entry.pid,
            ))
        };
        let handle = OwnedHandle::try_from(handle).ok()?;
        let [mut created, mut exited, mut kernel, mut user] = [NO_TIME; 4];
        // SAFETY: The handle has query access and each pointer refers to a writable FILETIME.
        let queried = unsafe {
            GetProcessTimes(
                handle.as_raw_handle(),
                &mut created,
                &mut exited,
                &mut kernel,
                &mut user,
            )
        };
        if queried == 0 {
            return None;
        }
        Some(Self {
            pid: entry.pid,
            handle,
            created: ticks(created),
            cpu_ticks: ticks(kernel).saturating_add(ticks(user)),
            threads: entry.threads,
        })
    }

    fn memory(&self) -> Option<(u64, u64)> {
        // SAFETY: The handle has query access, and each counter struct is plain data whose cb matches its size.
        unsafe {
            let mut counters: PROCESS_MEMORY_COUNTERS_EX2 = zeroed();
            counters.cb = size_of::<PROCESS_MEMORY_COUNTERS_EX2>() as u32;
            if GetProcessMemoryInfo(
                self.handle.as_raw_handle(),
                (&raw mut counters).cast(),
                counters.cb,
            ) != 0
            {
                return Some((
                    counters.PrivateWorkingSetSize as u64,
                    counters.PrivateUsage as u64,
                ));
            }
            let mut counters: PROCESS_MEMORY_COUNTERS_EX = zeroed();
            counters.cb = size_of::<PROCESS_MEMORY_COUNTERS_EX>() as u32;
            if GetProcessMemoryInfo(
                self.handle.as_raw_handle(),
                (&raw mut counters).cast(),
                counters.cb,
            ) != 0
            {
                return Some((counters.WorkingSetSize as u64, counters.PrivateUsage as u64));
            }
        }
        None
    }

    fn io(&self) -> Option<(u64, u64)> {
        // SAFETY: The handle has query access and IO_COUNTERS is plain data.
        unsafe {
            let mut io: IO_COUNTERS = zeroed();
            if GetProcessIoCounters(self.handle.as_raw_handle(), &mut io) == 0 {
                return None;
            }
            Some((io.ReadTransferCount, io.WriteTransferCount))
        }
    }
}

fn process_tree(root: u32) -> Vec<Member> {
    let Snapshot { processes, taken } = snapshot();
    let Some(root) = processes
        .iter()
        .find(|entry| entry.pid == root)
        .and_then(Member::open)
    else {
        return Vec::new();
    };
    let mut tree = vec![root];
    let mut next = 0;
    while let Some((parent, parent_created)) = tree.get(next).map(|m| (m.pid, m.created)) {
        next += 1;
        for entry in processes.iter().filter(|entry| entry.parent == parent) {
            if tree.iter().any(|member| member.pid == entry.pid) {
                continue;
            }
            if let Some(child) = Member::open(entry)
                && (parent_created..=taken).contains(&child.created)
            {
                tree.push(child);
            }
        }
    }
    tree
}

impl RuntimeMeter {
    pub fn for_current_process() -> Self {
        Self(Mutex::new(Meter {
            root: std::process::id(),
            cores: thread::available_parallelism().map_or(1.0, |cores| cores.get() as f64),
            started: Instant::now(),
            sampled: None,
            cpu_ticks: HashMap::new(),
        }))
    }
}

impl Meter {
    fn read(&mut self) -> Value {
        let tree = process_tree(self.root);
        let now = Instant::now();
        let mut resident = 0_u64;
        let mut virtual_bytes = 0_u64;
        let mut threads = 0_u64;
        let mut read = 0_u64;
        let mut written = 0_u64;
        let mut busy_ticks = 0_u64;
        let mut cpu_ticks = HashMap::with_capacity(tree.len());
        for member in &tree {
            if let Some((private_working_set, private_bytes)) = member.memory() {
                resident = resident.saturating_add(private_working_set);
                virtual_bytes = virtual_bytes.saturating_add(private_bytes);
            }
            if let Some((reads, writes)) = member.io() {
                read = read.saturating_add(reads);
                written = written.saturating_add(writes);
            }
            threads = threads.saturating_add(u64::from(member.threads));
            let key = (member.pid, member.created);
            let before = self
                .cpu_ticks
                .get(&key)
                .copied()
                .unwrap_or(member.cpu_ticks);
            busy_ticks = busy_ticks.saturating_add(member.cpu_ticks.saturating_sub(before));
            cpu_ticks.insert(key, member.cpu_ticks);
        }
        let wall_secs = self
            .sampled
            .map_or(0.0, |sampled| now.duration_since(sampled).as_secs_f64());
        let cpu_percent = if wall_secs > 0.0 {
            let busy_secs = busy_ticks as f64 / FILETIME_TICKS_PER_SEC as f64;
            (busy_secs / (wall_secs * self.cores) * 100.0).clamp(0.0, 100.0)
        } else {
            0.0
        };
        self.cpu_ticks = cpu_ticks;
        self.sampled = Some(now);
        let uptime = tree.first().map_or_else(
            || self.started.elapsed().as_secs(),
            |root| system_ticks().saturating_sub(root.created) / FILETIME_TICKS_PER_SEC,
        );
        json!({
            "cpuPercent": cpu_percent,
            "residentBytes": resident,
            "virtualBytes": virtual_bytes,
            "threads": threads,
            "uptimeSecs": uptime,
            "readBytes": read,
            "writeBytes": written,
        })
    }
}

#[tauri::command(async)]
pub fn runtime_stats(meter: tauri::State<'_, RuntimeMeter>) -> Result<Value, String> {
    let mut meter = meter.0.lock().map_err(|error| error.to_string())?;
    Ok(meter.read())
}
