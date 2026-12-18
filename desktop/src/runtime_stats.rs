#![forbid(unsafe_code)]

use std::collections::HashSet;
use std::sync::Mutex;
use std::thread;
use std::time::Instant;

use serde_json::{Value, json};
use sysinfo::{Pid, ProcessRefreshKind, ProcessesToUpdate, System};

pub struct RuntimeMeter(Mutex<Option<Meter>>);

struct Meter {
    root: Pid,
    system: System,
    cores: f32,
    started: Instant,
}

impl RuntimeMeter {
    pub fn for_current_process() -> Self {
        let meter =
            sysinfo::get_current_pid()
                .ok()
                .zip(System::new().ok())
                .map(|(root, system)| Meter {
                    root,
                    system,
                    cores: thread::available_parallelism().map_or(1.0, |cores| cores.get() as f32),
                    started: Instant::now(),
                });
        Self(Mutex::new(meter))
    }
}

impl Meter {
    fn process_tree(&self) -> HashSet<Pid> {
        let processes = self.system.processes();
        let mut tree = HashSet::from([self.root]);
        loop {
            let before = tree.len();
            for (&pid, process) in processes {
                if process.thread_kind().is_none()
                    && let Some(parent) = process.parent()
                    && tree.contains(&parent)
                    && let Some(parent) = processes.get(&parent)
                    && process.start_time() >= parent.start_time()
                {
                    tree.insert(pid);
                }
            }
            if tree.len() == before {
                return tree;
            }
        }
    }

    fn read(&mut self) -> Value {
        self.system.refresh_processes_specifics(
            ProcessesToUpdate::All,
            true,
            ProcessRefreshKind::nothing()
                .with_cpu()
                .with_memory()
                .with_disk_usage(),
        );
        let mut cpu = 0.0;
        let mut resident = 0_u64;
        let mut virtual_bytes = 0_u64;
        let mut threads = Some(0_u64);
        let mut read = 0_u64;
        let mut written = 0_u64;
        for pid in self.process_tree() {
            let Some(process) = self.system.process(pid) else {
                continue;
            };
            cpu += process.cpu_usage();
            resident = resident.saturating_add(process.memory());
            virtual_bytes = virtual_bytes.saturating_add(process.virtual_memory());
            threads = threads
                .zip(process.tasks())
                .map(|(count, tasks)| count.saturating_add(tasks.len() as u64));
            let disk = process.disk_usage();
            read = read.saturating_add(disk.total_read_bytes);
            written = written.saturating_add(disk.total_written_bytes);
        }
        let uptime = self.system.process(self.root).map_or_else(
            || self.started.elapsed().as_secs(),
            sysinfo::Process::run_time,
        );
        json!({
            "cpuPercent": (cpu / self.cores).clamp(0.0, 100.0),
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
    let meter = meter
        .as_mut()
        .ok_or("Runtime statistics are unavailable.")?;
    Ok(meter.read())
}
