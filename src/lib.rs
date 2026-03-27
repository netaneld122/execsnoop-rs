use std::path::PathBuf;

use aya::maps::{perf::PerfEventArray, HashMap, MapData};
use aya::programs::TracePoint;

use procfs::process::Process;
use procfs::ProcResult;

mod event;
use event::Event;

mod event_reader;
use event_reader::EventReader;

mod execfn;
use execfn::get_process_execfn;

struct Maps {
    events: PerfEventArray<MapData>,
    last_events: HashMap<MapData, u32, Event>,
}

impl Maps {
    fn from_ebpf(ebpf: &mut aya::Ebpf) -> anyhow::Result<Self> {
        Ok(Self {
            events: PerfEventArray::try_from(ebpf.take_map("events").unwrap())?,
            last_events: HashMap::try_from(ebpf.take_map("last_events").unwrap())?,
        })
    }
}

#[derive(Debug)]
pub enum CmdlineRecord {
    Reliable(ProcResult<Vec<String>>),
    Unreliable(ProcResult<Vec<String>>),
}

#[derive(Debug)]
pub enum ExeRecord {
    Reliable(ProcResult<PathBuf>),
    Unreliable(ProcResult<PathBuf>),
}

#[derive(Debug)]
pub enum ExecfnRecord {
    Reliable(Option<String>),
    Unreliable(Option<String>),
}

#[derive(Debug)]
pub enum ExecveRecord {
    ProcessData {
        pid: u32,
        comm: Option<String>,
        exe: ExeRecord,
        execfn: ExecfnRecord,
        cmdline: CmdlineRecord,
    },
    ProcessClosed {
        pid: u32,
        comm: Option<String>,
    },
    None, // We refrain from blocking the iterator, so when no new events are available, we return this
}

pub struct Monitor {
    ebpf: aya::Ebpf,
}

fn event_to_record(event: &Event, maps: &Maps) -> ExecveRecord {
    let comm = std::str::from_utf8(&event.comm)
        .ok()
        .map(|s| s.trim_end_matches('\0').to_string());
    match Process::new(event.pid as i32) {
        Ok(process) => {
            // Check reliability BEFORE reading /proc: if the timestamps don't match the process
            // has already exec'd again, and the /proc data belongs to the newer invocation.
            // Using .ok() avoids a panic if the map entry is unexpectedly absent.
            let is_reliable = maps
                .last_events
                .get(&event.pid, 0)
                .ok()
                .map(|last| last.timestamp == event.timestamp)
                .unwrap_or(false)
                && process.is_alive();

            let cmdline = process.cmdline();
            let exe = process.exe();
            let execfn = get_process_execfn(event.pid).ok();

            let (cmdline, exe, execfn) = if is_reliable {
                (
                    CmdlineRecord::Reliable(cmdline),
                    ExeRecord::Reliable(exe),
                    ExecfnRecord::Reliable(execfn),
                )
            } else {
                (
                    CmdlineRecord::Unreliable(cmdline),
                    ExeRecord::Unreliable(exe),
                    ExecfnRecord::Unreliable(execfn),
                )
            };
            ExecveRecord::ProcessData {
                pid: event.pid,
                comm,
                exe,
                execfn,
                cmdline,
            }
        }
        _ => ExecveRecord::ProcessClosed {
            pid: event.pid,
            comm,
        },
    }
}

impl Monitor {
    pub fn new() -> anyhow::Result<Self> {
        let mut ebpf = aya::Ebpf::load(aya::include_bytes_aligned!("bpf/execsnoop.bpf.o"))?;
        let program: &mut TracePoint = ebpf.program_mut("execve_hook_enter").unwrap().try_into()?;
        program.load()?;
        program.attach("syscalls", "sys_enter_execve")?;

        let program: &mut TracePoint = ebpf.program_mut("execve_hook_exit").unwrap().try_into()?;
        program.load()?;
        program.attach("syscalls", "sys_exit_execve")?;
        Ok(Self { ebpf })
    }
}

pub struct MonitorIntoIter {
    // Keep the Ebpf instance around to keep the maps alive
    #[allow(dead_code)]
    ebpf: aya::Ebpf,
    pub iter: Box<dyn Iterator<Item = ExecveRecord>>,
}

impl Iterator for MonitorIntoIter {
    type Item = ExecveRecord;

    fn next(&mut self) -> Option<Self::Item> {
        self.iter.next()
    }
}

impl IntoIterator for Monitor {
    type Item = ExecveRecord;
    type IntoIter = MonitorIntoIter;

    fn into_iter(mut self) -> Self::IntoIter {
        let mut maps = Maps::from_ebpf(&mut self.ebpf).expect("Failed to load maps");
        let mut reader =
            EventReader::from_perf_array(&mut maps.events).expect("Failed to read from perf array");

        // Flatten the event bulks into individual records
        let iter = std::iter::from_fn(move || {
            Some(
                reader
                    .read_bulk()
                    .into_iter()
                    .map(|event| event_to_record(&event, &maps))
                    .collect::<Vec<_>>(),
            )
        })
        .flat_map(|v| {
            if v.is_empty() {
                vec![ExecveRecord::None]
            } else {
                v
            }
        });

        // The iterator we're creating here is too complex to be expressed as an associated type in Iterator/IntoIterator (type_alias_impl_trait isn't stable yet),
        // so we wrap it in a Box and reference it dynamically by the trait object.
        MonitorIntoIter {
            ebpf: self.ebpf,
            iter: Box::new(iter),
        }
    }
}
