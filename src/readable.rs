use execsnoop::{CmdlineRecord, ExeRecord, ExecfnRecord, ExecveRecord};

#[allow(dead_code)]
#[derive(Debug)]
pub struct ReadableProcessData {
    pid: u32,
    comm: String,
    exe: String,
    execfn: String,
    cmdline: String,
}

const NOT_AVAILABLE: &str = "<N/A>";

impl TryFrom<ExecveRecord> for ReadableProcessData {
    type Error = ();

    /// Returns `Ok` only for `ExecveRecord::ProcessData`; all other variants yield `Err(())`.
    /// Using `TryFrom` instead of `From` reflects that this conversion is partial — callers
    /// must handle the case where the record is not process data.
    fn try_from(record: ExecveRecord) -> Result<Self, Self::Error> {
        match record {
            ExecveRecord::ProcessData {
                pid,
                comm,
                exe,
                execfn,
                cmdline,
            } => Ok(ReadableProcessData {
                pid,
                comm: comm.unwrap_or(NOT_AVAILABLE.to_string()),
                exe: match exe {
                    ExeRecord::Reliable(path) => path
                        .map(|path| path.to_str().unwrap_or(NOT_AVAILABLE).to_owned())
                        .unwrap_or(NOT_AVAILABLE.to_string()),
                    _ => NOT_AVAILABLE.to_string(),
                },
                execfn: match execfn {
                    ExecfnRecord::Reliable(Some(execfn)) => execfn,
                    _ => NOT_AVAILABLE.to_string(),
                },
                cmdline: match cmdline {
                    CmdlineRecord::Reliable(Ok(cmdline)) => cmdline.join(" "),
                    _ => NOT_AVAILABLE.to_string(),
                },
            }),
            _ => Err(()),
        }
    }
}
