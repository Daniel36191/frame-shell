use std::{collections::HashMap, sync::Arc};

use slotmap::new_key_type;
use wayvr_ipc::{packet_client, packet_server};

#[derive(Debug)]
#[allow(dead_code)]
pub struct WayVRProcess {
    pub auth_key: String,
    pub child: std::process::Child,
    pub plasma: Option<super::plasma::PlasmaLaunch>,
    pub app_name: String,
    pub exec_path: String,
    pub args: Vec<String>,
    pub env: Vec<(String, String)>,
    pub working_dir: Option<String>,
    pub resolution: [u32; 2],
    pub pos_mode: packet_client::PositionMode,
    pub icon: Option<Arc<str>>,

    pub userdata: HashMap<String, String>,
}

#[derive(Debug)]
pub struct ExternalProcess {
    pub pid: u32,
}

#[derive(Debug)]
#[allow(clippy::large_enum_variant)]
pub enum Process {
    Managed(WayVRProcess),     // Process spawned by WayVR
    External(ExternalProcess), // External process not directly controlled by us
}

#[derive(Clone, Copy)]
pub enum KillSignal {
    Term,
    Kill,
}

impl Process {
    pub fn is_running(&mut self) -> bool {
        match self {
            Self::Managed(p) => p.is_running(),
            Self::External(p) => p.is_running(),
        }
    }

    pub fn kill(&mut self, signal: KillSignal) {
        let signal = match signal {
            KillSignal::Term => libc::SIGTERM,
            KillSignal::Kill => libc::SIGKILL,
        };

        match self {
            Self::Managed(p) => p.kill(signal),
            Self::External(p) => p.kill(signal),
        }
    }

    #[allow(dead_code)]
    pub fn get_name(&self) -> String {
        match self {
            Self::Managed(p) => p
                .get_name()
                .or_else(|| p.exec_path.split('/').next_back().map(String::from))
                .unwrap_or_else(|| String::from("unknown")),
            Self::External(p) => p.get_name().unwrap_or_else(|| String::from("unknown")),
        }
    }

    pub fn to_packet(&self, handle: ProcessHandle) -> packet_server::WvrProcess {
        match self {
            Self::Managed(p) => packet_server::WvrProcess {
                name: p.get_name().unwrap_or_else(|| String::from("unknown")),
                userdata: p.userdata.clone(),
                handle: handle.as_packet(),
            },
            Self::External(p) => packet_server::WvrProcess {
                name: p.get_name().unwrap_or_else(|| String::from("unknown")),
                userdata: HashMap::default(),
                handle: handle.as_packet(),
            },
        }
    }
}

impl Drop for WayVRProcess {
    fn drop(&mut self) {
        if self.is_running() {
            log::info!(
                "Sending SIGTERM (graceful exit) to process {} ({})",
                self.child.id(),
                self.exec_path.as_str()
            );
            self.kill(libc::SIGTERM);
        }
    }
}

/// A process's parent, from /proc/<pid>/stat (the field after the parenthesised name)
fn parent_pid(pid: i32) -> Option<i32> {
    let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    stat.rsplit_once(')')?.1.split_whitespace().nth(1)?.parse().ok()
}

/// A process's environment; processes with file capabilities (kwin_wayland) hide theirs, so their parent's
pub fn read_environ(pid: i32) -> std::io::Result<String> {
    match std::fs::read_to_string(format!("/proc/{pid}/environ")) {
        Ok(env_data) => Ok(env_data),
        Err(error) => match parent_pid(pid) {
            Some(parent) if parent > 1 => read_environ(parent),
            _ => Err(error),
        },
    }
}

impl WayVRProcess {
    fn is_running(&mut self) -> bool {
        match self.child.try_wait() {
            Ok(Some(_exit_status)) => false,
            Ok(None) => true,
            Err(e) => {
                // this shouldn't happen
                log::error!("Child::try_wait failed: {e}");
                false
            }
        }
    }

    fn kill(&mut self, signal: i32) {
        if self.is_running() {
            unsafe {
                // Gracefully stop process (Plasma's whole session group)
                let pid = self.child.id() as i32;
                libc::kill(if self.plasma.is_some() { -pid } else { pid }, signal);
            }
        }
    }

    pub fn get_name(&self) -> Option<String> {
        get_exec_name_from_pid(self.child.id())
    }
}

fn get_exec_name_from_pid(pid: u32) -> Option<String> {
    let path = format!("/proc/{pid}/exe");
    match std::fs::read_link(&path) {
        Ok(buf) => {
            if let Some(process_name) = buf.file_name().and_then(|s| s.to_str()) {
                return Some(String::from(process_name));
            }
            None
        }
        Err(_) => None,
    }
}

impl ExternalProcess {
    fn is_running(&self) -> bool {
        if self.pid == 0 {
            false
        } else {
            std::fs::metadata(format!("/proc/{}", self.pid)).is_ok()
        }
    }

    fn kill(&mut self, signal: i32) {
        if self.pid != 0 {
            unsafe {
                // send SIGINT (^C)
                libc::kill(self.pid as i32, signal);
            }
        }
        self.pid = 0;
    }

    pub fn get_name(&self) -> Option<String> {
        get_exec_name_from_pid(self.pid)
    }
}

new_key_type! {
    pub struct ProcessHandle;
}

impl ProcessHandle {
    pub fn from_packet(handle: packet_server::WvrProcessHandle) -> Self {
        Self::from(slotmap::KeyData::from_ffi(handle.0))
    }

    pub fn as_packet(self) -> packet_server::WvrProcessHandle {
        packet_server::WvrProcessHandle(self.0.as_ffi())
    }
}
