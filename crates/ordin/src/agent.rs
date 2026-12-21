// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 The Ordin Authors

//! polkit's own text agent, `pkttyagent`, so that someone at a terminal
//! who isn't root can be asked for a password, as `systemctl` does.
//!
//! It is looked for only in the system's own directories, never on `PATH`,
//! and taken only if nobody but root or this user could have changed it
//! (`ordin_image::tools::find`). It runs with an empty environment, and
//! registers for its parent process, this one, so it answers only for
//! what this process asks. It talks to the person on the controlling
//! terminal itself.

use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::mpsc;
use std::time::Duration;

/// The agent's name.
pub const PROGRAM: &str = "pkttyagent";

/// How long it may take to register.
pub const REGISTER: Duration = Duration::from_secs(10);

/// How often to look whether it has gone once asked to, and how long to
/// wait between looks: 2 s in all.
const STOP_LOOKS: u32 = 200;
const STOP_PAUSE: Duration = Duration::from_millis(10);

/// The agent, running until it is dropped.
#[derive(Debug)]
pub struct Agent {
    child: Child,
}

/// Finds the agent in `dirs`. `Ok(None)` if it isn't installed.
///
/// # Errors
///
/// It is there, but not one to trust.
pub fn find(dirs: &[&Path]) -> Result<Option<PathBuf>, String> {
    if !dirs
        .iter()
        .any(|d| d.join(PROGRAM).symlink_metadata().is_ok())
    {
        return Ok(None);
    }
    ordin_image::tools::find(PROGRAM, "polkitd", dirs)
        .map(|tool| Some(tool.path))
        .map_err(|e| e.to_string())
}

impl Agent {
    /// Starts the agent at `program`, and waits until it says it is
    /// registered, by closing its standard output, for at most `wait`.
    /// If it can't register, it says why on standard error itself.
    ///
    /// # Errors
    ///
    /// It can't be started, or doesn't register in time.
    pub fn start(program: &Path, wait: Duration) -> Result<Self, String> {
        let mut child = Command::new(program)
            // Not `--fallback`: polkit takes a fallback agent only for a
            // caller in a login session, and a server's caller may have
            // none. Registered for this process alone, it is the one asked
            // for what this process asks, and nothing else.
            .args(["--notify-fd", "1"])
            .env_clear()
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .spawn()
            .map_err(|e| format!("{} couldn't be run: {e}", program.display()))?;
        let out = child.stdout.take();
        let agent = Self { child };
        let (closed, registered) = mpsc::channel();
        std::thread::spawn(move || {
            if let Some(mut out) = out {
                // Nothing is written; the end is the news.
                let _ = out.read_to_end(&mut Vec::new());
            }
            let _ = closed.send(());
        });
        registered
            .recv_timeout(wait)
            .map_err(|_| format!("{} didn't start in time", program.display()))?;
        Ok(agent)
    }
}

impl Drop for Agent {
    /// Asks it to go, so that it can put the terminal back as it was, and
    /// makes it go if it doesn't.
    fn drop(&mut self) {
        let pid = i32::try_from(self.child.id())
            .ok()
            .and_then(rustix::process::Pid::from_raw);
        if let Some(pid) = pid {
            let _ = rustix::process::kill_process(pid, rustix::process::Signal::TERM);
        }
        for _ in 0..STOP_LOOKS {
            if !matches!(self.child.try_wait(), Ok(None)) {
                return;
            }
            std::thread::sleep(STOP_PAUSE);
        }
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

#[cfg(test)]
pub(crate) mod tests;
