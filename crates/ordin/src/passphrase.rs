// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 The Ordin Authors

//! Passphrases for secret key files: from a file, or asked for on the
//! terminal with echo off. Every passphrase is cleared from memory once
//! dropped. And yes-or-no questions, asked on the terminal.

use std::fs::OpenOptions;
use std::io::{BufRead, BufReader, Read, Write};
use std::path::Path;

use anyhow::{Context, Result, bail};
use rustix::termios::{self, LocalModes, OptionalActions};
use zeroize::Zeroizing;

use crate::files;

/// The longest passphrase read, in bytes.
pub const MAX_PASSPHRASE: u64 = 1024;

/// A passphrase.
pub type Passphrase = Zeroizing<Vec<u8>>;

/// Drops one line break at the end, and refuses an empty passphrase.
fn finish(mut text: Passphrase, from: &str) -> Result<Passphrase> {
    if text.ends_with(b"\n") {
        text.pop();
        if text.ends_with(b"\r") {
            text.pop();
        }
    }
    if text.is_empty() {
        bail!("{from}: a passphrase can't be empty");
    }
    Ok(text)
}

/// Reads a passphrase from a file: its content, without one line break at
/// the end. The file must be a regular file of at most
/// [`MAX_PASSPHRASE`] bytes.
pub fn from_file(path: &Path) -> Result<Passphrase> {
    let text = Zeroizing::new(files::read_small(
        path,
        MAX_PASSPHRASE,
        "a passphrase file",
    )?);
    finish(text, &path.display().to_string())
}

/// Asks for a passphrase on the terminal, and again to confirm if asked
/// to. Only when standard input is a terminal: a script or a test never
/// waits on a prompt nobody sees.
pub fn ask(prompt: &str, confirm: bool) -> Result<Passphrase> {
    if !termios::isatty(std::io::stdin()) {
        bail!("no terminal to ask for the passphrase on; give it with --passphrase-file");
    }
    ask_on(Path::new("/dev/tty"), prompt, confirm)
}

/// Asks for a token's PIN on the terminal (ORD-313), with echo off. Only
/// when standard input is a terminal.
pub fn ask_pin(token: &str) -> Result<Passphrase> {
    if !termios::isatty(std::io::stdin()) {
        bail!("no terminal to ask for the PIN of the token {token:?} on; give it with --pin-file");
    }
    ask_on(
        Path::new("/dev/tty"),
        &format!("PIN for the token {token:?}: "),
        false,
    )
}

/// Asks on the terminal at `tty`.
fn ask_on(tty: &Path, prompt: &str, confirm: bool) -> Result<Passphrase> {
    let first = read_hidden(tty, prompt)?;
    if confirm && read_hidden(tty, "Again: ")? != first {
        bail!("the passphrases differ");
    }
    Ok(first)
}

/// The longest answer read to a yes-or-no question, in bytes.
const MAX_ANSWER: u64 = 64;

/// Shows `what` on the terminal and asks `question`, which only a line of
/// `y` or `yes` answers yes. Only when standard input is a terminal: a script
/// must say yes itself, with `--yes`.
pub fn confirm(what: &str, question: &str) -> Result<bool> {
    if !termios::isatty(std::io::stdin()) {
        bail!("no terminal to ask on; give --yes to go ahead without asking");
    }
    confirm_on(Path::new("/dev/tty"), what, question)
}

/// Asks on the terminal at `tty`.
fn confirm_on(tty: &Path, what: &str, question: &str) -> Result<bool> {
    let shown = || tty.display().to_string();
    let mut terminal = OpenOptions::new()
        .read(true)
        .write(true)
        .open(tty)
        .with_context(shown)?;
    let mut line = Vec::new();
    (|| -> std::io::Result<()> {
        terminal.write_all(what.as_bytes())?;
        terminal.write_all(question.as_bytes())?;
        terminal.flush()?;
        BufReader::new((&terminal).take(MAX_ANSWER)).read_until(b'\n', &mut line)?;
        Ok(())
    })()
    .with_context(shown)?;
    // Only a whole line is an answer: one cut short isn't a yes.
    if line.pop() != Some(b'\n') {
        return Ok(false);
    }
    let answer = String::from_utf8_lossy(&line).trim().to_ascii_lowercase();
    Ok(answer == "y" || answer == "yes")
}

/// Reads one line from the terminal at `tty` with echo off, putting the
/// terminal back as it was whatever happens.
fn read_hidden(tty: &Path, prompt: &str) -> Result<Passphrase> {
    let shown = || tty.display().to_string();
    let mut terminal = OpenOptions::new()
        .read(true)
        .write(true)
        .open(tty)
        .with_context(shown)?;
    let before = termios::tcgetattr(&terminal).with_context(shown)?;
    let mut quiet = before.clone();
    quiet.local_modes.remove(LocalModes::ECHO);
    // Drain, not flush: what was already typed is the passphrase.
    termios::tcsetattr(&terminal, OptionalActions::Drain, &quiet).with_context(shown)?;
    let read = (|| -> Result<Passphrase> {
        terminal.write_all(prompt.as_bytes())?;
        terminal.flush()?;
        let mut line = Zeroizing::new(Vec::new());
        BufReader::new((&terminal).take(MAX_PASSPHRASE + 1)).read_until(b'\n', &mut line)?;
        Ok(line)
    })();
    let restored = termios::tcsetattr(&terminal, OptionalActions::Now, &before);
    let _ = terminal.write_all(b"\n");
    restored.with_context(shown)?;
    let line = read.with_context(shown)?;
    if line.len() as u64 > MAX_PASSPHRASE {
        bail!("a passphrase is at most {MAX_PASSPHRASE} bytes");
    }
    finish(line, "the terminal")
}

#[cfg(test)]
mod tests {
    use std::os::fd::OwnedFd;
    use std::path::PathBuf;

    use rustix::pty::{OpenptFlags, grantpt, openpt, ptsname, unlockpt};

    use super::*;

    /// A terminal of our own: its controlling side and its path.
    fn terminal() -> (std::fs::File, PathBuf) {
        let control: OwnedFd = openpt(OpenptFlags::RDWR | OpenptFlags::NOCTTY).unwrap();
        grantpt(&control).unwrap();
        unlockpt(&control).unwrap();
        let path = ptsname(&control, Vec::new()).unwrap();
        (
            std::fs::File::from(control),
            PathBuf::from(path.to_str().unwrap()),
        )
    }

    /// Asks on a terminal of our own, typing `typed` into it and then one
    /// more line, which nothing should read: reading too many lines then
    /// fails at once instead of waiting.
    fn typed(typed: &[u8], confirm: bool) -> Result<Passphrase> {
        let (mut control, path) = terminal();
        // Open it once first, so what is typed waits for the reader.
        let keep = OpenOptions::new()
            .read(true)
            .write(true)
            .open(&path)
            .unwrap();
        control.write_all(typed).unwrap();
        control.write_all(b"never read\n").unwrap();
        let asked = ask_on(&path, "Passphrase: ", confirm);
        drop(keep);
        asked
    }

    #[test]
    fn a_passphrase_is_asked_for_with_echo_off_and_confirmed() {
        // Without confirming, only the first line is read.
        assert_eq!(
            typed(b"first\nsecond\n", false).unwrap().as_slice(),
            b"first"
        );
        assert_eq!(
            typed(b"correct horse\n", false).unwrap().as_slice(),
            b"correct horse"
        );
        assert_eq!(
            typed(b"correct horse\ncorrect horse\n", true)
                .unwrap()
                .as_slice(),
            b"correct horse"
        );
        assert_eq!(
            typed(b"one\ntwo\n", true).unwrap_err().to_string(),
            "the passphrases differ"
        );
        assert_eq!(
            typed(b"\n", false).unwrap_err().to_string(),
            "the terminal: a passphrase can't be empty"
        );
    }

    #[test]
    fn the_terminal_is_put_back_as_it_was() {
        let (mut control, path) = terminal();
        let keep = OpenOptions::new()
            .read(true)
            .write(true)
            .open(&path)
            .unwrap();
        let before = termios::tcgetattr(&keep).unwrap();
        assert!(before.local_modes.contains(LocalModes::ECHO));
        control.write_all(b"x\nnever read\n").unwrap();
        ask_on(&path, "", false).unwrap();
        let after = termios::tcgetattr(&keep).unwrap();
        assert!(after.local_modes.contains(LocalModes::ECHO));
        assert_eq!(after.local_modes, before.local_modes);
    }

    #[test]
    fn a_long_passphrase_is_refused() {
        let mut long = vec![b'a'; usize::try_from(MAX_PASSPHRASE).unwrap() + 1];
        long.push(b'\n');
        assert_eq!(
            typed(&long, false).unwrap_err().to_string(),
            "a passphrase is at most 1024 bytes"
        );
        let mut longest = vec![b'a'; usize::try_from(MAX_PASSPHRASE).unwrap() - 1];
        longest.push(b'\n');
        assert_eq!(typed(&longest, false).unwrap().len(), 1023);
    }

    #[test]
    fn a_missing_terminal_is_an_error() {
        let e = ask_on(Path::new("/nonexistent/tty"), "", false).unwrap_err();
        assert!(e.to_string().starts_with("/nonexistent/tty"), "{e}");
        // A file that isn't a terminal can't have its echo turned off.
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("plain");
        std::fs::write(&file, b"x\n").unwrap();
        assert!(ask_on(&file, "", false).is_err());
    }

    /// Asks a question on a terminal of our own, with `typed` typed.
    fn answered(typed: &[u8]) -> Result<bool> {
        let (mut control, path) = terminal();
        let keep = OpenOptions::new()
            .read(true)
            .write(true)
            .open(&path)
            .unwrap();
        control.write_all(typed).unwrap();
        control.write_all(b"never read\n").unwrap();
        let asked = confirm_on(&path, "a draft\n", "Sign it? [y/N] ");
        drop(keep);
        asked
    }

    #[test]
    fn only_yes_says_yes() {
        for yes in [&b"y\n"[..], b"Y\n", b"yes\n", b" YES \r\n"] {
            assert!(answered(yes).unwrap(), "{yes:?}");
        }
        for no in [
            &b"\n"[..],
            b"n\n",
            b"no\n",
            b"yes please\n",
            b"yy\n",
            b"ye\n",
        ] {
            assert!(!answered(no).unwrap(), "{no:?}");
        }
        // A long answer is read only so far, and isn't yes.
        let mut long = b"yes".to_vec();
        long.extend([b' '; 70]);
        long.push(b'\n');
        assert!(!answered(&long).unwrap());
        let mut longest = b"yes".to_vec();
        longest.extend([b' '; 60]);
        longest.push(b'\n');
        assert_eq!(longest.len(), 64);
        assert!(answered(&longest).unwrap());
        let e = confirm_on(Path::new("/nonexistent/tty"), "", "").unwrap_err();
        assert!(e.to_string().starts_with("/nonexistent/tty"), "{e}");
    }

    #[test]
    fn what_is_asked_is_shown_first() {
        let (mut control, path) = terminal();
        let keep = OpenOptions::new()
            .read(true)
            .write(true)
            .open(&path)
            .unwrap();
        control.write_all(b"n\n").unwrap();
        assert!(!confirm_on(&path, "the draft\n", "Sign? ").unwrap());
        drop(keep);
        // One read may return only the echo of the answer; read until the
        // terminal's last file is closed (EIO) or nothing is left.
        let mut shown = Vec::new();
        let mut buffer = [0; 256];
        while let Ok(n @ 1..) = std::io::Read::read(&mut control, &mut buffer) {
            shown.extend_from_slice(&buffer[..n]);
        }
        let shown = String::from_utf8_lossy(&shown);
        assert!(shown.contains("the draft"), "{shown}");
        assert!(shown.contains("Sign? "), "{shown}");
        assert!(shown.find("the draft") < shown.find("Sign? "), "{shown}");
    }

    #[test]
    fn line_breaks_are_dropped_once() {
        let f = |t: &[u8]| finish(Zeroizing::new(t.to_vec()), "f").map(|p| p.to_vec());
        assert_eq!(f(b"p\n").unwrap(), b"p");
        assert_eq!(f(b"p\r\n").unwrap(), b"p");
        assert_eq!(f(b"p\n\n").unwrap(), b"p\n");
        assert_eq!(f(b"p\r").unwrap(), b"p\r");
        assert_eq!(f(b" p ").unwrap(), b" p ");
        assert_eq!(
            f(b"\n").unwrap_err().to_string(),
            "f: a passphrase can't be empty"
        );
        assert_eq!(
            f(b"").unwrap_err().to_string(),
            "f: a passphrase can't be empty"
        );
    }
}
