// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 The Ordin Authors

use std::os::unix::fs::PermissionsExt;
use std::sync::mpsc;
use std::time::Duration;

use super::*;

fn write(path: &Path, bytes: &[u8], mode: u32) {
    std::fs::write(path, bytes).unwrap();
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
}

#[test]
fn a_file_is_read_whole_up_to_its_limit_into_one_buffer() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("f");
    for max in [MAX_CERTIFICATES, MAX_KEY] {
        let bytes: Vec<u8> = (0..max).map(|n| (n % 251) as u8).collect();
        write(&path, &bytes, 0o600);
        let read = read(&path, max, true).unwrap();
        assert_eq!(*read, bytes);
        // Never grown, so nothing of a key is left behind in memory.
        assert_eq!(read.capacity(), usize::try_from(max).unwrap() + 1);
        write(&path, &[bytes.as_slice(), b"x"].concat(), 0o600);
        assert_eq!(
            read_error(&path, max, true),
            format!("{}: is larger than {max} bytes", path.display())
        );
    }
    assert_eq!(MAX_CERTIFICATES, 1_048_576);
    assert_eq!(MAX_KEY, 65_536);
}

fn read_error(path: &Path, max: u64, secret: bool) -> String {
    read(path, max, secret).unwrap_err().to_string()
}

#[test]
fn only_a_regular_file_is_read_and_a_fifo_never_waited_for() {
    let dir = tempfile::tempdir().unwrap();
    let d = dir.path().to_path_buf();
    assert_eq!(
        read_error(&d, MAX_KEY, false),
        format!("{}: isn't a regular file", d.display())
    );
    let fifo = d.join("fifo");
    rustix::fs::mknodat(
        rustix::fs::CWD,
        &fifo,
        rustix::fs::FileType::Fifo,
        rustix::fs::Mode::from_raw_mode(0o600),
        0,
    )
    .unwrap();
    let (said, heard) = mpsc::channel();
    let at = fifo.clone();
    std::thread::spawn(move || said.send(read_error(&at, MAX_KEY, true)));
    assert_eq!(
        heard.recv_timeout(Duration::from_secs(10)).unwrap(),
        format!("{}: isn't a regular file", fifo.display())
    );
    assert!(read_error(&d.join("absent"), MAX_KEY, false).contains("No such file"));
}

#[test]
fn a_key_others_can_read_is_refused_and_a_certificate_is_not_a_secret() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("f");
    write(&path, b"x", 0o644);
    assert_eq!(*read(&path, MAX_KEY, false).unwrap(), b"x");
    assert_eq!(
        read_error(&path, MAX_KEY, true),
        format!(
            "{}: a key file must be readable by its owner only, not mode 0644; \
             run chmod 600 on it",
            path.display()
        )
    );
}

#[test]
fn a_key_is_its_users_alone_or_roots_and_its_groups() {
    const ME: u32 = 1000;
    for (owner, mode) in [
        (ME, 0o600),
        (ME, 0o400),
        (ME, 0o100_600),
        (0, 0o640),
        (0, 0o600),
        (0, 0o440),
    ] {
        assert_eq!(
            kept_from_others(owner, mode, ME),
            Ok(()),
            "{owner} {mode:o}"
        );
    }
    for mode in [0o640, 0o620, 0o610, 0o604, 0o602, 0o601] {
        assert_eq!(
            kept_from_others(ME, mode, ME).unwrap_err(),
            format!(
                "a key file must be readable by its owner only, not mode {mode:04o}; \
                 run chmod 600 on it"
            )
        );
    }
    for mode in [0o660, 0o650, 0o644, 0o642, 0o641] {
        assert_eq!(
            kept_from_others(0, mode, ME).unwrap_err(),
            format!(
                "a key file of root's may be read by its group, and by nobody else, \
                 not mode {mode:04o}; run chmod 640 on it"
            )
        );
    }
    assert_eq!(
        kept_from_others(1001, 0o600, ME).unwrap_err(),
        "a key file must belong to root or to the user the cache runs as, not to user 1001"
    );
    // Run as root, a key of root's is the cache user's own.
    assert!(kept_from_others(0, 0o640, 0).is_err());
    assert_eq!(kept_from_others(0, 0o600, 0), Ok(()));
}
