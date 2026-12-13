// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 The Ordin Authors

//! Where each file goes in a repository, and snapshot names.

use std::fmt;

use jiff::Timestamp;
use ordin_core::Digest;

use crate::error::Error;

/// The TUF metadata's directory.
pub const METADATA: &str = "metadata";
/// The index files' directory.
pub const SNAPSHOTS: &str = "snapshots";
/// Objects, below which each is in the directory of its first two digits.
pub const OBJECTS: &str = "objects/blake3";
/// Chunks, below which each is in the directories of its first two and
/// next two digits.
pub const CHUNKS: &str = "chunks/blake3";
/// The publisher's lock, in the repository's own directory.
pub const LOCK: &str = ".ordin-repo.lock";
/// How every temporary file's name starts.
pub const TEMP_PREFIX: &str = ".tmp-";

/// A file's place in a repository: a directory relative to the
/// repository, and a name in it. Every part is non-empty, has no `/`,
/// doesn't start with `.`, and holds only ASCII letters, digits and
/// `-._`.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct RepoPath {
    dir: String,
    name: String,
}

/// Whether `part` may be one part of a [`RepoPath`].
fn part_ok(part: &str) -> bool {
    !part.is_empty()
        && !part.starts_with('.')
        && part
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-._".contains(&b))
}

/// Whether `dir` may be the directory of a [`RepoPath`].
pub(crate) fn dir_ok(dir: &str) -> bool {
    dir.split('/').all(part_ok)
}

fn hex(digest: &Digest) -> String {
    digest.bytes().iter().map(|b| format!("{b:02x}")).collect()
}

impl RepoPath {
    /// `name` in the directory `dir`.
    ///
    /// # Errors
    ///
    /// A part of `dir`, or `name`, isn't allowed.
    pub fn new(dir: &str, name: &str) -> Result<Self, Error> {
        if !dir_ok(dir) || !part_ok(name) {
            return Err(Error::Repo(format!(
                "{dir}/{name} can't name a file in a repository"
            )));
        }
        Ok(Self {
            dir: dir.to_owned(),
            name: name.to_owned(),
        })
    }

    /// The object whose BLAKE3 digest is `digest`.
    #[must_use]
    pub fn object(digest: &Digest) -> Self {
        let hex = hex(digest);
        Self {
            dir: format!("{OBJECTS}/{}", &hex[..2]),
            name: hex,
        }
    }

    /// The chunk whose uncompressed bytes' BLAKE3 digest is `digest`.
    #[must_use]
    pub fn chunk(digest: &Digest) -> Self {
        let hex = hex(digest);
        Self {
            dir: format!("{CHUNKS}/{}/{}", &hex[..2], &hex[2..4]),
            name: hex,
        }
    }

    /// The file `name` in `metadata/`.
    ///
    /// # Errors
    ///
    /// `name` isn't allowed.
    pub fn metadata(name: &str) -> Result<Self, Error> {
        Self::new(METADATA, name)
    }

    /// The file `name` in `snapshots/`.
    ///
    /// # Errors
    ///
    /// `name` isn't allowed.
    pub fn snapshot(name: &str) -> Result<Self, Error> {
        Self::new(SNAPSHOTS, name)
    }

    /// The directory, relative to the repository.
    #[must_use]
    pub fn dir(&self) -> &str {
        &self.dir
    }

    /// The name in the directory.
    #[must_use]
    pub fn name(&self) -> &str {
        &self.name
    }
}

impl fmt::Display for RepoPath {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.dir, self.name)
    }
}

/// The tag a package's image has in a registry: `blake3-` and the 64 hex
/// digits of its manifest's digest.
#[must_use]
pub fn package_tag(package: &Digest) -> String {
    format!("blake3-{}", hex(package))
}

/// How a snapshot's name is written: UTC, to the second, in ISO 8601's
/// basic format, with no `:`.
const SNAPSHOT_FORMAT: &str = "%Y%m%dT%H%M%SZ";

/// The name of a snapshot published at `now`: the UTC time to the second,
/// `20261206T164012Z`.
#[must_use]
pub fn snapshot_name(now: Timestamp) -> String {
    now.strftime(SNAPSHOT_FORMAT).to_string()
}

/// The time a snapshot's name gives.
///
/// # Errors
///
/// `name` isn't written exactly as [`snapshot_name`] writes names.
pub fn snapshot_time(name: &str) -> Result<Timestamp, String> {
    name.parse::<Timestamp>()
        .ok()
        .filter(|t| snapshot_name(*t) == name)
        .ok_or_else(|| {
            format!("{name:?} isn't a snapshot name, a UTC time such as 20261206T164012Z")
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn objects_and_chunks_are_placed_by_their_digits() {
        let d: Digest = format!("blake3:ab{}", "cd".repeat(31)).parse().unwrap();
        let o = RepoPath::object(&d);
        assert_eq!(o.dir(), "objects/blake3/ab");
        assert_eq!(o.name(), format!("ab{}", "cd".repeat(31)));
        let c = RepoPath::chunk(&d);
        assert_eq!(
            c.to_string(),
            format!("chunks/blake3/ab/cd/ab{}", "cd".repeat(31))
        );
    }

    #[test]
    fn a_path_never_leaves_its_directory() {
        assert!(RepoPath::metadata("1.root.json").is_ok());
        assert!(RepoPath::snapshot("ab.20261206T164012Z.index.json").is_ok());
        assert!(RepoPath::new("a/b-c_d", "x").is_ok());
        for (dir, name) in [
            ("metadata", ""),
            ("metadata", ".."),
            ("metadata", ".tmp-x"),
            ("metadata", "a/b"),
            ("metadata", "a b"),
            ("metadata", "é"),
            ("metadata", "a:b"),
            ("", "x"),
            ("a//b", "x"),
            ("../a", "x"),
            ("/a", "x"),
        ] {
            let e = RepoPath::new(dir, name).unwrap_err();
            assert_eq!(
                e.to_string(),
                format!("{dir}/{name} can't name a file in a repository")
            );
        }
    }

    #[test]
    fn snapshot_names_are_utc_seconds_and_nothing_else() {
        let t: Timestamp = "2026-12-06T16:40:12.987Z".parse().unwrap();
        assert_eq!(snapshot_name(t), "20261206T164012Z");
        assert_eq!(
            snapshot_time("20261206T164012Z").unwrap(),
            "2026-12-06T16:40:12Z".parse::<Timestamp>().unwrap()
        );
        for bad in [
            "2026-12-06T16:40:12Z",
            "20261206T164012.5Z",
            "20261206T1640Z",
            "20261206T174012+0100",
            "20261206t164012z",
            "",
            "x",
        ] {
            assert!(snapshot_time(bad).is_err(), "{bad}");
        }
        assert_eq!(
            snapshot_time("x").unwrap_err(),
            "\"x\" isn't a snapshot name, a UTC time such as 20261206T164012Z"
        );
    }
}
