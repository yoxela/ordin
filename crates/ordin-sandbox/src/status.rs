// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 The Ordin Authors

//! What the kernel says about this process, from `/proc/self/status`.

#[cfg(test)]
mod tests;

/// The fields of `/proc/self/status` a sandbox checks before it confines.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Status {
    /// How many threads the process has.
    pub threads: u64,
    /// The real, effective, saved and file-system user IDs.
    pub uids: [u32; 4],
    /// The real, effective, saved and file-system group IDs.
    pub gids: [u32; 4],
    /// The supplementary groups.
    pub groups: Vec<u32>,
    /// The inheritable, permitted, effective and ambient capabilities.
    pub capabilities: [u64; 4],
}

impl Status {
    /// Whether any user or group ID, or any supplementary group, is root's.
    pub(crate) fn is_root(&self) -> bool {
        self.uids.contains(&0) || self.gids.contains(&0) || self.groups.contains(&0)
    }

    /// Whether the process holds any capability, other than in its
    /// bounding set, which limits what it could gain but grants nothing.
    pub(crate) fn has_capabilities(&self) -> bool {
        self.capabilities.iter().any(|&set| set != 0)
    }
}

/// Reads the fields [`Status`] holds from the text of `/proc/self/status`.
///
/// # Errors
///
/// Returns what is missing or malformed.
pub(crate) fn parse(text: &str) -> Result<Status, String> {
    let mut threads = None;
    let mut uids = None;
    let mut gids = None;
    let mut groups = None;
    let mut capabilities = [None; 4];
    for line in text.lines() {
        let Some((key, value)) = line.split_once(':') else {
            continue;
        };
        let value = value.trim();
        match key {
            "Threads" => threads = Some(number::<u64>(key, value)?),
            "Uid" => uids = Some(four(key, value)?),
            "Gid" => gids = Some(four(key, value)?),
            "Groups" => {
                groups = Some(
                    value
                        .split_whitespace()
                        .map(|g| number::<u32>(key, g))
                        .collect::<Result<Vec<_>, _>>()?,
                );
            }
            "CapInh" => capabilities[0] = Some(hex(key, value)?),
            "CapPrm" => capabilities[1] = Some(hex(key, value)?),
            "CapEff" => capabilities[2] = Some(hex(key, value)?),
            "CapAmb" => capabilities[3] = Some(hex(key, value)?),
            _ => {}
        }
    }
    let missing = |name: &str| format!("it has no {name} line");
    let mut caps = [0; 4];
    for (slot, (value, name)) in caps.iter_mut().zip(
        capabilities
            .into_iter()
            .zip(["CapInh", "CapPrm", "CapEff", "CapAmb"]),
    ) {
        *slot = value.ok_or_else(|| missing(name))?;
    }
    Ok(Status {
        threads: threads.ok_or_else(|| missing("Threads"))?,
        uids: uids.ok_or_else(|| missing("Uid"))?,
        gids: gids.ok_or_else(|| missing("Gid"))?,
        groups: groups.ok_or_else(|| missing("Groups"))?,
        capabilities: caps,
    })
}

fn number<T: std::str::FromStr>(key: &str, value: &str) -> Result<T, String> {
    value
        .parse()
        .map_err(|_| format!("its {key} line has {value:?}, not a number"))
}

fn four(key: &str, value: &str) -> Result<[u32; 4], String> {
    let ids = value
        .split_whitespace()
        .map(|id| number::<u32>(key, id))
        .collect::<Result<Vec<_>, _>>()?;
    <[u32; 4]>::try_from(ids).map_err(|_| format!("its {key} line hasn't four IDs"))
}

fn hex(key: &str, value: &str) -> Result<u64, String> {
    u64::from_str_radix(value, 16)
        .map_err(|_| format!("its {key} line has {value:?}, not a hexadecimal number"))
}
