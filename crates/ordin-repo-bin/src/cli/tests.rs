// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 The Ordin Authors

use super::*;

#[test]
fn a_repository_is_a_name_and_a_url() {
    let given = upstream("yoxela=https://repo.example/main/").unwrap();
    assert_eq!(given.name, "yoxela");
    assert_eq!(given.url.as_str(), "https://repo.example/main/");
    // The first = ends the name.
    let given = upstream("a=https://repo.example/?x=y").unwrap();
    assert_eq!((given.name.as_str(), given.url.query()), ("a", Some("x=y")));
    assert_eq!(
        upstream("https://repo.example/").unwrap_err(),
        "give a repository as NAME=URL"
    );
    assert_eq!(
        upstream("a=repo").unwrap_err(),
        "repo: relative URL without a base"
    );
}

#[test]
fn a_size_is_whole_megabytes_gigabytes_or_terabytes() {
    assert_eq!(size("64M"), Ok(64 << 20));
    assert_eq!(size("1G"), Ok(1 << 30));
    assert_eq!(size("50G"), Ok(50 << 30));
    assert_eq!(size("2T"), Ok(2 << 40));
    assert_eq!(size("16777215T"), Ok(16_777_215 << 40));
    for wrong in [
        "", "G", "1", "1K", "1g", "-1G", "+1G", "1.5G", " 1G", "1 G", "1GB",
    ] {
        assert_eq!(
            size(wrong).unwrap_err(),
            format!("{wrong:?} isn't a size: give a whole number of M, G or T, such as 50G")
        );
    }
    assert_eq!(size("16777216T").unwrap_err(), "16777216T is too large");
    assert_eq!(
        size("99999999999999999999G").unwrap_err(),
        "\"99999999999999999999G\" isn't a size: give a whole number of M, G or T, such as 50G"
    );
    assert_eq!(
        size("63M").unwrap_err(),
        "a cache keeps at least 64M, the largest file a repository holds, not 63M"
    );
    assert!(size("0G").unwrap_err().ends_with("not 0G"));
}

#[test]
fn the_command_line_is_checked_by_clap() {
    use clap::CommandFactory;
    Cli::command().debug_assert();
}
