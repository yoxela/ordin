// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 The Ordin Authors

use super::*;

#[test]
fn what_could_change_a_terminal_is_written_out() {
    assert_eq!(safe("plain ä text"), "plain ä text");
    assert_eq!(safe("a\u{1b}[31mb\n"), "a\\u{1b}[31mb\\u{a}");
    assert_eq!(
        safe("\u{202e}x\u{2066}\u{61c}\u{200f}"),
        "\\u{202e}x\\u{2066}\\u{61c}\\u{200f}"
    );
}

#[test]
fn serving_is_one_line_for_people_or_for_programs() {
    let address: SocketAddr = "[::1]:8443".parse().unwrap();
    assert_eq!(
        serving(address, &["other", "yoxela"], false),
        "serving other, yoxela on https://[::1]:8443/\n"
    );
    assert_eq!(
        serving(address, &["yoxela", "other"], true),
        "{\"listening\":\"[::1]:8443\",\"repositories\":[\"yoxela\",\"other\"]}\n"
    );
}

#[test]
fn an_error_is_one_line_for_people_or_for_programs() {
    let e = anyhow::anyhow!("inner\u{1b}").context("outer");
    assert_eq!(
        error_text(&e, false),
        "ordin-repo: error: outer: inner\\u{1b}\n"
    );
    assert_eq!(
        error_text(&e, true),
        "{\"error\":\"outer: inner\\u001b\"}\n"
    );
}
