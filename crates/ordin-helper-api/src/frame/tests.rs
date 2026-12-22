// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 The Ordin Authors

use super::*;

#[test]
fn a_value_comes_back_as_it_went() {
    let frame = encode(&vec!["a", "b"], MAX_FRAME).unwrap();
    assert_eq!(&frame[..HEADER], &[0, 0, 0, 9]);
    assert_eq!(&frame[HEADER..], br#"["a","b"]"#);
    let back: Vec<String> = decode(&frame, MAX_FRAME).unwrap();
    assert_eq!(back, ["a", "b"]);
}

#[test]
fn the_limit_is_kept_both_ways() {
    assert!(encode(&"12345678", 10).is_ok());
    let error = encode(&"123456789", 10).unwrap_err();
    assert!(
        error
            .to_string()
            .contains("11 bytes is longer than its limit of 10")
    );
    assert_eq!(length([0, 0, 0, 10], 10).unwrap(), 10);
    assert!(length([0, 0, 0, 11], 10).is_err());
    assert!(length([255, 255, 255, 255], MAX_FRAME).is_err());
    assert!(header(MAX_FRAME, MAX_FRAME).is_ok());
    assert!(header(MAX_FRAME + 1, MAX_FRAME).is_err());
}

#[test]
fn a_length_that_doesnt_fit_four_bytes_is_refused() {
    let error = header(1 << 32, usize::MAX).unwrap_err();
    assert!(error.to_string().contains("can't be sent"), "{error}");
}

#[test]
fn a_frame_must_be_exactly_what_it_says() {
    let frame = encode(&1_u8, MAX_FRAME).unwrap();
    assert!(decode::<u8>(&frame[..2], MAX_FRAME).is_err());
    let mut long = frame.clone();
    long.push(b' ');
    let error = decode::<u8>(&long, MAX_FRAME).unwrap_err();
    assert!(
        error.to_string().contains("announces 1 bytes and has 2"),
        "{error}"
    );
    assert!(decode::<u8>(&frame[..frame.len() - 1], MAX_FRAME).is_err());
    assert!(decode::<String>(&frame, MAX_FRAME).is_err());
    assert_eq!(decode::<u8>(&frame, MAX_FRAME).unwrap(), 1);
}

#[test]
fn what_cant_be_json_isnt_sent() {
    let map: std::collections::BTreeMap<Vec<u8>, u8> = [(vec![1], 1)].into();
    assert!(encode(&map, MAX_FRAME).is_err());
}
