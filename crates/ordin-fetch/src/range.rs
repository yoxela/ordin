// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 The Ordin Authors

//! Reading the `Content-Range` header of a partial response.

/// What a `206 Partial Content` response says it holds: the bytes from
/// `first` to `last`, both included, of a file of `total` bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ContentRange {
    /// The offset of the first byte.
    pub first: u64,
    /// The offset of the last byte, at least `first`.
    pub last: u64,
    /// The whole file's length, more than `last`, or `None` if the server
    /// doesn't know it (`*`).
    pub total: Option<u64>,
}

impl ContentRange {
    /// Reads a header value: `bytes FIRST-LAST/TOTAL`, as RFC 9110 section
    /// 14.4 writes it, or `None` if it is anything else.
    #[must_use]
    pub fn parse(value: &str) -> Option<Self> {
        let (unit, rest) = value.split_once(' ')?;
        if !unit.eq_ignore_ascii_case("bytes") {
            return None;
        }
        let (range, total) = rest.split_once('/')?;
        let (first, last) = range.split_once('-')?;
        let (first, last) = (number(first)?, number(last)?);
        let total = match total {
            "*" => None,
            text => Some(number(text)?),
        };
        if first > last || total.is_some_and(|t| last >= t) {
            return None;
        }
        Some(Self { first, last, total })
    }
}

/// `text` as a number, if it is digits alone: `u64`'s own parser also
/// takes a `+`.
fn number(text: &str) -> Option<u64> {
    if text.is_empty() || !text.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    text.parse().ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_range_is_read_exactly() {
        assert_eq!(
            ContentRange::parse("bytes 5-9/10"),
            Some(ContentRange {
                first: 5,
                last: 9,
                total: Some(10)
            })
        );
        assert_eq!(
            ContentRange::parse("Bytes 0-0/*"),
            Some(ContentRange {
                first: 0,
                last: 0,
                total: None
            })
        );
        for bad in [
            "",
            "bytes",
            "bytes 5-9",
            "bytes 5/10",
            "bytes */10",
            "items 5-9/10",
            "bytes 9-5/10",
            "bytes 5-10/10",
            "bytes +5-9/10",
            "bytes 5-9/+10",
            "bytes -9/10",
            "bytes 5-/10",
            "bytes 5-9/",
            "bytes  5-9/10",
            "bytes 5-9/10 ",
            "bytes 5-9/99999999999999999999",
        ] {
            assert_eq!(ContentRange::parse(bad), None, "{bad:?}");
        }
    }
}
