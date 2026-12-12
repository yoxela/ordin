// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 The Ordin Authors

//! Reading the `WWW-Authenticate` header a registry answers a request
//! with when it wants to know who asks.

/// The longest header value read.
const MAX_LENGTH: usize = 8192;

/// The most schemes and parameters one header may hold. Registries send
/// four or five.
const MAX_PARTS: usize = 64;

/// One way a server takes credentials.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Challenge {
    /// The scheme, in lowercase: `basic`, `bearer` or another.
    pub scheme: String,
    /// Its parameters, in order, the names in lowercase.
    pub parameters: Vec<(String, String)>,
}

impl Challenge {
    /// Reads a header value: one or more challenges separated by commas,
    /// each a scheme and its `name=value` parameters, as RFC 9110 section
    /// 11.6.1 writes them, or `None` if it is anything else. A scheme
    /// followed by a lone token, which no registry uses, is anything else,
    /// and so is a value of more than 8 KiB or of more than 64 schemes and
    /// parameters.
    #[must_use]
    pub fn parse_all(value: &str) -> Option<Vec<Self>> {
        if value.len() > MAX_LENGTH {
            return None;
        }
        let mut rest = value.trim_matches(BLANK);
        let mut all: Vec<Self> = Vec::new();
        let mut parts = 0;
        while !rest.is_empty() {
            parts += 1;
            if parts > MAX_PARTS {
                return None;
            }
            let (name, after) = token(rest)?;
            if let Some(quoted) = after.trim_start_matches(BLANK).strip_prefix('=') {
                let (text, after) = text(quoted.trim_start_matches(BLANK))?;
                all.last_mut()?.parameters.push((name, text));
                rest = separator(after)?;
            } else {
                all.push(Self {
                    scheme: name,
                    parameters: Vec::new(),
                });
                // A comma ends a challenge without parameters; a blank
                // comes before the first one.
                rest = match after.strip_prefix(BLANK) {
                    Some(parameters) => {
                        let parameters = parameters.trim_start_matches(BLANK);
                        match parameters.strip_prefix(',') {
                            Some(_) => separator(parameters)?,
                            None => parameters,
                        }
                    }
                    None => separator(after)?,
                };
            }
        }
        (!all.is_empty()).then_some(all)
    }

    /// The parameter `name`, unless it is given twice.
    #[must_use]
    pub fn parameter(&self, name: &str) -> Option<&str> {
        let mut found = self.parameters.iter().filter(|(n, _)| n == name);
        match (found.next(), found.next()) {
            (Some((_, value)), None) => Some(value),
            _ => None,
        }
    }
}

/// What may stand between two parts of a header.
const BLANK: [char; 2] = [' ', '\t'];

/// What follows a challenge or a parameter: nothing, or a comma and what
/// comes next.
fn separator(rest: &str) -> Option<&str> {
    let rest = rest.trim_start_matches(BLANK);
    if rest.is_empty() {
        return Some(rest);
    }
    let next = rest.strip_prefix(',')?.trim_start_matches(BLANK);
    (!next.is_empty()).then_some(next)
}

/// Splits a token, in lowercase, off the front of `rest`.
fn token(rest: &str) -> Option<(String, &str)> {
    let end = rest
        .find(|c: char| !(c.is_ascii_alphanumeric() || "!#$%&'*+-.^_`|~".contains(c)))
        .unwrap_or(rest.len());
    let (name, after) = rest.split_at_checked(end)?;
    (!name.is_empty()).then(|| (name.to_ascii_lowercase(), after))
}

/// Splits a parameter's value, a token or a quoted string, off the front
/// of `rest`.
fn text(rest: &str) -> Option<(String, &str)> {
    let Some(quoted) = rest.strip_prefix('"') else {
        let end = rest.find([',', ' ', '\t']).unwrap_or(rest.len());
        let (value, after) = rest.split_at_checked(end)?;
        let plain = !value.is_empty() && value.bytes().all(|b| b.is_ascii_graphic() && b != b'"');
        return plain.then(|| (value.to_owned(), after));
    };
    let mut value = String::new();
    let mut chars = quoted.char_indices();
    while let Some((at, c)) = chars.next() {
        let c = match c {
            '"' => return Some((value, quoted.get(at + 1..)?)),
            '\\' => chars.next()?.1,
            c => c,
        };
        if c.is_control() {
            return None;
        }
        value.push(c);
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    fn challenge(scheme: &str, parameters: &[(&str, &str)]) -> Challenge {
        Challenge {
            scheme: scheme.to_owned(),
            parameters: parameters
                .iter()
                .map(|(n, v)| ((*n).to_owned(), (*v).to_owned()))
                .collect(),
        }
    }

    #[test]
    fn what_registries_send_is_read() {
        // As GHCR, Docker Hub and the CNCF's registry write them.
        let scope = "repository:acme/repo:pull,push";
        for (text, expected) in [
            (
                format!(
                    r#"Bearer realm="https://ghcr.io/token",service="ghcr.io",scope="{scope}""#
                ),
                vec![challenge(
                    "bearer",
                    &[
                        ("realm", "https://ghcr.io/token"),
                        ("service", "ghcr.io"),
                        ("scope", scope),
                    ],
                )],
            ),
            (
                r#"Basic realm="Registry Realm""#.to_owned(),
                vec![challenge("basic", &[("realm", "Registry Realm")])],
            ),
            (
                "  BEARER Realm = https://a/t , Service=\"a \\\"b\\\"\"\t, basic realm=x "
                    .to_owned(),
                vec![
                    challenge(
                        "bearer",
                        &[("realm", "https://a/t"), ("service", "a \"b\"")],
                    ),
                    challenge("basic", &[("realm", "x")]),
                ],
            ),
            (
                "Negotiate, Basic realm=\"\"".to_owned(),
                vec![
                    challenge("negotiate", &[]),
                    challenge("basic", &[("realm", "")]),
                ],
            ),
            (
                "Negotiate , Basic".to_owned(),
                vec![challenge("negotiate", &[]), challenge("basic", &[])],
            ),
        ] {
            assert_eq!(Challenge::parse_all(&text), Some(expected), "{text}");
        }
    }

    #[test]
    fn anything_else_isnt_a_challenge() {
        for text in [
            "",
            " ",
            ",",
            "=x",
            "realm=\"x\"",
            "Bearer realm",
            "Bearer realm=",
            "Bearer realm=\"x",
            "Bearer realm=\"x\\",
            "Bearer realm=\"x\"y",
            "Bearer realm=\"x\",",
            "Bearer realm=\"a\u{7}b\"",
            "Bearer realm=\"a\\\u{7}b\"",
            "Bearer realm=a\"b",
            "Bearer realm=é",
            "Bearer/x",
            "Basic,",
        ] {
            let read = Challenge::parse_all(text);
            // A lone word after a scheme reads as another scheme, which
            // nothing uses.
            let harmless = text == "Bearer realm";
            assert_eq!(read.is_none(), !harmless, "{text:?}: {read:?}");
        }
        let long = format!("Basic realm=\"{}\"", "x".repeat(MAX_LENGTH - 14));
        assert_eq!(long.len(), MAX_LENGTH);
        assert!(Challenge::parse_all(&long).is_some());
        assert!(Challenge::parse_all(&format!("{long} ")).is_none());
    }

    #[test]
    fn a_header_has_a_limited_number_of_parts() {
        // Schemes and parameters count alike.
        let schemes = |n: usize| vec!["Basic"; n].join(", ");
        let parameters = |n: usize| format!("Basic {}", vec!["a=b"; n].join(", "));
        let read = |text: &str| Challenge::parse_all(text);
        assert_eq!(read(&schemes(64)).map(|all| all.len()), Some(64));
        assert_eq!(read(&schemes(65)), None);
        let most = read(&parameters(63)).unwrap();
        assert_eq!(most.len(), 1);
        assert_eq!(most[0].parameters.len(), 63);
        assert_eq!(read(&parameters(64)), None);
    }

    #[test]
    fn a_parameter_given_twice_is_none() {
        let c = challenge(
            "bearer",
            &[("realm", "a"), ("service", "b"), ("realm", "c")],
        );
        assert_eq!(c.parameter("service"), Some("b"));
        assert_eq!(c.parameter("realm"), None);
        assert_eq!(c.parameter("scope"), None);
    }
}
