// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: 2026 The Ordin Authors

use super::*;

const PIN: &str = "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
const OTHER: &str = "sha256:fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210";

fn pin(text: &str) -> Digest {
    text.parse().unwrap()
}

fn path(text: &str) -> PathBuf {
    PathBuf::from(text)
}

/// The file with `url` and `pin`, then `rest`.
fn file(url: &str, rest: &str) -> String {
    format!("url = \"{url}\"\npin = \"{PIN}\"\n{rest}")
}

fn read(text: &str) -> Repositories {
    match Repositories::parse(text) {
        Ok(r) => r,
        Err(e) => panic!("{text:?} was refused: {e}"),
    }
}

/// Refuses `text` at `line`:`column`, with a message that has `says` in it.
fn refused(text: &str, line: usize, column: usize, says: &str) {
    let e = match Repositories::parse(text) {
        Ok(r) => panic!("{text:?} was read, as {r:?}"),
        Err(e) => e,
    };
    assert!(
        e.message.contains(says),
        "{text:?}: {e} doesn't say {says:?}"
    );
    assert_eq!((e.line, e.column), (line, column), "{text:?}: {e}");
    assert!(!e.message.contains('\n'), "{e}");
}

#[test]
fn a_repository_needs_only_its_url_and_pin() {
    let r = read(&file("https://packages.example.org/yoxela/", ""));
    assert_eq!(
        r,
        Repositories {
            repository: Repository {
                url: "https://packages.example.org/yoxela/".to_owned(),
                pin: pin(PIN),
                mirrors: Vec::new(),
                login: None,
            },
            updates: None,
        }
    );
}

#[test]
fn everything_a_web_server_is_read_with() {
    let r = read(&file(
        "https://packages.example.org:8443/yoxela",
        r#"mirrors = ["https://cache.site.example:9443/yoxela/", "oci://registry.example.org/yoxela"]
token-file = "/etc/ordin/auth/token"
client-cert = "/etc/ordin/auth/tls/host.crt"
client-key = "/etc/ordin/auth/tls/host.key"

[updates]
url = "oci://registry.example.org/yoxela-updates"
pin = "sha256:fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210"
mirrors = ["https://cache.site.example:9443/yoxela-updates/"]
"#,
    ));
    assert_eq!(
        r.repository,
        Repository {
            url: "https://packages.example.org:8443/yoxela".to_owned(),
            pin: pin(PIN),
            mirrors: vec![
                "https://cache.site.example:9443/yoxela/".to_owned(),
                "oci://registry.example.org/yoxela".to_owned(),
            ],
            login: Some(Login::Web {
                token: Some(path("/etc/ordin/auth/token")),
                client: Some((
                    path("/etc/ordin/auth/tls/host.crt"),
                    path("/etc/ordin/auth/tls/host.key"),
                )),
            }),
        }
    );
    assert_eq!(
        r.updates,
        Some(Updates {
            url: "oci://registry.example.org/yoxela-updates".to_owned(),
            pin: pin(OTHER),
            mirrors: vec!["https://cache.site.example:9443/yoxela-updates/".to_owned()],
        })
    );
}

#[test]
fn a_token_or_a_certificate_alone() {
    let token = read(&file(
        "https://example.org/r",
        "token-file = \"/etc/ordin/auth/t\"\n",
    ));
    assert_eq!(
        token.repository.login,
        Some(Login::Web {
            token: Some(path("/etc/ordin/auth/t")),
            client: None,
        })
    );
    let client = read(&file(
        "https://example.org/r",
        "client-cert = \"/etc/ordin/auth/c\"\nclient-key = \"/etc/ordin/auth/k\"\n",
    ));
    assert_eq!(
        client.repository.login,
        Some(Login::Web {
            token: None,
            client: Some((path("/etc/ordin/auth/c"), path("/etc/ordin/auth/k"))),
        })
    );
}

#[test]
fn a_registry_is_read_with_a_user_and_password() {
    let r = read(&file(
        "oci://registry.example.org/yoxela",
        "registry-user = \"host-17\"\nregistry-password-file = \"/etc/ordin/auth/registry\"\n",
    ));
    assert_eq!(
        r.repository.login,
        Some(Login::Registry {
            user: "host-17".to_owned(),
            password: path("/etc/ordin/auth/registry"),
        })
    );
    assert_eq!(
        read(&file("oci://registry.example.org/yoxela", ""))
            .repository
            .login,
        None
    );
}

#[test]
fn mirrors_up_to_the_limit() {
    let urls = |n: usize| {
        (0..n)
            .map(|i| format!("\"https://m{i}.example.org/r\""))
            .collect::<Vec<_>>()
            .join(", ")
    };
    let most = read(&file(
        "https://example.org/r",
        &format!("mirrors = [{}]\n", urls(MAX_MIRRORS - 1)),
    ));
    assert_eq!(most.repository.mirrors.len(), MAX_MIRRORS - 1);
    refused(
        &file(
            "https://example.org/r",
            &format!("mirrors = [{}]\n", urls(MAX_MIRRORS)),
        ),
        3,
        11,
        "at most 64 URLs",
    );
}

#[test]
fn a_credential_path_and_user_up_to_their_limits() {
    let longest = format!("{AUTH_DIR}/{}", "t".repeat(MAX_PATH - AUTH_DIR.len() - 1));
    assert_eq!(longest.len(), MAX_PATH);
    let token = read(&file(
        "https://example.org/r",
        &format!("token-file = \"{longest}\"\n"),
    ));
    assert_eq!(
        token.repository.login,
        Some(Login::Web {
            token: Some(path(&longest)),
            client: None,
        })
    );
    refused(
        &file(
            "https://example.org/r",
            &format!("token-file = \"{longest}t\"\n"),
        ),
        3,
        14,
        "isn't a path a credential",
    );
    let user = "u".repeat(MAX_USER);
    let registry = read(&file(
        "oci://example.org/r",
        &format!("registry-user = \"{user}\"\nregistry-password-file = \"/etc/ordin/auth/p\"\n"),
    ));
    assert_eq!(
        registry.repository.login,
        Some(Login::Registry {
            user,
            password: path("/etc/ordin/auth/p"),
        })
    );
}

#[test]
fn a_file_up_to_the_limit() {
    let base = file("https://example.org/r", "");
    let padded = |len: usize| format!("{base}#{}\n", "x".repeat(len - base.len() - 2));
    assert_eq!(padded(MAX_SIZE).len(), MAX_SIZE);
    read(&padded(MAX_SIZE));
    refused(&padded(MAX_SIZE + 1), 1, 1, "65537 bytes, more than 65536");
}

#[test]
fn what_is_refused_and_where() {
    let https = |rest: &str| file("https://example.org/r", rest);
    let oci = |rest: &str| file("oci://example.org/r", rest);
    let url = |u: &str| format!("url = \"{u}\"\npin = \"{PIN}\"\n");
    let cases: Vec<(String, usize, usize, &str)> = vec![
        // The file.
        ("url = ".to_owned(), 1, 7, "not valid TOML"),
        (String::new(), 1, 1, "repository.toml needs url"),
        (format!("pin = \"{PIN}\"\n"), 1, 1, "needs url"),
        (
            "url = \"https://example.org/r\"\n".to_owned(),
            1,
            1,
            "needs pin",
        ),
        (
            https("colour = \"blue\"\n"),
            3,
            1,
            "repository.toml has no key \"colour\"; expected url, pin, mirrors",
        ),
        (https("[credentials]\n"), 3, 2, "has no key \"credentials\""),
        // URLs.
        (
            "url = 7\n".to_owned(),
            1,
            7,
            "expected a string, found an integer",
        ),
        (
            url("http://example.org/r"),
            1,
            7,
            "starts with https:// or oci://",
        ),
        (url("file:///srv/r"), 1, 7, "starts with https:// or oci://"),
        (
            url("HTTPS://example.org/r"),
            1,
            7,
            "starts with https:// or oci://",
        ),
        (url("https://"), 1, 7, "names no host"),
        (url("https:///r"), 1, 7, "names no host"),
        (url("oci://"), 1, 7, "names no host"),
        (url("https://example.org/a r"), 1, 7, "printable ASCII"),
        (url("https://exämple.org/r"), 1, 7, "printable ASCII"),
        (url("https://example.org/\\u0007"), 1, 7, "printable ASCII"),
        (
            url("https://user:secret@example.org/r"),
            1,
            7,
            "has a login in it",
        ),
        (url("oci://user@example.org/r"), 1, 7, "has a login in it"),
        (url("https://example.org/r?x=1"), 1, 7, "query or fragment"),
        (url("https://example.org/r#top"), 1, 7, "query or fragment"),
        // Pins.
        (
            "url = \"https://example.org/r\"\npin = true\n".to_owned(),
            2,
            7,
            "expected a string, found a boolean",
        ),
        (
            format!(
                "url = \"https://example.org/r\"\npin = \"{}\"\n",
                PIN.replace("sha256", "blake3")
            ),
            2,
            7,
            "isn't a root pin",
        ),
        (
            format!(
                "url = \"https://example.org/r\"\npin = \"{}\"\n",
                PIN.to_uppercase()
            ),
            2,
            7,
            "isn't a root pin",
        ),
        (
            format!(
                "url = \"https://example.org/r\"\npin = \"{}\"\n",
                &PIN[..70]
            ),
            2,
            7,
            "64 lowercase hex digits",
        ),
        (
            "url = \"https://example.org/r\"\npin = \"0123\"\n".to_owned(),
            2,
            7,
            "isn't a root pin",
        ),
        // Mirrors.
        (
            https("mirrors = \"https://m.example.org/r\"\n"),
            3,
            11,
            "expected an array of URLs, found a string",
        ),
        (https("mirrors = []\n"), 3, 11, "mirrors is empty"),
        (
            https("mirrors = [1]\n"),
            3,
            12,
            "expected a string, found an integer",
        ),
        (
            https("mirrors = [\"http://m.example.org/r\"]\n"),
            3,
            12,
            "starts with https://",
        ),
        (
            https("mirrors = [\"https://m.example.org/r\", \"https://m.example.org/r\"]\n"),
            3,
            39,
            "is listed already",
        ),
        (
            https("mirrors = [\"https://example.org/r\"]\n"),
            3,
            12,
            "is listed already",
        ),
        // Credential files.
        (https("token-file = 1\n"), 3, 14, "expected a string"),
        (
            https("token-file = \"token\"\n"),
            3,
            14,
            "isn't beneath /etc/ordin/auth",
        ),
        (
            https("token-file = \"/etc/ordin/token\"\n"),
            3,
            14,
            "isn't beneath",
        ),
        (
            https("token-file = \"/etc/ordin/authx/t\"\n"),
            3,
            14,
            "isn't beneath",
        ),
        (
            https("token-file = \"/etc//ordin/auth/t\"\n"),
            3,
            14,
            "isn't a plain path",
        ),
        (
            https("token-file = \"/etc/ordin/auth\"\n"),
            3,
            14,
            "isn't a plain path",
        ),
        (
            https("token-file = \"/etc/ordin/auth/\"\n"),
            3,
            14,
            "isn't a plain path",
        ),
        (
            https("token-file = \"/etc/ordin/auth/../shadow\"\n"),
            3,
            14,
            "isn't a plain path",
        ),
        (
            https("token-file = \"/etc/ordin/auth/a/../t\"\n"),
            3,
            14,
            "isn't a plain path",
        ),
        (
            https("token-file = \"/etc/ordin/auth/./t\"\n"),
            3,
            14,
            "isn't a plain path",
        ),
        (
            https("token-file = \"/etc/ordin/auth/t/.\"\n"),
            3,
            14,
            "isn't a plain path",
        ),
        (
            https("token-file = \"/etc/ordin/auth//t\"\n"),
            3,
            14,
            "isn't a plain path",
        ),
        (
            https("token-file = \"/etc/ordin/auth/t/\"\n"),
            3,
            14,
            "isn't a plain path",
        ),
        (
            https("token-file = \"/etc/ordin/auth/t\\n\"\n"),
            3,
            14,
            "isn't a path a credential",
        ),
        (
            https(&format!(
                "token-file = \"/etc/ordin/auth/{}\"\n",
                "t".repeat(4096)
            )),
            3,
            14,
            "isn't a path a credential",
        ),
        // What goes with what.
        (
            https("client-cert = \"/etc/ordin/auth/c\"\n"),
            3,
            15,
            "client-cert and client-key come together",
        ),
        (
            https("client-key = \"/etc/ordin/auth/k\"\n"),
            3,
            14,
            "come together",
        ),
        (
            https("registry-user = \"u\"\nregistry-password-file = \"/etc/ordin/auth/p\"\n"),
            3,
            17,
            "are for a registry, at an oci:// URL",
        ),
        (
            https("registry-password-file = \"/etc/ordin/auth/p\"\n"),
            3,
            26,
            "are for a registry",
        ),
        (
            oci("token-file = \"/etc/ordin/auth/t\"\n"),
            3,
            14,
            "are for a web server, at an https:// URL",
        ),
        (
            oci("client-key = \"/etc/ordin/auth/k\"\n"),
            3,
            14,
            "are for a web server",
        ),
        (
            oci("registry-user = \"u\"\n"),
            3,
            17,
            "registry-user and registry-password-file come together",
        ),
        (
            oci("registry-password-file = \"/etc/ordin/auth/p\"\n"),
            3,
            26,
            "come together",
        ),
        // Users.
        (
            oci("registry-user = 5\nregistry-password-file = \"/etc/ordin/auth/p\"\n"),
            3,
            17,
            "expected a string",
        ),
        (
            oci("registry-user = \"\"\nregistry-password-file = \"/etc/ordin/auth/p\"\n"),
            3,
            17,
            "isn't a user",
        ),
        (
            oci("registry-user = \"a:b\"\nregistry-password-file = \"/etc/ordin/auth/p\"\n"),
            3,
            17,
            "with no ':'",
        ),
        (
            oci("registry-user = \"a\\tb\"\nregistry-password-file = \"/etc/ordin/auth/p\"\n"),
            3,
            17,
            "isn't a user",
        ),
        (
            oci(&format!(
                "registry-user = \"{}\"\nregistry-password-file = \"/etc/ordin/auth/p\"\n",
                "u".repeat(257)
            )),
            3,
            17,
            "1 to 256 bytes",
        ),
        // The repository of updates.
        (
            https("updates = \"oci://example.org/u\"\n"),
            3,
            11,
            "expected a table, written [updates], found a string",
        ),
        (https("[updates]\n"), 3, 1, "[updates] needs url"),
        (
            https("[updates]\nurl = \"oci://example.org/u\"\n"),
            3,
            1,
            "[updates] needs pin",
        ),
        (
            https(&format!(
                "[updates]\nurl = \"https://example.org/r\"\npin = \"{OTHER}\"\n"
            )),
            4,
            7,
            "another repository than the one the packages come from",
        ),
        (
            https(&format!(
                "[updates]\nurl = \"oci://example.org/u\"\npin = \"{OTHER}\"\ntoken-file = \"/etc/ordin/auth/t\"\n"
            )),
            6,
            1,
            "[updates] has no key \"token-file\": the updates repository is read without credentials",
        ),
        (
            https(&format!(
                "[updates]\nurl = \"oci://example.org/u\"\npin = \"{OTHER}\"\nregistry-user = \"u\"\n"
            )),
            6,
            1,
            "read without credentials",
        ),
        (
            https(&format!(
                "[updates]\nurl = \"oci://example.org/u\"\npin = \"{OTHER}\"\nupdates = 1\n"
            )),
            6,
            1,
            "[updates] has no key \"updates\"; expected url, pin or mirrors",
        ),
        (
            https(&format!(
                "[updates]\nurl = \"oci://example.org/u\"\npin = \"{OTHER}\"\nmirrors = [\"oci://example.org/u\"]\n"
            )),
            6,
            12,
            "is listed already",
        ),
        (
            https("[updates]\nurl = \"ftp://example.org/u\"\n"),
            4,
            7,
            "starts with https://",
        ),
        (
            https("[updates]\nurl = \"oci://example.org/u\"\npin = \"sha256:00\"\n"),
            5,
            7,
            "isn't a root pin",
        ),
    ];
    for (text, line, column, says) in &cases {
        refused(text, *line, *column, says);
    }
}

#[test]
fn positions_count_lines_and_characters() {
    assert_eq!(position("", 0), (1, 1));
    assert_eq!(position("ab\ncd", 4), (2, 2));
    assert_eq!(position("ab\n", 3), (2, 1));
    assert_eq!(position("äb\nc", 2), (1, 2));
    // Inside a character, or past the end, counts from its start.
    assert_eq!(position("äb", 1), (1, 1));
    assert_eq!(position("ab", 99), (1, 3));
}

#[test]
fn one_of_lists_keys() {
    assert_eq!(one_of(&[]), "");
    assert_eq!(one_of(&["url"]), "url");
    assert_eq!(one_of(&["url", "pin"]), "url or pin");
    assert_eq!(one_of(&["url", "pin", "mirrors"]), "url, pin or mirrors");
}

#[test]
fn every_kind_of_value_is_named() {
    for (value, kind) in [
        ("1.5", "a float"),
        ("1979-05-27", "a date"),
        ("[]", "an array"),
        ("{}", "a table"),
    ] {
        refused(
            &format!("url = {value}\n"),
            1,
            7,
            &format!("expected a string, found {kind}"),
        );
    }
}

#[test]
fn a_url_is_reached_on_the_port_it_names_or_443() {
    for (url, wanted) in [
        ("https://example.org/r/", Some(443)),
        ("oci://registry.example.org/r", Some(443)),
        ("https://example.org", Some(443)),
        ("https://example.org:8443/r/", Some(8443)),
        ("oci://registry.example.org:5000/r", Some(5000)),
        ("https://[2001:db8::1]/r/", Some(443)),
        ("https://[2001:db8::1]:9443/r/", Some(9443)),
        ("https://example.org:1/", Some(1)),
        ("https://example.org:65535/", Some(65535)),
        ("https://example.org:0/", None),
        ("https://example.org:65536/", None),
        ("https://example.org:/", None),
        ("https://example.org:+1/", None),
        ("https://example.org:a/", None),
        ("https://[2001:db8::1/r/", None),
        ("https://[2001:db8::1]x/r/", None),
        ("https://[2001:db8::1]:/r/", None),
    ] {
        assert_eq!(port(url), wanted, "{url}");
    }
}

#[test]
fn a_repositorys_ports_are_its_own_and_its_mirrors_each_once() {
    let r = read(&format!(
        "url = \"https://example.org/r/\"\npin = \"{PIN}\"\n\
         mirrors = [\"https://cache.example.org:9443/r/\", \"oci://reg.example.org/r\"]\n\
         [updates]\nurl = \"https://updates.example.org:8443/u/\"\npin = \"{PIN}\"\n"
    ));
    assert_eq!(r.repository.ports(), [443, 9443]);
    assert_eq!(r.updates.unwrap().ports(), [8443]);
    refused(
        &file("https://example.org:99999/r/", ""),
        1,
        7,
        "has a port that isn't a number from 1 to 65535",
    );
}
