// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 The Ordin Authors

//! `/etc/ordin/repository.toml` (ORD-430). Any text is either refused at a
//! line and column inside it with a one-line message, or read as
//! repositories that keep the file's rules: the URLs a repository may be
//! read from, a SHA-256 pin, at most `MAX_MIRRORS` URLs, and credential
//! files only beneath `/etc/ordin/auth`, of the kind its URL takes.

#![no_main]

use std::path::{Component, Path};

use libfuzzer_sys::fuzz_target;
use ordin_config::{AUTH_DIR, Login, MAX_MIRRORS, MAX_SIZE, Repositories};
use ordin_core::{Algorithm, Digest};

fn url(url: &str) {
    assert!(
        url.starts_with("https://") || url.starts_with("oci://"),
        "{url:?}"
    );
    assert!(url.bytes().all(|b| b.is_ascii_graphic()), "{url:?}");
    assert!(!url.contains(['?', '#']), "{url:?}");
}

fn urls(own: &str, pin: &Digest, mirrors: &[String]) {
    url(own);
    mirrors.iter().for_each(|m| url(m));
    assert_eq!(pin.algorithm(), Algorithm::Sha256);
    assert!(mirrors.len() < MAX_MIRRORS);
    assert!(!mirrors.iter().any(|m| m == own));
}

fn credential(path: &Path) {
    let Ok(below) = path.strip_prefix(AUTH_DIR) else {
        panic!("{path:?} isn't beneath {AUTH_DIR}");
    };
    assert!(below.components().all(|c| matches!(c, Component::Normal(_))));
    assert!(below.components().next().is_some(), "{path:?}");
}

fuzz_target!(|data: &[u8]| {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    match Repositories::parse(text) {
        Ok(r) => {
            assert!(text.len() <= MAX_SIZE);
            assert_eq!(Repositories::parse(text).ok().as_ref(), Some(&r));
            let own = &r.repository;
            urls(&own.url, &own.pin, &own.mirrors);
            match &own.login {
                None => {}
                Some(Login::Web { token, client }) => {
                    assert!(own.url.starts_with("https://"));
                    assert!(token.is_some() || client.is_some());
                    token.iter().for_each(|t| credential(t));
                    client.iter().for_each(|(cert, key)| {
                        credential(cert);
                        credential(key);
                    });
                }
                Some(Login::Registry { user, password }) => {
                    assert!(own.url.starts_with("oci://"));
                    assert!(!user.is_empty() && !user.contains(':'));
                    credential(password);
                }
            }
            if let Some(updates) = &r.updates {
                urls(&updates.url, &updates.pin, &updates.mirrors);
                assert_ne!(updates.url, own.url);
            }
        }
        Err(e) => {
            let lines = text.matches('\n').count() + 1;
            assert!((1..=lines).contains(&e.line), "line {} of {lines}", e.line);
            assert!(e.column >= 1, "column {}", e.column);
            assert!(!e.message.contains('\n'), "{:?}", e.message);
        }
    }
});
