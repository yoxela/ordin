// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 The Ordin Authors

use proptest::prelude::*;

use super::*;

fn parsed(text: &str) -> Uri {
    text.parse().unwrap()
}

fn refused(text: &str) -> String {
    match text.parse::<Uri>() {
        Err(Error::Uri(why)) => why,
        other => panic!("{text:?} gave {other:?}"),
    }
}

#[test]
fn a_uri_names_a_token_and_a_key() {
    let uri = parsed(
        "pkcs11:token=ordin%20root;manufacturer=Yubico%20%28www.yubico.com%29;serial=1234;\
         model=YubiHSM;object=root-1;id=%01%ff",
    );
    assert_eq!(
        uri,
        Uri {
            token: Some("ordin root".into()),
            manufacturer: Some("Yubico (www.yubico.com)".into()),
            serial: Some("1234".into()),
            model: Some("YubiHSM".into()),
            object: Some("root-1".into()),
            id: Some(vec![1, 0xff]),
        }
    );
    assert_eq!(
        uri.to_string(),
        "pkcs11:token=ordin%20root;manufacturer=Yubico%20(www.yubico.com);serial=1234;\
         model=YubiHSM;object=root-1;id=%01%FF"
    );
    assert_eq!(format!("{uri:?}"), format!("Uri({uri})"));
    assert_eq!(parsed("pkcs11:id=%aB").id, Some(vec![0xab]));
    assert_eq!(
        parsed("pkcs11:object=a:b[c]@d!e$f'g(h)i*j+k,l=m&n-o.p_q~r"),
        Uri {
            object: Some("a:b[c]@d!e$f'g(h)i*j+k,l=m&n-o.p_q~r".into()),
            ..Uri::default()
        }
    );
    assert_eq!(
        parsed("pkcs11:object=a:b[c]@d!e$f'g(h)i*j+k,l=m&n-o.p_q~r").to_string(),
        "pkcs11:object=a:b[c]@d!e$f'g(h)i*j+k,l%3Dm%26n-o.p_q~r"
    );
    assert_eq!(
        parsed("pkcs11:object=%C3%A9t%C3%A9").object.as_deref(),
        Some("été")
    );
}

#[test]
fn a_uri_names_the_tokens_whose_fields_it_gives() {
    let any = parsed("pkcs11:object=k");
    assert!(any.names_token("a", "b", "c", "d"));
    let uri = parsed("pkcs11:token=a;manufacturer=b;model=c;serial=d;object=k");
    assert!(uri.names_token("a", "b", "c", "d"));
    assert!(!uri.names_token("x", "b", "c", "d"));
    assert!(!uri.names_token("a", "x", "c", "d"));
    assert!(!uri.names_token("a", "b", "x", "d"));
    assert!(!uri.names_token("a", "b", "c", "x"));
    assert!(!uri.names_token("a ", "b", "c", "d"));
    assert!(parsed("pkcs11:serial=d;id=%01").names_token("z", "z", "z", "d"));
}

#[test]
fn what_a_uri_may_not_say_is_refused() {
    let long = format!("pkcs11:object={}", "a".repeat(MAX_URI));
    let query = "a key's PKCS#11 URI takes no query: give the PIN at the prompt or with \
                 --pin-file, and the module with --pkcs11-module";
    for (text, why) in [
        (
            long.as_str(),
            format!("a key's PKCS#11 URI is over {MAX_URI} bytes"),
        ),
        (
            "object=k",
            "a key's PKCS#11 URI starts with \"pkcs11:\"".into(),
        ),
        (
            "PKCS11:object=k",
            "a key's PKCS#11 URI starts with \"pkcs11:\"".into(),
        ),
        ("pkcs11:object=k?pin-value=1234", query.into()),
        ("pkcs11:object=k?module-path=/x.so", query.into()),
        ("pkcs11:object=k?", query.into()),
        (
            "pkcs11:object=k#x",
            "a key's PKCS#11 URI takes no fragment".into(),
        ),
        (
            "pkcs11:",
            "a key's PKCS#11 URI has \"\", which isn't name=value".into(),
        ),
        (
            "pkcs11:object=k;",
            "a key's PKCS#11 URI has \"\", which isn't name=value".into(),
        ),
        (
            "pkcs11:object",
            "a key's PKCS#11 URI has \"object\", which isn't name=value".into(),
        ),
        (
            "pkcs11:object=k;type=private",
            "a key's PKCS#11 URI has the attribute \"type\"; only token, manufacturer, \
             serial, model, object and id are taken"
                .into(),
        ),
        (
            "pkcs11:object=k;pin-value=1",
            "a key's PKCS#11 URI has the attribute \"pin-value\"; only token, manufacturer, \
             serial, model, object and id are taken"
                .into(),
        ),
        (
            "pkcs11:Object=k",
            "a key's PKCS#11 URI has the attribute \"Object\"; only token, manufacturer, \
             serial, model, object and id are taken"
                .into(),
        ),
        (
            "pkcs11:object=a b",
            "a key's PKCS#11 URI has object=\"a b\", which isn't encoded as RFC 7512 says".into(),
        ),
        (
            "pkcs11:object=a/b",
            "a key's PKCS#11 URI has object=\"a/b\", which isn't encoded as RFC 7512 says".into(),
        ),
        (
            "pkcs11:object=%4",
            "a key's PKCS#11 URI has object=\"%4\", which isn't encoded as RFC 7512 says".into(),
        ),
        (
            "pkcs11:object=%",
            "a key's PKCS#11 URI has object=\"%\", which isn't encoded as RFC 7512 says".into(),
        ),
        (
            "pkcs11:object=%g0",
            "a key's PKCS#11 URI has object=\"%g0\", which isn't encoded as RFC 7512 says".into(),
        ),
        (
            "pkcs11:object=%0g",
            "a key's PKCS#11 URI has object=\"%0g\", which isn't encoded as RFC 7512 says".into(),
        ),
        (
            "pkcs11:object=é",
            "a key's PKCS#11 URI has object=\"é\", which isn't encoded as RFC 7512 says".into(),
        ),
        (
            "pkcs11:object=",
            "a key's PKCS#11 URI gives object as 0 bytes; it takes 1 to 256".into(),
        ),
        (
            "pkcs11:id=",
            "a key's PKCS#11 URI gives id as 0 bytes; it takes 1 to 256".into(),
        ),
        (
            "pkcs11:object=k;object=l",
            "a key's PKCS#11 URI has object twice".into(),
        ),
        (
            "pkcs11:id=%01;id=%01",
            "a key's PKCS#11 URI has id twice".into(),
        ),
        (
            "pkcs11:token=a;token=a;id=%01",
            "a key's PKCS#11 URI has token twice".into(),
        ),
        (
            "pkcs11:object=%ff",
            "a key's PKCS#11 URI gives object as bytes that aren't UTF-8 text".into(),
        ),
        (
            "pkcs11:object=a%0ab",
            "a key's PKCS#11 URI gives object as bytes that aren't UTF-8 text".into(),
        ),
        (
            "pkcs11:serial=%7f;id=%01",
            "a key's PKCS#11 URI gives serial as bytes that aren't UTF-8 text".into(),
        ),
        (
            "pkcs11:token=ordin",
            "a key's PKCS#11 URI names no key: give its object (label), its id, or both".into(),
        ),
    ] {
        assert_eq!(refused(text), why, "{text:?}");
    }
}

#[test]
fn each_attribute_has_its_fields_size() {
    for (name, max) in [
        ("token", 32),
        ("manufacturer", 32),
        ("serial", 16),
        ("model", 16),
        ("object", 256),
        ("id", 256),
    ] {
        let fits = format!("pkcs11:{name}={};object=x;id=x", "a".repeat(max));
        let fits = fits.replacen(";object=x", "", usize::from(name == "object"));
        let fits = fits.replacen(";id=x", "", usize::from(name == "id"));
        assert!(fits.parse::<Uri>().is_ok(), "{fits}");
        let over = format!("pkcs11:{name}=%41{};object=x", "a".repeat(max));
        let over = over.replacen(";object=x", "", usize::from(name == "object"));
        assert_eq!(
            refused(&over),
            format!(
                "a key's PKCS#11 URI gives {name} as {} bytes; it takes 1 to {max}",
                max + 1
            )
        );
    }
    let at_most = format!("pkcs11:object={}", "a".repeat(MAX_URI - 14));
    assert_eq!(at_most.len(), MAX_URI);
    assert_eq!(
        refused(&at_most),
        "a key's PKCS#11 URI gives object as 2034 bytes; it takes 1 to 256"
    );
}

fn text() -> impl Strategy<Value = Option<String>> {
    proptest::option::of("[ -~é]{1,8}")
}

proptest! {
    #[test]
    fn a_uri_reads_back_as_it_writes(
        token in text(),
        manufacturer in text(),
        serial in text(),
        model in text(),
        object in text(),
        id in proptest::option::of(proptest::collection::vec(any::<u8>(), 1..8)),
    ) {
        prop_assume!(object.is_some() || id.is_some());
        let uri = Uri { token, manufacturer, serial, model, object, id };
        let text = uri.to_string();
        prop_assert_eq!(text.parse::<Uri>(), Ok(uri.clone()));
        prop_assert!(text.bytes().all(|b| b.is_ascii_graphic()));
    }

    #[test]
    fn no_text_makes_a_uri_panic(text in "pkcs11:[ -~]{0,64}") {
        let _ = text.parse::<Uri>();
    }
}
