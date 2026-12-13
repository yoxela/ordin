// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 The Ordin Authors

//! Keys on a real PKCS#11 token: SoftHSM, which CI installs. These tests
//! need it, and fail without it rather than pass unchecked: install
//! `softhsm2`, or name its module in `ORDIN_TEST_SOFTHSM`.
//!
//! SoftHSM finds its tokens through `SOFTHSM2_CONF`, which a test can't
//! set for itself, so each test runs again as a child of this test binary
//! with its own configuration and an empty directory of tokens.

#[cfg(test)]
mod tokens {
    use std::env;
    use std::fs;
    use std::path::{Path, PathBuf};
    use std::process::Command;

    use cryptoki::context::{CInitializeArgs, CInitializeFlags, Pkcs11};
    use cryptoki::mechanism::Mechanism;
    use cryptoki::object::{Attribute, AttributeType, KeyType, ObjectClass};
    use cryptoki::session::{Session, UserType};
    use cryptoki::types::AuthPin;
    use ordin_pkcs11::{Error, Kind, Module, Uri};
    use ordin_sign::RolePublicKey;
    use zeroize::Zeroizing;

    /// The environment variable that names SoftHSM's module.
    const MODULE_ENV: &str = "ORDIN_TEST_SOFTHSM";

    /// Where Debian and Ubuntu install it.
    const MODULE: &str = "/usr/lib/softhsm/libsofthsm2.so";

    /// The environment variable that tells a child which test it runs.
    const CHILD: &str = "ORDIN_PKCS11_TEST_CHILD";

    const PIN: &str = "1234-ordin";
    const SO_PIN: &str = "so-5678";

    fn module_path() -> PathBuf {
        let path = env::var_os(MODULE_ENV).map_or_else(|| PathBuf::from(MODULE), PathBuf::from);
        assert!(
            path.exists(),
            "SoftHSM's module isn't at {}: install softhsm2, or name it in {MODULE_ENV}",
            path.display()
        );
        path
    }

    /// Runs `body` as the test `name`, in a child process whose SoftHSM keeps
    /// its tokens in a new directory.
    fn softhsm(name: &str, body: fn()) {
        if env::var(CHILD).as_deref() == Ok(name) {
            body();
            return;
        }
        let dir = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).unwrap();
        let tokens = dir.path().join("tokens");
        fs::create_dir(&tokens).unwrap();
        let conf = dir.path().join("softhsm2.conf");
        fs::write(
            &conf,
            format!(
                "directories.tokendir = {}\nobjectstore.backend = file\nlog.level = ERROR\n",
                tokens.display()
            ),
        )
        .unwrap();
        let out = Command::new(env::current_exe().unwrap())
            .args([name, "--exact", "--nocapture", "--test-threads=1"])
            .env("SOFTHSM2_CONF", &conf)
            .env(CHILD, name)
            .output()
            .unwrap();
        let stdout = String::from_utf8_lossy(&out.stdout);
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(out.status.success(), "{stdout}\n{stderr}");
        assert!(
            stdout.contains("1 passed"),
            "the test didn't run:\n{stdout}"
        );
    }

    macro_rules! softhsm_test {
    ($name:ident, $body:block) => {
        #[test]
        fn $name() {
            fn body() $body
            softhsm(concat!("tokens::", stringify!($name)), body);
        }
    };
}

    /// Sets tokens and keys up directly, before Ordin loads the module: the
    /// module is finalized when this returns.
    fn setup(f: impl FnOnce(&Pkcs11)) {
        let context = Pkcs11::new(module_path()).unwrap();
        context
            .initialize(CInitializeArgs::new(CInitializeFlags::OS_LOCKING_OK))
            .unwrap();
        f(&context);
        context.finalize().unwrap();
    }

    /// Makes a token labelled `label`, with the user PIN [`PIN`].
    fn token(context: &Pkcs11, label: &str) {
        let slot = context
            .get_all_slots()
            .unwrap()
            .into_iter()
            .find(|s| {
                context
                    .get_token_info(*s)
                    .is_ok_and(|t| !t.token_initialized())
            })
            .unwrap();
        let so = AuthPin::from(SO_PIN);
        context.init_token(slot, &so, label).unwrap();
        let session = context.open_rw_session(slot).unwrap();
        session.login(UserType::So, Some(&so)).unwrap();
        session.init_pin(&AuthPin::from(PIN)).unwrap();
    }

    /// A session on the token labelled `label`, logged in as its user.
    fn session(context: &Pkcs11, label: &str) -> Session {
        let slot = context
            .get_slots_with_initialized_token()
            .unwrap()
            .into_iter()
            .find(|s| context.get_token_info(*s).unwrap().label() == label)
            .unwrap();
        let session = context.open_rw_session(slot).unwrap();
        session
            .login(UserType::User, Some(&AuthPin::from(PIN)))
            .unwrap();
        session
    }

    /// Makes a P-256 key pair directly, with these attributes added to the
    /// private key's and to the public key's.
    fn raw_p256(session: &Session, private: &[Attribute], public: &[Attribute]) {
        let mut pub_template = vec![
            Attribute::Token(true),
            Attribute::Verify(true),
            Attribute::EcParams(vec![
                0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07,
            ]),
        ];
        pub_template.extend_from_slice(public);
        let mut priv_template = vec![Attribute::Token(true), Attribute::Private(true)];
        priv_template.extend_from_slice(private);
        session
            .generate_key_pair(&Mechanism::EccKeyPairGen, &pub_template, &priv_template)
            .unwrap();
    }

    fn load() -> Module {
        Module::load(&module_path()).unwrap()
    }

    fn uri(text: &str) -> Uri {
        text.parse().unwrap()
    }

    fn pin(_: &str) -> Result<Zeroizing<String>, String> {
        Ok(Zeroizing::new(PIN.to_owned()))
    }

    fn generate(module: &Module, at: &str, kind: Kind) -> RolePublicKey {
        module.generate(&uri(at), kind, &mut pin).unwrap()
    }

    fn key_error(module: &Module, at: &str) -> Error {
        module.key(&uri(at), &mut pin).unwrap_err()
    }

    softhsm_test!(an_ed25519_key_made_on_a_token_signs_there, {
        setup(|c| token(c, "ordin"));
        let module = load();
        assert_eq!(module.path(), fs::canonicalize(module_path()).unwrap());
        assert_eq!(
            format!("{module:?}"),
            format!("Module({})", module.path().display())
        );
        let public = generate(&module, "pkcs11:token=ordin;object=root-1", Kind::Ed25519);
        assert!(matches!(public, RolePublicKey::Ed25519(_)));
        let mut asked = Vec::new();
        let key = module
            .key(&uri("pkcs11:object=root-1"), &mut |label: &str| {
                asked.push(label.to_owned());
                pin(label)
            })
            .unwrap();
        assert_eq!(asked, ["ordin"]);
        assert_eq!(key.public_key(), public);
        assert_eq!(key.uri(), &uri("pkcs11:object=root-1"));
        assert_eq!(
            format!("{key:?}"),
            format!("TokenKey(pkcs11:object=root-1, {public})")
        );
        let message = br#"{"signed":{"_type":"root"}}"#;
        let sig = key.sign(message).unwrap();
        assert_eq!(sig.len(), 64);
        assert!(public.verifies_tuf(message, &sig));
        assert!(!public.verifies_tuf(b"{}", &sig));
        // Ed25519 signs the same message the same way every time.
        assert_eq!(key.sign(message).unwrap(), sig);
    });

    softhsm_test!(a_p256_key_made_on_a_token_signs_there_in_der, {
        setup(|c| token(c, "ordin"));
        let module = load();
        let public = generate(&module, "pkcs11:object=targets-1;id=%0a%0b", Kind::P256);
        assert!(matches!(public, RolePublicKey::P256(_)));
        let key = module.key(&uri("pkcs11:id=%0A%0B"), &mut pin).unwrap();
        assert_eq!(key.public_key(), public);
        let message = br#"{"signed":{"_type":"targets"}}"#;
        let sig = key.sign(message).unwrap();
        assert_eq!(sig[0], 0x30);
        assert!(public.verifies_tuf(message, &sig));
        assert!(!public.verifies_tuf(b"{}", &sig));
        // ECDSA's signatures differ each time, and each verifies.
        let again = key.sign(message).unwrap();
        assert_ne!(again, sig);
        assert!(public.verifies_tuf(message, &again));
    });

    softhsm_test!(a_key_signs_after_its_module_is_dropped, {
        setup(|c| token(c, "ordin"));
        let module = load();
        let public = generate(&module, "pkcs11:object=k", Kind::Ed25519);
        let key = module.key(&uri("pkcs11:object=k"), &mut pin).unwrap();
        drop(module);
        assert!(public.verifies_tuf(b"{}", &key.sign(b"{}").unwrap()));
        drop(key);
        // The module was finalized with its last key, so it loads again.
        let module = load();
        let key = module.key(&uri("pkcs11:object=k"), &mut pin).unwrap();
        assert_eq!(key.public_key(), public);
    });

    softhsm_test!(a_module_is_finalized_with_its_last_key, {
        setup(|c| token(c, "ordin"));
        // A handle of its own keeps the library loaded, so what the module
        // leaves initialized stays so, whether or not unloading the library
        // would reset it. It is only initialized once the module is gone.
        let held = Pkcs11::new(module_path()).unwrap();
        let args = || CInitializeArgs::new(CInitializeFlags::OS_LOCKING_OK);
        let module = load();
        let public = generate(&module, "pkcs11:object=k", Kind::Ed25519);
        let key = module.key(&uri("pkcs11:object=k"), &mut pin).unwrap();
        drop(module);
        // The key still needs the module.
        assert!(held.initialize(args()).is_err());
        assert!(public.verifies_tuf(b"{}", &key.sign(b"{}").unwrap()));
        drop(key);
        held.initialize(args()).unwrap();
        held.finalize().unwrap();
    });

    softhsm_test!(a_key_made_by_ordin_can_never_leave_the_token, {
        setup(|c| token(c, "ordin"));
        let module = load();
        generate(&module, "pkcs11:object=ed", Kind::Ed25519);
        generate(&module, "pkcs11:object=p", Kind::P256);
        drop(module);
        setup(|c| {
            let session = session(c, "ordin");
            for label in ["ed", "p"] {
                let found = session
                    .find_objects(&[
                        Attribute::Class(ObjectClass::PRIVATE_KEY),
                        Attribute::Label(label.as_bytes().to_vec()),
                    ])
                    .unwrap();
                assert_eq!(found.len(), 1);
                let attributes = session
                    .get_attributes(
                        found[0],
                        &[
                            AttributeType::Token,
                            AttributeType::Private,
                            AttributeType::Sensitive,
                            AttributeType::Extractable,
                            AttributeType::NeverExtractable,
                            AttributeType::AlwaysSensitive,
                            AttributeType::Sign,
                        ],
                    )
                    .unwrap();
                assert_eq!(
                    attributes,
                    [
                        Attribute::Token(true),
                        Attribute::Private(true),
                        Attribute::Sensitive(true),
                        Attribute::Extractable(false),
                        Attribute::NeverExtractable(true),
                        Attribute::AlwaysSensitive(true),
                        Attribute::Sign(true),
                    ]
                );
                let public = session
                    .find_objects(&[
                        Attribute::Class(ObjectClass::PUBLIC_KEY),
                        Attribute::Label(label.as_bytes().to_vec()),
                    ])
                    .unwrap();
                assert_eq!(public.len(), 1);
                let attributes = session
                    .get_attributes(public[0], &[AttributeType::Token, AttributeType::Verify])
                    .unwrap();
                assert_eq!(
                    attributes,
                    [Attribute::Token(true), Attribute::Verify(true)]
                );
            }
        });
    });

    softhsm_test!(a_new_key_gets_a_random_id_and_takes_no_label_or_id_twice, {
        setup(|c| token(c, "ordin"));
        let module = load();
        generate(&module, "pkcs11:object=a", Kind::Ed25519);
        generate(&module, "pkcs11:object=b", Kind::Ed25519);
        generate(&module, "pkcs11:object=c;id=%01", Kind::P256);
        let held = "the token holds a key with the label or ID";
        for (at, why) in [
            (
                "pkcs11:object=a",
                format!("{held} pkcs11:object=a gives already"),
            ),
            (
                "pkcs11:object=d;id=%01",
                format!("{held} pkcs11:object=d;id=%01 gives already"),
            ),
            (
                "pkcs11:id=%02",
                "pkcs11:id=%02 gives no object, the new key's label".into(),
            ),
        ] {
            assert_eq!(
                module.generate(&uri(at), Kind::P256, &mut pin),
                Err(Error::Key(why))
            );
        }
        drop(module);
        setup(|c| {
            let session = session(c, "ordin");
            let mut ids = Vec::new();
            for label in ["a", "b"] {
                let found = session
                    .find_objects(&[
                        Attribute::Class(ObjectClass::PRIVATE_KEY),
                        Attribute::Label(label.as_bytes().to_vec()),
                    ])
                    .unwrap();
                let id = session
                    .get_attributes(found[0], &[AttributeType::Id])
                    .unwrap();
                let [Attribute::Id(id)] = id.as_slice() else {
                    panic!("{id:?}")
                };
                assert_eq!(id.len(), 16);
                ids.push(id.clone());
            }
            assert_ne!(ids[0], ids[1]);
        });
    });

    softhsm_test!(the_pin_is_asked_for_and_checked, {
        setup(|c| token(c, "ordin"));
        let module = load();
        generate(&module, "pkcs11:object=k", Kind::Ed25519);
        drop(module);
        // A new module, so the token isn't logged in to from before.
        let module = load();
        let at = uri("pkcs11:object=k");
        let refused = module
            .key(&at, &mut |_: &str| Ok(Zeroizing::new("wrong".to_owned())))
            .unwrap_err();
        assert_eq!(
            refused,
            Error::Pin("the token \"ordin\" refused the PIN".into())
        );
        let empty = module
            .key(&at, &mut |_: &str| Ok(Zeroizing::new(String::new())))
            .unwrap_err();
        assert_eq!(empty, Error::Pin("a PIN can't be empty".into()));
        let none = module
            .key(&at, &mut |_: &str| Err("no terminal to ask on".to_owned()))
            .unwrap_err();
        assert_eq!(none, Error::Pin("no terminal to ask on".into()));
        assert!(module.key(&at, &mut pin).is_ok());
    });

    softhsm_test!(a_uri_must_name_one_token, {
        setup(|c| {
            token(c, "a");
            token(c, "b");
        });
        let module = load();
        generate(&module, "pkcs11:token=a;object=k", Kind::Ed25519);
        generate(&module, "pkcs11:token=b;object=k", Kind::Ed25519);
        assert_eq!(
        key_error(&module, "pkcs11:object=k"),
        Error::Token(
            "2 tokens could be the one pkcs11:object=k names; name it with token=, serial= or both"
                .into()
        )
    );
        assert_eq!(
            key_error(&module, "pkcs11:token=c;object=k"),
            Error::Token("no token is the one pkcs11:token=c;object=k names".into())
        );
        assert_eq!(
            key_error(&module, "pkcs11:token=a;model=other;object=k"),
            Error::Token("no token is the one pkcs11:token=a;model=other;object=k names".into())
        );
        let a = module
            .key(
                &uri("pkcs11:token=a;manufacturer=SoftHSM%20project;model=SoftHSM%20v2;object=k"),
                &mut pin,
            )
            .unwrap();
        let b = module
            .key(&uri("pkcs11:token=b;object=k"), &mut pin)
            .unwrap();
        assert_ne!(a.public_key(), b.public_key());
    });

    softhsm_test!(a_uri_must_name_one_key, {
        setup(|c| token(c, "ordin"));
        let module = load();
        let one = generate(&module, "pkcs11:object=k;id=%01", Kind::Ed25519);
        drop(module);
        setup(|c| {
            // A second key with the same label, which Ordin wouldn't make.
            let session = session(c, "ordin");
            let label = Attribute::Label(b"k".to_vec());
            let id = Attribute::Id(vec![2]);
            raw_p256(
                &session,
                &[
                    Attribute::Sensitive(true),
                    Attribute::Extractable(false),
                    Attribute::Sign(true),
                    label.clone(),
                    id.clone(),
                ],
                &[label, id],
            );
        });
        let module = load();
        assert_eq!(
            key_error(&module, "pkcs11:object=k"),
            Error::Key(
                "2 keys on the token could be the one pkcs11:object=k names; \
             name it with object=, id= or both"
                    .into()
            )
        );
        assert_eq!(
            key_error(&module, "pkcs11:object=missing"),
            Error::Key("no key on the token is the one pkcs11:object=missing names".into())
        );
        assert_eq!(
            key_error(&module, "pkcs11:object=k;id=%03"),
            Error::Key("no key on the token is the one pkcs11:object=k;id=%03 names".into())
        );
        let first = module
            .key(&uri("pkcs11:object=k;id=%01"), &mut pin)
            .unwrap();
        assert_eq!(first.public_key(), one);
        let second = module.key(&uri("pkcs11:id=%02"), &mut pin).unwrap();
        assert!(matches!(second.public_key(), RolePublicKey::P256(_)));
    });

    softhsm_test!(a_key_the_token_would_let_out_is_refused, {
        setup(|c| {
            token(c, "ordin");
            let session = session(c, "ordin");
            for (label, sensitive, extractable) in [
                ("extractable", true, true),
                ("not-sensitive", false, false),
                ("both", false, true),
                ("kept", true, false),
            ] {
                let label = Attribute::Label(label.as_bytes().to_vec());
                let id = Attribute::Id(label_id(&label));
                raw_p256(
                    &session,
                    &[
                        Attribute::Sensitive(sensitive),
                        Attribute::Extractable(extractable),
                        Attribute::Sign(true),
                        label.clone(),
                        id.clone(),
                    ],
                    &[label, id],
                );
            }
        });
        let module = load();
        for label in ["extractable", "not-sensitive", "both"] {
            assert_eq!(
                key_error(&module, &format!("pkcs11:object={label}")),
                Error::Key(format!(
                    "pkcs11:object={label} is a key the token would let out; Ordin signs only \
                 with a key that is sensitive and not extractable"
                ))
            );
        }
        assert!(module.key(&uri("pkcs11:object=kept"), &mut pin).is_ok());
    });

    /// An ID for a key from its label, so each key in a test has its own.
    fn label_id(label: &Attribute) -> Vec<u8> {
        let Attribute::Label(label) = label else {
            unreachable!()
        };
        label.clone()
    }

    softhsm_test!(a_key_that_isnt_one_ordin_signs_with_is_refused, {
        setup(|c| {
            token(c, "ordin");
            let session = session(c, "ordin");
            let kept = [Attribute::Sensitive(true), Attribute::Extractable(false)];
            // A key that won't sign.
            let label = Attribute::Label(b"no-sign".to_vec());
            let mut private = kept.to_vec();
            private.extend([
                Attribute::Sign(false),
                label.clone(),
                Attribute::Id(vec![1]),
            ]);
            raw_p256(&session, &private, &[label, Attribute::Id(vec![1])]);
            // A key without an ID.
            let label = Attribute::Label(b"no-id".to_vec());
            let mut private = kept.to_vec();
            private.extend([Attribute::Sign(true), label.clone()]);
            raw_p256(&session, &private, &[label]);
            // A key whose public key is gone.
            let label = Attribute::Label(b"no-public".to_vec());
            let mut private = kept.to_vec();
            private.extend([Attribute::Sign(true), label.clone(), Attribute::Id(vec![3])]);
            raw_p256(&session, &private, &[label.clone(), Attribute::Id(vec![3])]);
            let public = session
                .find_objects(&[Attribute::Class(ObjectClass::PUBLIC_KEY), label])
                .unwrap();
            session.destroy_object(public[0]).unwrap();
            // An RSA key.
            let label = Attribute::Label(b"rsa".to_vec());
            let mut private = kept.to_vec();
            private.extend([
                Attribute::Token(true),
                Attribute::Sign(true),
                label.clone(),
                Attribute::Id(vec![4]),
            ]);
            session
                .generate_key_pair(
                    &Mechanism::RsaPkcsKeyPairGen,
                    &[
                        Attribute::Token(true),
                        Attribute::ModulusBits(2048.into()),
                        label,
                        Attribute::Id(vec![4]),
                    ],
                    &private,
                )
                .unwrap();
            // A P-256 key whose public key says another curve.
            let label = Attribute::Label(b"p384".to_vec());
            let mut private = kept.to_vec();
            private.extend([
                Attribute::Token(true),
                Attribute::Sign(true),
                label.clone(),
                Attribute::Id(vec![5]),
            ]);
            session
                .generate_key_pair(
                    &Mechanism::EccKeyPairGen,
                    &[
                        Attribute::Token(true),
                        Attribute::EcParams(vec![0x06, 0x05, 0x2b, 0x81, 0x04, 0x00, 0x22]),
                        label,
                        Attribute::Id(vec![5]),
                    ],
                    &private,
                )
                .unwrap();
        });
        let module = load();
        for (label, why) in [
            (
                "no-sign",
                "pkcs11:object=no-sign is a key the token won't sign with".to_owned(),
            ),
            (
                "no-id",
                "pkcs11:object=no-id is a key without an ID, so its public key can't be found"
                    .into(),
            ),
            (
                "no-public",
                "no key on the token is the public key of pkcs11:object=no-public".into(),
            ),
            (
                "rsa",
                format!(
                    "pkcs11:object=rsa is a key of type {}; Ordin signs with Ed25519 or ECDSA P-256 keys",
                    KeyType::RSA
                ),
            ),
            (
                "p384",
                "pkcs11:object=p384: its EC key isn't on P-256".into(),
            ),
        ] {
            assert_eq!(
                key_error(&module, &format!("pkcs11:object={label}")),
                Error::Key(why),
                "{label}"
            );
        }
    });

    softhsm_test!(the_token_is_asked_to_log_in_once_per_module, {
        setup(|c| token(c, "ordin"));
        let module = load();
        generate(&module, "pkcs11:object=a", Kind::Ed25519);
        generate(&module, "pkcs11:object=b", Kind::P256);
        drop(module);
        let module = load();
        let mut asked = 0;
        let mut counted = |label: &str| {
            asked += 1;
            pin(label)
        };
        let a = module.key(&uri("pkcs11:object=a"), &mut counted).unwrap();
        let b = module.key(&uri("pkcs11:object=b"), &mut counted).unwrap();
        assert_eq!(asked, 1);
        assert!(a.public_key().verifies_tuf(b"{}", &a.sign(b"{}").unwrap()));
        assert!(b.public_key().verifies_tuf(b"{}", &b.sign(b"{}").unwrap()));
    });

    #[test]
    fn every_test_here_needs_softhsm() {
        let path: &Path = &module_path();
        assert!(path.is_absolute());
    }
}
