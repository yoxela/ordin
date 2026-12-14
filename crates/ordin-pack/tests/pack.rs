// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 The Ordin Authors

//! Rung 0 end to end (ORD-120): real directories packed into `.ordin`
//! files, read back with the `tar` crate and serde_json.

#[cfg(test)]
mod packing {
    use std::collections::{BTreeMap, BTreeSet};
    use std::fs::{self, FileTimes, Permissions};
    use std::io::Read;
    use std::os::unix::fs::{PermissionsExt, symlink};
    use std::path::Path;
    use std::time::{Duration, SystemTime};

    use ordin_archive::{Options as WriteOptions, Source, media};
    use ordin_core::{Arch, Digest, Facet};
    use ordin_manifest::{Manifest, Merge};
    use ordin_pack::{
        Output, OwnerOverride, PackError, PackOptions, Packed, RootSource, UpdateOf, pack,
    };
    use ordin_tree::chunk::{ChunkIndex, ChunkParams};
    use ordin_tree::{Kind, Tree, TreePath};
    use serde_json::Value;
    use tempfile::TempDir;

    /// The error and each cause after it, as `ordin` prints them.
    fn chain(e: &dyn std::error::Error) -> String {
        let mut text = e.to_string();
        let mut next = e.source();
        while let Some(cause) = next {
            text.push_str(": ");
            text.push_str(&cause.to_string());
            next = cause.source();
        }
        text
    }

    fn temp() -> TempDir {
        tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).unwrap()
    }

    fn p(path: &str) -> TreePath {
        path.parse().unwrap()
    }

    fn write(root: &Path, path: &str, bytes: &[u8], mode: u32) {
        let at = root.join(path);
        fs::create_dir_all(at.parent().unwrap()).unwrap();
        fs::write(&at, bytes).unwrap();
        fs::set_permissions(&at, Permissions::from_mode(mode)).unwrap();
    }

    fn mkdir(root: &Path, path: &str) {
        let at = root.join(path);
        fs::create_dir_all(&at).unwrap();
        fs::set_permissions(&at, Permissions::from_mode(0o755)).unwrap();
    }

    /// Text large enough to be cut into chunks at the small settings.
    fn big() -> Vec<u8> {
        (0..400)
            .flat_map(|i| format!("line {i} of a large file, {}\n", i * 7919 % 1000).into_bytes())
            .collect()
    }

    /// An install root with a program, a setuid helper, config, state, a
    /// seed, docs, debug info and a large file. `reversed` creates
    /// everything in the opposite order, so directory order differs.
    fn root(at: &Path, reversed: bool) {
        let mut steps: Vec<Box<dyn Fn()>> = vec![
            Box::new(|| write(at, "usr/bin/hello", b"#!/bin/sh\necho hello\n", 0o755)),
            Box::new(|| write(at, "usr/bin/helper", b"helper\n", 0o4755)),
            Box::new(|| write(at, "bin/legacy", b"legacy\n", 0o755)),
            Box::new(|| write(at, "etc/hello.conf", b"greeting=hi\n", 0o644)),
            Box::new(|| mkdir(at, "var/lib/hello")),
            Box::new(|| write(at, "var/lib/hello/seed.db", b"seed\n", 0o644)),
            Box::new(|| write(at, "usr/share/doc/hello/README", b"Says hello.\n", 0o644)),
            Box::new(|| write(at, "usr/lib/debug/hello.debug", b"debug\n", 0o644)),
            Box::new(|| write(at, "usr/lib/hello/big", &big(), 0o644)),
        ];
        if reversed {
            steps.reverse();
        }
        for step in steps {
            step();
        }
    }

    fn options(root: &Path) -> PackOptions {
        PackOptions {
            root: root.to_path_buf(),
            name: "hello".parse().unwrap(),
            version: "2.12-1".parse().unwrap(),
            arch: Some(Arch::X86_64),
            summary: "Prints a friendly greeting".to_owned(),
            description: None,
            homepage: None,
            license: "MIT".to_owned(),
            presentation: ordin_manifest::Presentation::Informational,
            license_texts: BTreeMap::from([("MIT".to_owned(), b"MIT License\n".to_vec())]),
            owners: vec![
                "/usr/bin/helper=root:wheel"
                    .parse::<OwnerOverride>()
                    .unwrap(),
            ],
            setuid: BTreeSet::from([p("/usr/bin/helper")]),
            prefixes: Vec::new(),
            chunking: ChunkParams::new(64, 256, 1024, 256, 1).unwrap(),
            write: WriteOptions {
                level: 3,
                threads: std::num::NonZeroUsize::new(2).unwrap(),
            },
            signer: None,
            commit: None,
            declared: ordin_recipe::Declared::default(),
            update_of: None,
        }
    }

    fn pk(options: &PackOptions, out: &Path) -> Result<Packed, PackError> {
        pack(options, &Output::File(out.to_path_buf()))
    }

    fn packed(options: &PackOptions, out: &Path) -> (Packed, Vec<u8>) {
        let packed = pk(options, out).unwrap();
        (packed, fs::read(out).unwrap())
    }

    /// The archive's blobs by layer, as (media type, facet, bytes).
    fn layers(file: &[u8]) -> Vec<(String, Option<String>, Vec<u8>)> {
        let mut archive = tar::Archive::new(file);
        let blobs: BTreeMap<String, Vec<u8>> = archive
            .entries()
            .unwrap()
            .map(|e| {
                let mut e = e.unwrap();
                let name = e.path().unwrap().to_string_lossy().into_owned();
                let mut bytes = Vec::new();
                e.read_to_end(&mut bytes).unwrap();
                (name, bytes)
            })
            .collect();
        let blob = |d: &Value| {
            let hex = d["digest"]
                .as_str()
                .unwrap()
                .strip_prefix("sha256:")
                .unwrap();
            blobs[&format!("blobs/sha256/{hex}")].clone()
        };
        let index: Value = serde_json::from_slice(&blobs["index.json"]).unwrap();
        let image: Value = serde_json::from_slice(&blob(&index["manifests"][0])).unwrap();
        image["layers"]
            .as_array()
            .unwrap()
            .iter()
            .map(|l| {
                (
                    l["mediaType"].as_str().unwrap().to_owned(),
                    l["annotations"]["com.ordinpm.facet"]
                        .as_str()
                        .map(str::to_owned),
                    blob(l),
                )
            })
            .collect()
    }

    /// Every file of every facet, rebuilt from the package's packs.
    fn rebuilt(file: &[u8]) -> BTreeMap<String, Vec<u8>> {
        let layers = layers(file);
        let one = |media: &str| {
            layers
                .iter()
                .find(|(m, _, _)| m == media)
                .map(|(_, _, b)| b.clone())
                .unwrap()
        };
        let facet = |media: &str| -> BTreeMap<String, Vec<u8>> {
            layers
                .iter()
                .filter(|(m, _, _)| m == media)
                .map(|(_, f, b)| (f.clone().unwrap(), b.clone()))
                .collect()
        };
        let (index, _) = ChunkIndex::from_canonical_bytes(&one(media::CHUNK_INDEX)).unwrap();
        let (trees, tables, packs) = (
            facet(media::TREE),
            facet(media::PACK_TABLE),
            facet(media::CHUNK_PACK),
        );
        let mut files = BTreeMap::new();
        for (name, tree) in &trees {
            let (tree, _) = Tree::from_canonical_bytes(tree).unwrap();
            let table: Value = serde_json::from_slice(&tables[name]).unwrap();
            let frames: BTreeMap<Digest, (usize, usize)> = table["chunks"]
                .as_array()
                .unwrap()
                .iter()
                .map(|c| {
                    let offset = c["offset"].as_u64().unwrap() as usize;
                    let length = c["length"].as_u64().unwrap() as usize;
                    (
                        c["digest"].as_str().unwrap().parse().unwrap(),
                        (offset, offset + length),
                    )
                })
                .collect();
            for e in tree.entries() {
                let Kind::File(f) = &e.kind else { continue };
                let mut bytes = Vec::new();
                for chunk in index.chunks_of(&f.content, f.size).unwrap() {
                    let (from, to) = frames[&chunk.digest];
                    bytes.extend(
                        zstd::bulk::decompress(&packs[name][from..to], chunk.length as usize)
                            .unwrap(),
                    );
                }
                files.insert(e.path.to_string(), bytes);
            }
        }
        files
    }

    #[test]
    fn an_install_root_becomes_a_package() {
        let dir = temp();
        root(&dir.path().join("root"), false);
        let out = dir.path().join("hello.ordin");
        let (packed, file) = packed(&options(&dir.path().join("root")), &out);
        let m = &packed.manifest;
        assert_eq!(packed.written.package, m.digest().unwrap());
        assert_eq!(packed.written.size, file.len() as u64);
        assert_eq!(m.license.spdx, "MIT");
        assert_eq!(m.license.texts["MIT"], Digest::blake3(b"MIT License\n"));

        let facets: Vec<(String, bool)> = m
            .facets
            .iter()
            .map(|(f, e)| (f.to_string(), e.default))
            .collect();
        assert_eq!(
            facets,
            [
                ("debug".to_owned(), false),
                ("doc".to_owned(), true),
                ("runtime".to_owned(), true)
            ]
        );
        // Config, state and the declared setuid file.
        let config: Vec<(String, String, Merge)> = m
            .declares
            .config
            .iter()
            .map(|c| (c.default.to_string(), c.target.to_string(), c.merge))
            .collect();
        assert_eq!(
            config,
            [(
                "/usr/share/ordin/defaults/hello/hello.conf".to_owned(),
                "/etc/hello.conf".to_owned(),
                Merge::ThreeWay
            )]
        );
        let state = m.state.as_ref().unwrap();
        assert_eq!(state.paths[0].path.to_string(), "/var/lib/hello");
        assert_eq!(state.seeds[0].path.to_string(), "/var/lib/hello/seed.db");
        let setuid: Vec<String> = m.declares.setuid.iter().map(ToString::to_string).collect();
        assert_eq!(setuid, ["/usr/bin/helper"]);
        assert!(packed.warnings.is_empty(), "{:?}", packed.warnings);

        // The file is readable by everyone, and nothing else is left.
        let mode = fs::metadata(&out).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o644);
        let names: Vec<String> = fs::read_dir(dir.path())
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();
        assert_eq!(names, ["hello.ordin", "root"]);

        // Every file comes back, from where the layout moved it.
        let files = rebuilt(&file);
        let expect = BTreeMap::from([
            (
                "/usr/bin/hello".to_owned(),
                b"#!/bin/sh\necho hello\n".to_vec(),
            ),
            ("/usr/bin/helper".to_owned(), b"helper\n".to_vec()),
            ("/usr/bin/legacy".to_owned(), b"legacy\n".to_vec()),
            ("/usr/lib/debug/hello.debug".to_owned(), b"debug\n".to_vec()),
            ("/usr/lib/hello/big".to_owned(), big()),
            (
                "/usr/share/doc/hello/README".to_owned(),
                b"Says hello.\n".to_vec(),
            ),
            (
                "/usr/share/ordin/defaults/hello/hello.conf".to_owned(),
                b"greeting=hi\n".to_vec(),
            ),
            (
                "/usr/share/ordin/seeds/hello/var/lib/hello/seed.db".to_owned(),
                b"seed\n".to_vec(),
            ),
        ]);
        assert_eq!(files, expect);
        // The manifest in the file is the one returned.
        let (_, _, bytes) = &layers(&file)[0];
        assert_eq!(Manifest::from_signed_bytes(bytes).unwrap().0, *m);
    }

    #[test]
    fn the_same_root_gives_the_same_file_wherever_and_whenever_it_was_made() {
        let dir = temp();
        let (a, b) = (dir.path().join("a/root"), dir.path().join("b/elsewhere"));
        root(&a, false);
        root(&b, true);
        let old = SystemTime::UNIX_EPOCH + Duration::from_secs(1_000_000);
        for e in fs::read_dir(b.join("usr/bin")).unwrap() {
            let f = fs::File::options()
                .write(true)
                .open(e.unwrap().path())
                .unwrap();
            f.set_times(FileTimes::new().set_modified(old).set_accessed(old))
                .unwrap();
        }
        let (pa, fa) = packed(&options(&a), &dir.path().join("a.ordin"));
        let (pb, fb) = packed(&options(&b), &dir.path().join("b.ordin"));
        assert_eq!(pa.written, pb.written);
        assert_eq!(fa, fb);
    }

    #[test]
    fn an_existing_file_is_replaced_and_a_failed_write_leaves_it() {
        let dir = temp();
        root(&dir.path().join("root"), false);
        let out = dir.path().join("hello.ordin");
        fs::write(&out, b"old").unwrap();
        let mut o = options(&dir.path().join("root"));
        let (_, file) = packed(&o, &out);
        assert_ne!(file, b"old");

        // A level the writer refuses fails after the temporary file is made.
        fs::write(&out, b"old").unwrap();
        o.write.level = 0;
        let e = pk(&o, &out).unwrap_err();
        assert_eq!(e.to_string(), "the zstd level 0 is outside 1 to 22");
        assert_eq!(fs::read(&out).unwrap(), b"old");
        assert_eq!(
            fs::read_dir(dir.path()).unwrap().count(),
            2,
            "no temporary file left"
        );
    }

    #[test]
    fn noassertion_needs_no_text() {
        let dir = temp();
        root(&dir.path().join("root"), false);
        let mut o = options(&dir.path().join("root"));
        o.license = "NOASSERTION".to_owned();
        o.license_texts.clear();
        let (p, file) = packed(&o, &dir.path().join("x.ordin"));
        assert!(p.manifest.license.texts.is_empty());
        assert!(layers(&file).iter().all(|(m, _, _)| m != media::LICENSE));
    }

    #[test]
    fn licenses_must_match_their_texts() {
        let dir = temp();
        root(&dir.path().join("root"), false);
        let out = dir.path().join("x.ordin");
        let mut o = options(&dir.path().join("root"));
        o.license = "MIT AND".to_owned();
        assert!(
            pk(&o, &out)
                .unwrap_err()
                .to_string()
                .starts_with("the license \"MIT AND\": ")
        );
        o.license = "MIT OR Apache-2.0".to_owned();
        let e = pk(&o, &out).unwrap_err();
        assert!(matches!(&e, PackError::MissingLicenseText(id) if id == "Apache-2.0"));
        assert_eq!(e.to_string(), "the license Apache-2.0 has no text");
        o.license = "NONE".to_owned();
        assert_eq!(
            pk(&o, &out).unwrap_err().to_string(),
            "a text was given for MIT, which the license NONE doesn't name"
        );
        assert!(!out.exists());
    }

    #[test]
    fn declared_setuid_files_must_be_setuid_files_in_the_package() {
        let dir = temp();
        root(&dir.path().join("root"), false);
        let out = dir.path().join("x.ordin");
        let mut o = options(&dir.path().join("root"));
        o.setuid.insert(p("/usr/bin/hello"));
        assert_eq!(
            pk(&o, &out).unwrap_err().to_string(),
            "/usr/bin/hello: declared setuid or setgid, but the file is neither"
        );
        o.setuid = BTreeSet::from([p("/usr/bin/helper"), p("/usr/bin/missing")]);
        assert_eq!(
            pk(&o, &out).unwrap_err().to_string(),
            "/usr/bin/missing: declared setuid or setgid, but no file in the package came from it"
        );
        // A directory came from somewhere, but isn't a setuid file.
        o.setuid = BTreeSet::from([p("/usr/share")]);
        assert_eq!(
            pk(&o, &out).unwrap_err().to_string(),
            "/usr/share: declared setuid or setgid, but the file is neither"
        );
        // Undeclared, it is packed with a warning.
        o.setuid.clear();
        let (p, _) = packed(&o, &out);
        assert!(p.manifest.declares.setuid.is_empty());
        assert_eq!(p.warnings.len(), 1);
        assert_eq!(p.warnings[0].path.as_str(), "/usr/bin/helper");
    }

    #[test]
    fn the_output_must_be_outside_the_install_root() {
        let dir = temp();
        let r = dir.path().join("root");
        root(&r, false);
        let o = options(&r);
        for out in [r.join("x.ordin"), r.join("usr/x.ordin")] {
            let e = pk(&o, &out).unwrap_err();
            assert!(matches!(e, PackError::OutputInsideRoot { .. }), "{e}");
            assert!(!out.exists());
        }
        // Through a symlink to the root, too.
        symlink(&r, dir.path().join("link")).unwrap();
        let e = pk(&o, &dir.path().join("link/x.ordin")).unwrap_err();
        assert!(
            e.to_string().ends_with(&format!(
                "the package can't be written inside the directory it packs ({})",
                r.display()
            )),
            "{e}"
        );
        // A missing output directory or root.
        let e = pk(&o, &dir.path().join("missing/x.ordin")).unwrap_err();
        assert!(matches!(e, PackError::Output { .. }), "{e}");
        let e = pk(
            &options(&dir.path().join("nothing")),
            &dir.path().join("x.ordin"),
        )
        .unwrap_err();
        assert!(matches!(e, PackError::Root { .. }), "{e}");
    }

    #[test]
    fn any_one_kind_of_state_is_declared() {
        let dir = temp();
        type Make = fn(&Path);
        let cases: [(&str, Make); 4] = [
            ("paths", |r| mkdir(r, "var/lib/hello")),
            ("files", |r| write(r, "var/lib/empty", b"", 0o644)),
            ("seeds", |r| write(r, "var/lib/seed", b"seed\n", 0o644)),
            ("none", |r| mkdir(r, "var/lib")),
        ];
        for (name, make) in cases {
            let r = dir.path().join(name);
            write(&r, "usr/bin/x", b"x", 0o755);
            make(&r);
            let mut o = options(&r);
            o.setuid.clear();
            o.owners.clear();
            let (p, _) = packed(&o, &dir.path().join(format!("{name}.ordin")));
            let state = p.manifest.state.as_ref();
            let counts = state.map(|s| (s.paths.len(), s.files.len(), s.seeds.len()));
            let expected = match name {
                "paths" => Some((1, 0, 0)),
                "files" => Some((0, 1, 0)),
                "seeds" => Some((0, 0, 1)),
                _ => None,
            };
            assert_eq!(counts, expected, "{name}");
        }
    }

    #[test]
    fn a_manifest_that_breaks_a_rule_is_refused_before_writing() {
        let dir = temp();
        root(&dir.path().join("root"), false);
        let mut o = options(&dir.path().join("root"));
        o.summary = String::new();
        let out = dir.path().join("x.ordin");
        let e = pk(&o, &out).unwrap_err();
        assert!(matches!(e, PackError::Manifest(_)), "{e}");
        assert!(e.to_string().starts_with("the manifest: summary"), "{e}");
        assert!(!out.exists());
    }

    #[test]
    fn an_output_directory_that_cant_be_written_is_an_error() {
        let dir = temp();
        root(&dir.path().join("root"), false);
        let ro = dir.path().join("ro");
        fs::create_dir(&ro).unwrap();
        fs::set_permissions(&ro, Permissions::from_mode(0o555)).unwrap();
        let out = ro.join("x.ordin");
        let packed = pk(&options(&dir.path().join("root")), &out);
        // Writable again before anything can fail, so it can be removed.
        fs::set_permissions(&ro, Permissions::from_mode(0o755)).unwrap();
        let e = packed.unwrap_err();
        assert_eq!(
            chain(&e),
            format!("{}: Permission denied (os error 13)", out.display())
        );
        assert!(matches!(e, PackError::Output { .. }));
        assert_eq!(fs::read_dir(&ro).unwrap().count(), 0);
    }

    #[test]
    fn walk_layout_and_facet_errors_are_passed_on() {
        let dir = temp();
        let r = dir.path().join("root");
        write(&r, "srv/x", b"x", 0o644);
        let mut o = options(&r);
        o.setuid.clear();
        o.owners.clear();
        let e = pk(&o, &dir.path().join("x.ordin")).unwrap_err();
        assert!(matches!(e, PackError::Layout(_)), "{e}");
        fs::remove_dir_all(r.join("srv")).unwrap();
        write(&r, "usr/bin/x", b"x", 0o644);
        o.owners = vec!["/usr/nothing=root:root".parse().unwrap()];
        let e = pk(&o, &dir.path().join("x.ordin")).unwrap_err();
        assert!(matches!(e, PackError::Walk(_)), "{e}");
    }

    /// [`options`] for an update at `level` on the package `base`.
    fn update_options(root: &Path, base: &Path, level: u32) -> PackOptions {
        PackOptions {
            update_of: Some(UpdateOf::read(base, level).unwrap()),
            ..options(root)
        }
    }

    #[test]
    fn an_update_is_made_only_on_its_base_and_only_of_what_changed() {
        let tmp = temp();
        let r = tmp.path().join("root");
        root(&r, false);
        let base = tmp.path().join("base.ordin");
        pk(&options(&r), &base).unwrap();
        let refused = |options: &PackOptions| -> String {
            let e = pk(options, &tmp.path().join("u.ordin")).unwrap_err();
            e.to_string()
        };
        // Its level is 1 or more.
        let e = UpdateOf::read(&base, 0).unwrap_err();
        assert!(matches!(e, PackError::Base { .. }), "{e}");
        // Nothing changed.
        assert_eq!(
            refused(&update_options(&r, &base, 1)),
            "nothing changed since hello 2.12-1, so there is no update to make"
        );
        // One file changed: it, with the directories above it.
        write(&r, "usr/bin/hello", b"#!/bin/sh\necho hello again\n", 0o755);
        let one = tmp.path().join("u1.ordin");
        let made = pk(&update_options(&r, &base, 1), &one).unwrap();
        let m = &made.manifest;
        assert_eq!(m.kind, ordin_manifest::Kind::Update);
        assert_eq!(m.version.to_string(), "2.12-1+u1");
        assert!(m.removes.is_empty());
        assert_eq!(
            m.facets.keys().map(ToString::to_string).collect::<Vec<_>>(),
            ["runtime"]
        );
        assert_eq!(m.facets[&Facet::runtime()].size, 27);
        // Only removed: an empty tree, and what it removes.
        write(&r, "usr/bin/hello", b"#!/bin/sh\necho hello\n", 0o755);
        fs::remove_file(r.join("bin/legacy")).unwrap();
        let made = pk(&update_options(&r, &base, 2), &tmp.path().join("u2.ordin")).unwrap();
        let removes: Vec<String> = made
            .manifest
            .removes
            .values()
            .flatten()
            .map(ToString::to_string)
            .collect();
        assert!(
            removes.iter().any(|p| p.ends_with("/legacy")),
            "{removes:?}"
        );
        assert_eq!(made.manifest.facets.len(), 1);
        // Its name, version and architecture are the base's.
        for (change, says) in [
            (
                PackOptions {
                    name: "other".parse().unwrap(),
                    ..update_options(&r, &base, 1)
                },
                "it is hello 2.12-1, but the update is given as other 2.12-1",
            ),
            (
                PackOptions {
                    version: "2.12-2".parse().unwrap(),
                    ..update_options(&r, &base, 1)
                },
                "it is hello 2.12-1, but the update is given as hello 2.12-2",
            ),
            (
                PackOptions {
                    arch: Some(Arch::Aarch64),
                    ..update_options(&r, &base, 1)
                },
                "the base is for x86_64, but the files are for aarch64",
            ),
        ] {
            assert!(refused(&change).ends_with(says), "{says}");
        }
        // An update is no base.
        let e = UpdateOf::read(&one, 1).unwrap_err();
        assert!(
            e.to_string().ends_with("hello 2.12-1+u1 is an update; an update is made on its base, which has no update level"),
            "{e}"
        );
    }

    fn source_of(root: &Path, origins: &[(&str, &str)]) -> RootSource {
        let origins = origins.iter().map(|(a, b)| (p(a), p(b))).collect();
        RootSource::new(root, origins).unwrap()
    }

    fn file_entry() -> ordin_tree::File {
        let d = ordin_tree::file_digests(&b""[..]).unwrap();
        ordin_tree::File {
            mode: ordin_tree::FILE_MODE,
            owner: ordin_core::Account::root(),
            group: ordin_core::Account::root(),
            size: d.size,
            content: d.content,
            fsverity: d.fsverity,
            xattrs: ordin_tree::Xattrs::new(),
            capabilities: None,
        }
    }

    fn read(s: &mut RootSource, path: &str) -> std::io::Result<Vec<u8>> {
        let mut bytes = Vec::new();
        s.open(&p(path), &file_entry())?.read_to_end(&mut bytes)?;
        Ok(bytes)
    }

    #[test]
    fn the_source_reads_files_where_they_came_from() {
        let dir = temp();
        write(dir.path(), "bin/x", b"x", 0o644);
        write(dir.path(), "top", b"top", 0o644);
        let mut s = source_of(dir.path(), &[("/usr/bin/x", "/bin/x")]);
        assert_eq!(read(&mut s, "/usr/bin/x").unwrap(), b"x");
        assert_eq!(read(&mut s, "/top").unwrap(), b"top");
        assert!(RootSource::new(&dir.path().join("top"), BTreeMap::new()).is_err());
    }

    #[test]
    fn the_source_never_follows_a_symlink_or_reads_a_fifo() {
        let dir = temp();
        let outside = temp();
        write(outside.path(), "secret", b"secret", 0o644);
        write(dir.path(), "usr/bin/x", b"x", 0o644);
        let mut s = source_of(dir.path(), &[]);
        // The file swapped for a symlink.
        fs::remove_file(dir.path().join("usr/bin/x")).unwrap();
        symlink(outside.path().join("secret"), dir.path().join("usr/bin/x")).unwrap();
        assert!(read(&mut s, "/usr/bin/x").is_err());
        // A directory on the way swapped for a symlink.
        fs::remove_dir_all(dir.path().join("usr")).unwrap();
        symlink(outside.path(), dir.path().join("usr")).unwrap();
        assert!(read(&mut s, "/usr/secret").is_err());
        // A FIFO, which would block a reader.
        fs::remove_file(dir.path().join("usr")).unwrap();
        mkdir(dir.path(), "usr");
        rustix::fs::mknodat(
            rustix::fs::CWD,
            dir.path().join("usr/fifo"),
            rustix::fs::FileType::Fifo,
            rustix::fs::Mode::from_raw_mode(0o644),
            0,
        )
        .unwrap();
        assert_eq!(
            read(&mut s, "/usr/fifo").unwrap_err().to_string(),
            "it is a FIFO now, not a regular file"
        );
        // A file where a directory was.
        write(dir.path(), "usr/notdir", b"", 0o644);
        assert!(read(&mut s, "/usr/notdir/x").is_err());
        // A directory where a file was.
        assert_eq!(
            read(&mut s, "/usr").unwrap_err().to_string(),
            "it is a directory now, not a regular file"
        );
    }

    #[test]
    fn facets_follow_the_classification() {
        let dir = temp();
        root(&dir.path().join("root"), false);
        let (p, _) = packed(
            &options(&dir.path().join("root")),
            &dir.path().join("x.ordin"),
        );
        let debug = Facet::debug();
        assert!(!p.manifest.facets[&debug].default);
        assert!(p.notes.is_empty());
    }

    // What a recipe declares (ORD-121).

    /// What the recipe in these tests declares, beside what the root
    /// shows.
    const RECIPE: &str = r#"format = 1
[package]
requires = ["file:/usr/bin/sh", "cap:greeter >= 1"]
provides = ["cap:hello = 2"]
conflicts = ["goodbye"]
recommends = ["hello-doc"]
supplements = ["cap:greeter"]

[[user]]
name = "hello"
[[group]]
name = "hello"
[[unit]]
name = "hello.service"
preset = "enable"
[[unit]]
name = "hello@tty1.service"
preset = "disable"
[[setting]]
name = "greeting"
type = "string"
default = "hi"

[state]
version = 1
obsolete = ["/var/lib/hello/old"]
[[state.path]]
path = "/var/lib/hello"
class = "data"
owner = "hello:hello"
mode = "0750"
[[state.path]]
path = "/var/cache/hello"
class = "cache"
[[state.file]]
path = "/var/log/hello.log"
[[state.seed]]
path = "/var/lib/hello/extra.db"
from = "/usr/share/hello/extra.db"

[facets.doc]
extra = ["/usr/lib/hello"]
"#;

    fn declared(text: &str) -> ordin_recipe::Declared {
        ordin_recipe::parse(text).unwrap().declared
    }

    /// The fixture's root, with the files the recipe's units and seed
    /// need.
    fn declared_root(at: &Path) {
        root(at, false);
        write(
            at,
            "usr/lib/systemd/system/hello.service",
            b"[Unit]\n",
            0o644,
        );
        write(
            at,
            "usr/lib/systemd/user/hello@.service",
            b"[Unit]\n",
            0o644,
        );
        write(at, "usr/share/hello/extra.db", b"extra\n", 0o644);
    }

    fn texts<T: ToString>(items: &[T]) -> Vec<String> {
        items.iter().map(ToString::to_string).collect()
    }

    #[test]
    fn what_a_recipe_declares_is_added_to_what_is_inferred() {
        let dir = temp();
        let r = dir.path().join("root");
        declared_root(&r);
        let (plain, _) = packed(&options(&r), &dir.path().join("plain.ordin"));
        let mut o = options(&r);
        o.declared = declared(RECIPE);
        o.description = Some("Says hello, at length.".to_owned());
        o.homepage = Some("https://example.org/hello".parse().unwrap());
        o.presentation = ordin_manifest::Presentation::Accept;
        let (p, bytes) = packed(&o, &dir.path().join("x.ordin"));
        let m = &p.manifest;
        // What Packed holds is what was signed.
        let signed = Manifest::from_signed_bytes(&m.to_canonical_bytes().unwrap()).unwrap();
        assert_eq!(&signed.0, m);
        assert_eq!(signed.1, p.written.package);
        assert!(!bytes.is_empty());

        assert_eq!(m.description.as_deref(), Some("Says hello, at length."));
        assert_eq!(
            m.homepage.as_ref().unwrap().to_string(),
            "https://example.org/hello"
        );
        assert_eq!(m.license.presentation, ordin_manifest::Presentation::Accept);
        // Requirements and provides: the inferred ones and the declared
        // ones, each once, sorted.
        assert_eq!(texts(&plain.manifest.requires), ["file:/usr/bin/sh"]);
        let mut requires = texts(&plain.manifest.requires);
        requires.push("cap:greeter >= 1".to_owned());
        requires.sort();
        assert_eq!(texts(&m.requires), requires);
        let mut provides = texts(&plain.manifest.provides);
        provides.push("cap:hello = 2".to_owned());
        provides.sort();
        assert_eq!(texts(&m.provides), provides);
        assert_eq!(texts(&m.conflicts), ["goodbye"]);
        assert!(plain.manifest.conflicts.is_empty());
        assert_eq!(texts(&m.recommends), ["hello-doc"]);
        assert_eq!(texts(&m.supplements), ["cap:greeter"]);
        assert!(plain.manifest.recommends.is_empty());
        assert!(plain.manifest.supplements.is_empty());
        // Declarations, as declared.
        let d = declared(RECIPE);
        assert_eq!(m.declares.users, d.users);
        assert_eq!(m.declares.groups, d.groups);
        assert_eq!(m.declares.units, d.units);
        assert_eq!(m.settings, d.settings);
        // State: the declared path wins over the inferred one at the same
        // path, and the inferred seed stays beside the declared one.
        let inferred = plain.manifest.state.as_ref().unwrap();
        assert_eq!(
            texts(&inferred.paths.iter().map(|x| &x.path).collect::<Vec<_>>()),
            ["/var/lib/hello"]
        );
        assert_eq!(inferred.paths[0].mode, ordin_core::Mode::DIR);
        let state = m.state.as_ref().unwrap();
        assert_eq!(state.version, 1);
        assert_eq!(texts(&state.obsolete), ["/var/lib/hello/old"]);
        assert_eq!(
            state
                .paths
                .iter()
                .map(|x| (x.path.to_string(), x.mode.to_string(), x.owner.to_string()))
                .collect::<Vec<_>>(),
            [
                (
                    "/var/cache/hello".to_owned(),
                    "0755".to_owned(),
                    "root".to_owned()
                ),
                (
                    "/var/lib/hello".to_owned(),
                    "0750".to_owned(),
                    "hello".to_owned()
                ),
            ]
        );
        assert_eq!(
            texts(&state.files.iter().map(|x| &x.path).collect::<Vec<_>>()),
            ["/var/log/hello.log"]
        );
        assert_eq!(
            texts(&state.seeds.iter().map(|x| &x.path).collect::<Vec<_>>()),
            ["/var/lib/hello/extra.db", "/var/lib/hello/seed.db"]
        );
        // The facet override moved the large file to doc.
        let size = |p: &Packed, f: &str| p.manifest.facets[&f.parse::<Facet>().unwrap()].size;
        let big = big().len() as u64;
        assert_eq!(size(&p, "doc"), size(&plain, "doc") + big);
        assert_eq!(size(&p, "runtime") + big, size(&plain, "runtime"));
    }

    #[test]
    fn declared_state_alone_is_state() {
        let dir = temp();
        let r = dir.path().join("root");
        write(&r, "usr/bin/hello", b"hello\n", 0o755);
        let mut o = options(&r);
        o.owners.clear();
        o.setuid.clear();
        let (plain, _) = packed(&o, &dir.path().join("plain.ordin"));
        assert!(plain.manifest.state.is_none());
        for (recipe, version, obsolete) in [
            ("[state]\nversion = 3\n", 3, 0),
            ("[state]\nobsolete = [\"/var/lib/x\"]\n", 0, 1),
        ] {
            o.declared = declared(&format!("format = 1\n{recipe}"));
            let (p, _) = packed(&o, &dir.path().join("x.ordin"));
            let state = p.manifest.state.unwrap();
            assert_eq!((state.version, state.obsolete.len()), (version, obsolete));
            fs::remove_file(dir.path().join("x.ordin")).unwrap();
        }
    }

    #[test]
    fn a_declared_unit_or_seed_must_be_in_the_package() {
        let dir = temp();
        let r = dir.path().join("root");
        declared_root(&r);
        let fails = |recipe: &str| {
            let mut o = options(&r);
            o.declared = declared(&format!("format = 1\n{recipe}"));
            pk(&o, &dir.path().join("x.ordin")).unwrap_err()
        };
        let unit = |name: &str| format!("[[unit]]\nname = \"{name}\"\npreset = \"enable\"\n");
        let e = fails(&unit("goodbye.service"));
        assert!(matches!(e, PackError::UnitMissing { .. }), "{e:?}");
        assert_eq!(
            e.to_string(),
            "the unit goodbye.service is declared, but the package has no goodbye.service \
             in /usr/lib/systemd/system or /usr/lib/systemd/user"
        );
        // An instance needs its template; the template alone is enough.
        let e = fails(&unit("hello@tty1.socket"));
        assert_eq!(
            e.to_string(),
            "the unit hello@tty1.socket is declared, but the package has no hello@.socket \
             in /usr/lib/systemd/system or /usr/lib/systemd/user"
        );
        // A file in the right directory, but another unit's.
        let e = fails(&unit("hello.socket"));
        assert!(e.to_string().contains("has no hello.socket"), "{e}");
        let seed = |from: &str| {
            format!("[[state.seed]]\npath = \"/var/lib/hello/x.db\"\nfrom = \"{from}\"\n")
        };
        for from in ["/usr/share/hello/missing.db", "/usr/share/hello"] {
            let e = fails(&seed(from));
            assert!(matches!(e, PackError::SeedMissing { .. }), "{e:?}");
            assert_eq!(
                e.to_string(),
                format!(
                    "the seed for /var/lib/hello/x.db is copied from {from}, which isn't a file in the package"
                )
            );
        }
        // A facet override must match something.
        let e = fails("[facets.doc]\nextra = [\"/usr/lib/nothing\"]\n");
        assert!(matches!(e, PackError::Facets(_)), "{e:?}");
        assert!(!dir.path().join("x.ordin").exists());
    }
}
