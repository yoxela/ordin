// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 The Ordin Authors

//! The client the TUF conformance suite drives (ORD-310), over
//! `ordin-tuf`'s client: `init`, `refresh` and `download`, as the suite's
//! `CLIENT-CLI.md` defines them. CI runs it against
//! `theupdateframework/tuf-conformance`; no release ships it.
//!
//! The trusted metadata is `ordin-tuf`'s trusted state, kept in
//! `--metadata-dir`. Each target is written to `--target-dir` under its
//! name with every byte but ASCII letters, digits, `-` and `_`
//! percent-encoded, so that no name can leave the directory.

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result, anyhow};
use aws_lc_rs::digest::{SHA256, digest};
use clap::{Parser, Subcommand};
use ordin_tuf::{Fetch, Fetched, Freshness, MAX_FETCH, Source, refresh, trust_root, trusted_pin};
use url::Url;

/// The command line, as the suite gives it.
#[derive(Debug, Parser)]
#[command(name = "ordin-tuf-conformance", version)]
struct Cli {
    /// Where the trusted metadata is kept.
    #[arg(long, value_name = "DIR")]
    metadata_dir: PathBuf,
    /// The repository's metadata.
    #[arg(long, value_name = "URL")]
    metadata_url: Option<Url>,
    /// A target to download, in order.
    #[arg(long = "target-name", value_name = "NAME")]
    target_names: Vec<String>,
    /// Where the targets are.
    #[arg(long, value_name = "URL")]
    target_base_url: Option<Url>,
    /// Where to write the targets downloaded.
    #[arg(long, value_name = "DIR")]
    target_dir: Option<PathBuf>,
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Trust the root file `ROOT`, fetching nothing.
    Init {
        /// The root to trust.
        root: PathBuf,
    },
    /// Refresh the top-level metadata.
    Refresh,
    /// Refresh, then download each `--target-name`.
    Download,
}

/// Fetches over HTTP.
#[derive(Debug)]
struct Http(reqwest::Client);

impl Fetch for Http {
    fn fetch<'a>(&'a self, url: &'a Url) -> Fetched<'a> {
        Box::pin(async move {
            let mut response = self
                .0
                .get(url.clone())
                .send()
                .await
                .map_err(|e| e.to_string())?;
            if response.status() == reqwest::StatusCode::NOT_FOUND {
                return Ok(None);
            }
            if !response.status().is_success() {
                return Err(format!("HTTP {}", response.status()));
            }
            if response.content_length().is_some_and(|n| n > MAX_FETCH) {
                return Err(format!("it is over {MAX_FETCH} bytes"));
            }
            let mut bytes = Vec::new();
            while let Some(chunk) = response.chunk().await.map_err(|e| e.to_string())? {
                if (bytes.len() + chunk.len()) as u64 > MAX_FETCH {
                    return Err(format!("it is over {MAX_FETCH} bytes"));
                }
                bytes.extend_from_slice(&chunk);
            }
            Ok(Some(bytes))
        })
    }
}

/// `name` as one file name: every byte but ASCII letters, digits, `-` and
/// `_` percent-encoded.
fn file_name(name: &str) -> String {
    name.bytes()
        .map(|b| {
            if b.is_ascii_alphanumeric() || b == b'-' || b == b'_' {
                char::from(b).to_string()
            } else {
                format!("%{b:02X}")
            }
        })
        .collect()
}

fn source(cli: &Cli) -> Result<Source> {
    let metadata = cli
        .metadata_url
        .clone()
        .ok_or_else(|| anyhow!("--metadata-url is needed"))?;
    // `refresh` is given no target URL; it fetches no target.
    let targets = cli
        .target_base_url
        .clone()
        .unwrap_or_else(|| metadata.clone());
    Ok(Source::remote(metadata, targets, Arc::new(http()?))?)
}

/// The fetcher: it follows no redirect, and gives up after 30 seconds.
fn http() -> Result<Http> {
    let client = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(30))
        .build()
        .context("no HTTP client")?;
    Ok(Http(client))
}

async fn run(cli: &Cli) -> Result<()> {
    let dir = &cli.metadata_dir;
    match &cli.command {
        Command::Init { root } => {
            let bytes = fs::read(root).with_context(|| root.display().to_string())?;
            trust_root(dir, &bytes)?;
        }
        Command::Refresh => {
            refresh_state(cli).await?;
        }
        Command::Download => {
            let to = cli
                .target_dir
                .as_ref()
                .ok_or_else(|| anyhow!("--target-dir is needed"))?;
            let verified = refresh_state(cli).await?;
            for name in &cli.target_names {
                download(&verified, name, to).await?;
            }
        }
    }
    Ok(())
}

async fn refresh_state(cli: &Cli) -> Result<ordin_tuf::Verified> {
    let dir = &cli.metadata_dir;
    let pin = trusted_pin(dir)?.ok_or_else(|| anyhow!("no root is trusted yet: run init"))?;
    Ok(refresh(&source(cli)?, dir, &pin, Freshness::Enforce).await?)
}

/// Downloads the target `name` into `to`, unless the file there already
/// is the one listed.
async fn download(verified: &ordin_tuf::Verified, name: &str, to: &Path) -> Result<()> {
    let listed = verified
        .listed(name)?
        .ok_or_else(|| anyhow!("{name}: no role trusted for it lists it"))?;
    let path = to.join(file_name(name));
    if let Ok(bytes) = fs::read(&path)
        && bytes.len() as u64 == listed.length
        && digest(&SHA256, &bytes).as_ref() == listed.sha256
    {
        return Ok(());
    }
    let bytes = verified
        .target(name)
        .await?
        .ok_or_else(|| anyhow!("{name}: no role trusted for it lists it"))?;
    fs::write(&path, bytes).with_context(|| path.display().to_string())?;
    Ok(())
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    let result = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .context("no async runtime")
        .and_then(|runtime| runtime.block_on(run(&cli)));
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            // Nothing useful can be done if standard error is gone.
            let _ = writeln!(std::io::stderr(), "ordin-tuf-conformance: {e:#}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use std::io::Read;
    use std::net::{TcpListener, TcpStream};

    use jiff::Timestamp;
    use ordin_sign::SecretKey;
    use ordin_tuf::{GrantsTarget, IndexTarget, InitKeys, Lifetimes, OfflineKeys, RoleKey, init};

    use super::*;

    fn runtime() -> tokio::runtime::Runtime {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
    }

    /// Serves the files under `root` over HTTP on 127.0.0.1, with four
    /// paths of its own: `/broken` answers 500, `/declared-big` declares
    /// a body over `MAX_FETCH`, `/streamed-big` sends one without
    /// declaring it, and `/exactly-max` sends `MAX_FETCH` bytes.
    fn serve(root: PathBuf) -> Url {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = Url::parse(&format!("http://{}/", listener.local_addr().unwrap())).unwrap();
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let root = root.clone();
                std::thread::spawn(move || answer(stream.unwrap(), &root));
            }
        });
        url
    }

    fn answer(mut stream: TcpStream, root: &Path) {
        let mut request = Vec::new();
        let mut byte = [0u8; 1];
        while !request.ends_with(b"\r\n\r\n") {
            if stream.read(&mut byte).unwrap() == 0 {
                return;
            }
            request.push(byte[0]);
        }
        let request = String::from_utf8(request).unwrap();
        let path = request.split(' ').nth(1).unwrap().to_owned();
        let head = |status: &str, length: Option<u64>| {
            let length = length.map_or(String::new(), |n| format!("Content-Length: {n}\r\n"));
            format!("HTTP/1.1 {status}\r\nConnection: close\r\n{length}\r\n")
        };
        let body = |stream: &mut TcpStream, mib: u64| {
            let chunk = vec![b'x'; 1 << 20];
            (0..mib).try_for_each(|_| stream.write_all(&chunk))
        };
        // The client hangs up on a body it refuses: a failed write is
        // expected then.
        let _ = match path.as_str() {
            "/broken" => stream.write_all(head("500 Internal Server Error", Some(0)).as_bytes()),
            "/declared-big" => stream.write_all(head("200 OK", Some(MAX_FETCH + 1)).as_bytes()),
            "/streamed-big" => stream
                .write_all(head("200 OK", None).as_bytes())
                .and_then(|()| body(&mut stream, (MAX_FETCH >> 20) + 1)),
            "/exactly-max" => stream
                .write_all(head("200 OK", Some(MAX_FETCH)).as_bytes())
                .and_then(|()| body(&mut stream, MAX_FETCH >> 20)),
            _ => match fs::read(root.join(path.trim_start_matches('/'))) {
                Ok(bytes) => stream
                    .write_all(head("200 OK", Some(bytes.len() as u64)).as_bytes())
                    .and_then(|()| stream.write_all(&bytes)),
                Err(_) => stream.write_all(head("404 Not Found", Some(0)).as_bytes()),
            },
        };
    }

    #[test]
    fn the_fetcher_gives_a_file_none_for_404_and_refuses_errors_and_big_bodies() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(dir.path().join("file"), b"bytes").unwrap();
        let base = serve(dir.path().to_path_buf());
        let (runtime, http) = (runtime(), http().unwrap());
        let get = |path: &str| {
            let url = base.join(path).unwrap();
            runtime.block_on(http.fetch(&url))
        };
        assert_eq!(get("file").unwrap(), Some(b"bytes".to_vec()));
        assert_eq!(get("missing").unwrap(), None);
        assert_eq!(get("broken").unwrap_err(), "HTTP 500 Internal Server Error");
        let over = format!("it is over {MAX_FETCH} bytes");
        assert_eq!(get("declared-big").unwrap_err(), over);
        assert_eq!(get("streamed-big").unwrap_err(), over);
        assert_eq!(get("exactly-max").unwrap().unwrap().len() as u64, MAX_FETCH);
        // Nothing listens on a port just let go.
        let closed = TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap();
        let url = Url::parse(&format!("http://{closed}/file")).unwrap();
        assert!(runtime.block_on(http.fetch(&url)).is_err());
    }

    const GRANTS: &[u8] = b"{\"grants\":1}";
    const FIRST: &[u8] = b"{\"first\":1}";
    const SNAPSHOT: &str = "20261206T164012Z";

    /// A repository under `at`: `metadata/` and `snapshots/`.
    fn repository(at: &Path) {
        let key = || RoleKey::new(SecretKey::generate().unwrap());
        let keys = InitKeys {
            root: OfflineKeys::one(key()),
            targets: OfflineKeys::one(key()),
            index: key(),
            snapshot: key(),
            timestamp: key(),
        };
        let (metadata, snapshots, work) =
            (at.join("metadata"), at.join("snapshots"), at.join("work"));
        for dir in [&metadata, &snapshots, &work] {
            fs::create_dir_all(dir).unwrap();
        }
        let first = IndexTarget::of(SNAPSHOT, FIRST);
        fs::write(snapshots.join(first.file_name()), FIRST).unwrap();
        let grants = GrantsTarget::of(GRANTS);
        fs::write(snapshots.join(grants.file_name()), GRANTS).unwrap();
        let signed = runtime()
            .block_on(init(
                &work,
                &keys,
                &first,
                &grants,
                &snapshots,
                Timestamp::now(),
                &Lifetimes::default(),
            ))
            .unwrap();
        for (name, bytes) in &signed.files {
            fs::write(metadata.join(name), bytes).unwrap();
        }
    }

    #[test]
    fn a_repository_is_trusted_refreshed_and_downloaded_over_http() {
        let dir = tempfile::tempdir().unwrap();
        repository(dir.path());
        let base = serve(dir.path().to_path_buf());
        let (state, targets) = (dir.path().join("state"), dir.path().join("targets"));
        fs::create_dir(&targets).unwrap();
        let root = dir.path().join("metadata/1.root.json");
        let (metadata_url, target_url) = (
            base.join("metadata").unwrap().to_string(),
            base.join("snapshots").unwrap().to_string(),
        );
        let index = format!("{SNAPSHOT}.index.json");
        let runtime = runtime();
        let command = |command: &str, names: &[&str]| {
            let mut args = vec![
                "--metadata-dir",
                state.to_str().unwrap(),
                "--metadata-url",
                &metadata_url,
                "--target-base-url",
                &target_url,
                "--target-dir",
                targets.to_str().unwrap(),
            ];
            for name in names {
                args.extend(["--target-name", name]);
            }
            args.push(command);
            runtime.block_on(run(&cli(&args)))
        };
        let init = cli(&[
            "--metadata-dir",
            state.to_str().unwrap(),
            "init",
            root.to_str().unwrap(),
        ]);
        runtime.block_on(run(&init)).unwrap();
        command("refresh", &[]).unwrap();
        command("download", &["grants.json", &index]).unwrap();
        let (grants_copy, index_copy) = (
            targets.join("grants%2Ejson"),
            targets.join(format!("{SNAPSHOT}%2Eindex%2Ejson")),
        );
        assert_eq!(fs::read(&grants_copy).unwrap(), GRANTS);
        assert_eq!(fs::read(&index_copy).unwrap(), FIRST);
        // A copy the same length as the target but not the target is
        // downloaded again.
        fs::write(&index_copy, b"{\"other\":1}").unwrap();
        command("download", &[&index]).unwrap();
        assert_eq!(fs::read(&index_copy).unwrap(), FIRST);
        // A copy that is the target is kept: nothing is fetched, so the
        // repository no longer needs the file.
        let grants = GrantsTarget::of(GRANTS);
        fs::remove_file(dir.path().join("snapshots").join(grants.file_name())).unwrap();
        command("download", &["grants.json"]).unwrap();
        assert_eq!(fs::read(&grants_copy).unwrap(), GRANTS);
        let e = command("download", &["other.json"]).unwrap_err();
        assert_eq!(e.to_string(), "other.json: no role trusted for it lists it");
    }

    #[test]
    fn a_target_name_is_one_file_name() {
        assert_eq!(file_name("file-1_a"), "file-1_a");
        assert_eq!(file_name("a/b.txt"), "a%2Fb%2Etxt");
        assert_eq!(file_name(".."), "%2E%2E");
        assert_eq!(file_name("ä"), "%C3%A4");
        assert_eq!(file_name(""), "");
    }

    fn cli(args: &[&str]) -> Cli {
        Cli::try_parse_from(std::iter::once("ordin-tuf-conformance").chain(args.iter().copied()))
            .unwrap()
    }

    #[test]
    fn the_suites_command_lines_parse() {
        let c = cli(&["--metadata-dir", "/m", "init", "/r/root.json"]);
        assert!(
            matches!(c.command, Command::Init { ref root } if root == Path::new("/r/root.json"))
        );
        let c = cli(&[
            "--metadata-dir",
            "/m",
            "--metadata-url",
            "http://localhost:8888/test-repo/metadata",
            "--target-name",
            "a",
            "--target-name",
            "b/c",
            "--target-base-url",
            "http://localhost:8888/test-repo/targets",
            "--target-dir",
            "/t",
            "download",
        ]);
        assert!(matches!(c.command, Command::Download));
        assert_eq!(c.target_names, ["a", "b/c"]);
        assert!(source(&c).is_ok());
    }

    #[test]
    fn refresh_and_download_need_their_urls_and_a_trusted_root() {
        let dir = tempfile::tempdir().unwrap();
        let m = dir.path().join("m");
        let m = m.to_str().unwrap();
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let e = runtime
            .block_on(run(&cli(&["--metadata-dir", m, "refresh"])))
            .unwrap_err();
        assert!(e.to_string().contains("no root is trusted yet"), "{e}");
        let e = runtime
            .block_on(run(&cli(&["--metadata-dir", m, "download"])))
            .unwrap_err();
        assert_eq!(e.to_string(), "--target-dir is needed");
        let root = dir.path().join("root.json");
        fs::write(&root, b"{}").unwrap();
        runtime
            .block_on(run(&cli(&[
                "--metadata-dir",
                m,
                "init",
                root.to_str().unwrap(),
            ])))
            .unwrap();
        let e = runtime
            .block_on(run(&cli(&["--metadata-dir", m, "refresh"])))
            .unwrap_err();
        assert_eq!(e.to_string(), "--metadata-url is needed");
        let e = runtime
            .block_on(run(&cli(&[
                "--metadata-dir",
                m,
                "init",
                "/nonexistent/root.json",
            ])))
            .unwrap_err();
        assert!(e.to_string().contains("/nonexistent/root.json"), "{e}");
    }
}
