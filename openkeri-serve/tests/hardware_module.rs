//! A witness whose key is in a PKCS#11 module and never leaves it, through
//! [`openkeri::keys::Sign`]. The module is SoftHSM, reached with OpenSC's `pkcs11-tool`, so this
//! runs where both are installed: the `hardware-module` job of CI.

use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::Duration;

use openkeri::cesr;
use openkeri::event::{incept, Inception, Message};
use openkeri::http::{self, Request, Response};
use openkeri::keys::{self, key_digest, Algorithm, Sign, Signer};
use openkeri::{Error, Result};
use openkeri_net::Client;
use openkeri_serve::{run_with_key, Config, Kind, Running};

const MODULE: &str = "/usr/lib/softhsm/libsofthsm2.so";
/// The token is made by this test and thrown away with it.
const PIN: &str = "1234";

/// A P-256 key in the module. Each signature is a run of `pkcs11-tool`.
struct InModule {
    conf: PathBuf,
    public_key: String,
}

fn ran(command: &mut Command, input: &[u8]) -> Result<Vec<u8>> {
    let mut child = command
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| Error(format!("a tool was not started: {e}")))?;
    // A tool that ends without reading its input is judged by its status.
    let _ = child.stdin.take().expect("piped").write_all(input);
    let out = child
        .wait_with_output()
        .map_err(|e| Error(format!("a tool did not end: {e}")))?;
    match out.status.success() {
        true => Ok(out.stdout),
        false => Err(Error(format!(
            "the module gave no answer: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        ))),
    }
}

fn tool(conf: &Path, arguments: &[&str]) -> Command {
    let mut command = Command::new("pkcs11-tool");
    command.env("SOFTHSM2_CONF", conf).args([
        "--module",
        MODULE,
        "--token-label",
        "witness",
        "--login",
        "--pin",
        PIN,
    ]);
    command.args(arguments);
    command
}

impl InModule {
    /// Makes a token with one key under `dir`.
    fn make(dir: &Path) -> Self {
        let tokens = dir.join("tokens");
        std::fs::create_dir_all(&tokens).unwrap();
        let conf = dir.join("softhsm2.conf");
        let text = format!("directories.tokendir = {}\n", tokens.display());
        std::fs::write(&conf, text).unwrap();
        let mut init = Command::new("softhsm2-util");
        init.env("SOFTHSM2_CONF", &conf);
        init.args(["--init-token", "--free", "--label", "witness"]);
        init.args(["--pin", PIN, "--so-pin", PIN]);
        ran(&mut init, &[]).unwrap();
        let make = ["--keypairgen", "--key-type", "EC:prime256v1"];
        let named = ["--id", "01", "--label", "key"];
        ran(&mut tool(&conf, &[&make[..], &named[..]].concat()), &[]).unwrap();
        let file = dir.join("public.der");
        let read = ["--read-object", "--type", "pubkey", "--id", "01"];
        let out = ["--output-file", file.to_str().unwrap()];
        ran(&mut tool(&conf, &[&read[..], &out[..]].concat()), &[]).unwrap();
        // The key ends with its point, 04 and the two coordinates. A key primitive has the
        // point's short form: the sign of y, then x.
        let der = std::fs::read(&file).unwrap();
        let point = &der[der.len() - 65..];
        assert_eq!(point[0], 4, "the point is not in its long form");
        let mut short = vec![2 + (point[64] & 1)];
        short.extend(&point[1..33]);
        let code = Algorithm::Secp256r1.key_code(false);
        Self {
            conf,
            public_key: cesr::encode(code, &short).unwrap(),
        }
    }
}

impl Sign for InModule {
    fn public_key(&self) -> String {
        self.public_key.clone()
    }
    fn sign(&self, message: &[u8]) -> Result<Vec<u8>> {
        let mut digest = Command::new("openssl");
        let digest = ran(digest.args(["dgst", "-sha256", "-binary"]), message)?;
        // `rs` is r and s, one after the other.
        let sign = ["--sign", "--id", "01", "--mechanism", "ECDSA"];
        let form = ["--signature-format", "rs"];
        ran(
            &mut tool(&self.conf, &[&sign[..], &form[..]].concat()),
            &digest,
        )
    }
}

async fn send(running: &Running, request: &Request) -> Response {
    Client::new()
        .timeout(Duration::from_secs(20))
        .send(&format!("http://{}/", running.http), request)
        .await
        .unwrap()
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs SoftHSM and OpenSC"]
async fn a_witness_signs_with_a_key_in_a_pkcs11_module() {
    let dir = std::env::temp_dir().join(format!("openkeri-module-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let key = InModule::make(&dir);
    let own = key.public_key();
    println!("the witness is {own}");
    let settings =
        r#"{"store": "witness.redb", "http": "127.0.0.1:0", "urls": ["http://127.0.0.1:1/"]}"#;
    let config = Config::parse(settings, Some(&dir)).unwrap();
    // It signs its own introduction as it starts.
    let running = run_with_key(Kind::Witness, &config, key).await.unwrap();
    assert_eq!(running.identifier.as_deref(), Some(own.as_str()));

    let controller = Signer::from_seed(&[1; 32], true);
    let next = Signer::from_seed(&[2; 32], true);
    let icp = incept(&Inception {
        witnesses: vec![own.clone()],
        witness_threshold: 1,
        ..Inception::single(&controller.public_key(), &key_digest(&next.public_key()))
    })
    .unwrap();
    let signature = controller.sign_indexed(&icp.raw, 0);
    let post = http::post(
        &Message::new(icp.clone(), vec![signature]),
        None,
        "/receipts",
    )
    .unwrap();

    // With the token taken away, the witness says it did not sign, and is still healthy.
    let (tokens, away) = (dir.join("tokens"), dir.join("away"));
    std::fs::rename(&tokens, &away).unwrap();
    let refused = send(&running, &post).await;
    assert_eq!(refused.status, 503, "{}", refused.reason());
    println!("without the token: {}", refused.reason());
    assert_eq!(send(&running, &Request::get("/health")).await.status, 204);

    // With it back, the same event gets its receipt.
    std::fs::rename(&away, &tokens).unwrap();
    let receipted = send(&running, &post).await;
    assert_eq!(receipted.status, 200, "{}", receipted.reason());
    let receipt = http::messages(&receipted).unwrap().remove(0);
    let signature = match receipt.witness_signatures.first() {
        Some(signature) => signature.raw.clone(),
        None => receipt.receipts[0].1.clone(),
    };
    assert!(keys::verify(&own, &icp.raw, &signature).unwrap());
    running.stop().await;
    std::fs::remove_dir_all(&dir).unwrap();
}
