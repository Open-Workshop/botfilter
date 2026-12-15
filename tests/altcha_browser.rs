//! Requires `npm ci` in web/ and Node with Web Crypto.
use std::{
    io::Write,
    process::{Command, Stdio},
    time::{SystemTime, UNIX_EPOCH},
};

#[test]
#[ignore = "requires Node and npm ci in web/"]
fn browser_webcrypto_solves_the_rust_server_challenge() {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let options = altcha::CreateChallengeOptions {
        algorithm: "PBKDF2/SHA-256".into(),
        cost: 8,
        key_prefix: "0".into(),
        expires_at: Some((now + 60) as i64),
        hmac_signature_secret: Some("test-secret".into()),
        ..Default::default()
    };
    let challenge = altcha::create_challenge(options).unwrap();
    let mut child = Command::new("node")
        .arg("web/test-solve.mjs")
        .current_dir(env!("CARGO_MANIFEST_DIR"))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(&serde_json::to_vec(&challenge).unwrap())
        .unwrap();
    let output = child.wait_with_output().unwrap();
    assert!(output.status.success());
    let solution: altcha::Solution = serde_json::from_slice(&output.stdout).unwrap();
    assert!(
        altcha::verify_solution(altcha::VerifySolutionOptions::new(
            &challenge,
            &solution,
            "test-secret"
        ))
        .unwrap()
        .verified
    );
}
