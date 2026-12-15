//! Test-only helper for an isolated server with a known, throwaway secret.
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use chacha20poly1305::{
    XChaCha20Poly1305, XNonce,
    aead::{Aead, KeyInit, Payload},
};
use std::{
    fs,
    io::{self, Read},
};

fn main() {
    let key = fs::read(std::env::args().nth(1).unwrap()).unwrap();
    let cipher = XChaCha20Poly1305::new_from_slice(&key).unwrap();
    let mut input = String::new();
    io::stdin().read_to_string(&mut input).unwrap();
    let ticket = URL_SAFE_NO_PAD.decode(input.trim()).unwrap();
    let aad = [b"botfilter/challenge/v1".as_slice(), &ticket[..32]].concat();
    let plain = cipher
        .decrypt(
            XNonce::from_slice(&ticket[32..56]),
            Payload {
                msg: &ticket[56..],
                aad: &aad,
            },
        )
        .unwrap();
    let value: serde_json::Value = serde_json::from_slice(&plain).unwrap();
    let points: Vec<_> = value["answer"]["targets"]
        .as_array()
        .unwrap()
        .iter()
        .map(|target| target["bounds"]["origin"].clone())
        .collect();
    println!("{}", serde_json::to_string(&points).unwrap());
}
