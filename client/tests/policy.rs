//! The connection policy a server cannot change: the identification line, the algorithms the
//! client offers and accepts, and the default limits. The peer here is a raw TCP script that
//! speaks only the plaintext start of the protocol, so these tests need no keys and no server.

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use oxish_client::client::DEFAULT_PHASE_DEADLINE;
use oxish_client::{Certainty, ClientConfig, Connection, Error, ExecOptions, RekeyLimits};

const TIMEOUT: Duration = Duration::from_secs(5);
const ANY_PIN: &str = "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
const KEXINIT: u8 = 20;
const KEX_ECDH_INIT: u8 = 30;

fn string(value: &[u8]) -> Vec<u8> {
    let mut encoded = (value.len() as u32).to_be_bytes().to_vec();
    encoded.extend_from_slice(value);
    encoded
}

/// A server `KEXINIT`, one entry per name-list in protocol order.
struct Offer {
    kex: &'static str,
    host_key: &'static str,
    encryption: [&'static str; 2],
    mac: [&'static str; 2],
    compression: [&'static str; 2],
    first_kex_packet_follows: bool,
}

impl Default for Offer {
    fn default() -> Self {
        Self {
            kex: "curve25519-sha256,kex-strict-s-v00@openssh.com",
            host_key: "ssh-ed25519",
            encryption: ["aes128-gcm@openssh.com"; 2],
            mac: ["hmac-sha2-256"; 2],
            compression: ["none"; 2],
            first_kex_packet_follows: false,
        }
    }
}

impl Offer {
    fn payload(&self) -> Vec<u8> {
        let mut payload = vec![KEXINIT];
        payload.extend_from_slice(&[9; 16]);
        for names in [
            self.kex,
            self.host_key,
            self.encryption[0],
            self.encryption[1],
            self.mac[0],
            self.mac[1],
            self.compression[0],
            self.compression[1],
            "",
            "",
        ] {
            payload.extend_from_slice(&string(names.as_bytes()));
        }
        payload.push(u8::from(self.first_kex_packet_follows));
        payload.extend_from_slice(&0u32.to_be_bytes());
        payload
    }
}

fn read_line(stream: &mut TcpStream) -> Vec<u8> {
    let mut line = Vec::new();
    while !line.ends_with(b"\r\n") {
        let mut byte = [0u8; 1];
        stream.read_exact(&mut byte).expect("client identification");
        line.push(byte[0]);
    }
    line.truncate(line.len() - 2);
    line
}

/// Read one plaintext packet and return its payload, or `None` when the client hung up.
fn read_packet(stream: &mut TcpStream) -> Option<Vec<u8>> {
    let mut length = [0u8; 4];
    stream.read_exact(&mut length).ok()?;
    let mut body = vec![0u8; u32::from_be_bytes(length) as usize];
    stream.read_exact(&mut body).ok()?;
    let padding = body[0] as usize;
    Some(body[1..body.len() - padding].to_vec())
}

fn write_packet(stream: &mut TcpStream, payload: &[u8]) {
    let mut padding = 8 - (4 + 1 + payload.len()) % 8;
    if padding < 4 {
        padding += 8;
    }
    let mut packet = ((1 + payload.len() + padding) as u32).to_be_bytes().to_vec();
    packet.push(padding as u8);
    packet.extend_from_slice(payload);
    packet.extend(std::iter::repeat_n(0, padding));
    stream.write_all(&packet).expect("server packet");
}

/// What the raw server saw of the client.
struct Seen {
    identification: Vec<u8>,
    kexinit: Option<Vec<u8>>,
    /// The kind of the first packet after the client's `KEXINIT`, if any.
    next: Option<u8>,
}

/// Serve one connection: send `greeting`, read the client's identification and `KEXINIT`, answer
/// with `offer` when there is one, then report the client's next packet.
fn raw_server(greeting: &'static [u8], offer: Option<Offer>) -> (u16, JoinHandle<Seen>) {
    let listener = TcpListener::bind("127.0.0.1:0").expect("listener");
    let port = listener.local_addr().expect("address").port();
    let thread = thread::spawn(move || {
        let (mut stream, _) = listener.accept().expect("client connects");
        stream.set_read_timeout(Some(Duration::from_secs(10))).expect("read timeout");
        stream.write_all(greeting).expect("server identification");
        let identification = read_line(&mut stream);
        let kexinit = read_packet(&mut stream);
        let mut next = None;
        if let (Some(offer), Some(_)) = (offer, &kexinit) {
            write_packet(&mut stream, &offer.payload());
            next = read_packet(&mut stream).map(|payload| payload[0]);
        }
        Seen { identification, kexinit, next }
    });
    (port, thread)
}

fn connect(port: u16) -> Result<Connection, Error> {
    let config = ClientConfig::pinned("127.0.0.1", port, "tester", "/nonexistent", ANY_PIN, TIMEOUT)
        .expect("pin");
    Connection::connect(&config)
}

fn negotiate(offer: Offer) -> (Result<Connection, Error>, Seen) {
    let (port, server) = raw_server(b"SSH-2.0-raw\r\n", Some(offer));
    let outcome = connect(port);
    let seen = server.join().expect("raw server");
    (outcome, seen)
}

struct Lists(Vec<Vec<String>>, u8);

fn parse_kexinit(payload: &[u8]) -> Lists {
    assert_eq!(payload[0], KEXINIT);
    let mut at = 17;
    let mut lists = Vec::new();
    for _ in 0..10 {
        let length = u32::from_be_bytes(payload[at..at + 4].try_into().expect("length")) as usize;
        let text = std::str::from_utf8(&payload[at + 4..at + 4 + length]).expect("ASCII names");
        lists.push(if text.is_empty() {
            Vec::new()
        } else {
            text.split(',').map(str::to_owned).collect()
        });
        at += 4 + length;
    }
    Lists(lists, payload[at])
}

fn assert_plain(text: &str) {
    assert!(
        !text.chars().any(|character| character.is_control()
            || matches!(character, '\u{200e}' | '\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}')),
        "server text reached the message unsanitised: {text:?}"
    );
}

#[test]
fn the_client_offers_only_ed25519_host_keys_and_aead_ciphers_and_never_guesses() {
    let (outcome, seen) = negotiate(Offer::default());
    drop(outcome);
    assert!(
        seen.identification.starts_with(b"SSH-2.0-oxish-client_"),
        "{:?}",
        String::from_utf8_lossy(&seen.identification)
    );
    let Lists(lists, guessed) = parse_kexinit(&seen.kexinit.expect("client KEXINIT"));
    assert_eq!(
        lists[0],
        ["mlkem768x25519-sha256", "curve25519-sha256", "kex-strict-c-v00@openssh.com"]
    );
    assert_eq!(lists[1], ["ssh-ed25519"]);
    for cipher in &lists[2..4] {
        assert_eq!(cipher, &["aes128-gcm@openssh.com", "chacha20-poly1305@openssh.com"]);
    }
    for compression in &lists[6..8] {
        assert_eq!(compression, &["none"]);
    }
    assert_eq!(guessed, 0, "the client never sends a guessed key-exchange packet");
}

#[test]
fn a_server_without_an_ed25519_host_key_is_refused() {
    let (outcome, seen) = negotiate(Offer {
        host_key: "rsa-sha2-512,rsa-sha2-256,ecdsa-sha2-nistp256,ssh-rsa",
        ..Offer::default()
    });
    let error = outcome.expect_err("refused");
    assert!(matches!(error, Error::UnsupportedAlgorithm { category: "host key", .. }), "{error:?}");
    assert_eq!(error.certainty(), Certainty::NotSubmitted);
    assert_eq!(seen.next, None, "the client went on with the key exchange");
}

#[test]
fn a_server_without_an_aead_cipher_in_either_direction_is_refused() {
    let non_aead = "aes256-ctr,aes128-ctr,aes256-gcm@openssh.com,aes256-cbc";
    for (encryption, category) in [
        ([non_aead, "aes128-gcm@openssh.com"], "client-to-server encryption"),
        (["aes128-gcm@openssh.com", non_aead], "server-to-client encryption"),
    ] {
        let (outcome, seen) = negotiate(Offer { encryption, ..Offer::default() });
        let error = outcome.expect_err("refused");
        assert!(
            matches!(&error, Error::UnsupportedAlgorithm { category: found, .. } if *found == category),
            "{error:?}"
        );
        assert_eq!(seen.next, None, "the client went on with the key exchange");
    }
}

#[test]
fn mac_algorithms_are_never_negotiated() {
    let offer = Offer {
        encryption: ["chacha20-poly1305@openssh.com"; 2],
        mac: ["hmac-md5"; 2],
        ..Offer::default()
    };
    let algorithms = oxish_client::kex::negotiate_payload(&offer.payload()[1..], true)
        .expect("a MAC list with nothing in common does not stop an AEAD negotiation");
    assert_eq!(algorithms.cipher_client_to_server, "chacha20-poly1305@openssh.com");
    assert_eq!(algorithms.cipher_server_to_client, "chacha20-poly1305@openssh.com");
    let (outcome, seen) = negotiate(offer);
    drop(outcome);
    assert_eq!(seen.next, Some(KEX_ECDH_INIT), "the client goes on with the key exchange");
}

#[test]
fn a_guessed_key_exchange_packet_is_refused() {
    let (outcome, seen) = negotiate(Offer {
        first_kex_packet_follows: true,
        ..Offer::default()
    });
    match outcome {
        Err(Error::Protocol { detail }) => assert!(detail.contains("guessed"), "{detail}"),
        Err(other) => panic!("expected a protocol failure, got {other:?}"),
        Ok(_) => panic!("a guessed key-exchange packet was accepted"),
    }
    assert_eq!(seen.next, None, "the client went on with the key exchange");
}

#[test]
fn algorithm_names_in_an_error_are_plain_text_cut_to_512_characters() {
    let hostile: &'static str = Box::leak(
        format!("\u{202e}evil\u{2066},\u{1b}[2J{}", "x".repeat(700)).into_boxed_str(),
    );
    let (outcome, _) = negotiate(Offer {
        host_key: hostile,
        ..Offer::default()
    });
    let error = outcome.expect_err("refused");
    let Error::UnsupportedAlgorithm { name, .. } = &error else {
        panic!("expected an algorithm failure, got {error:?}");
    };
    assert_plain(name);
    assert!(name.starts_with("evil,[2J"), "{name:?}");
    assert_eq!(name.chars().count(), 512 + "...".len(), "{name:?}");
    assert!(name.ends_with("..."));
    assert_plain(&error.to_string());
}

#[test]
fn lines_before_the_identification_are_refused() {
    for greeting in [
        &b"hello\r\nSSH-2.0-raw\r\n"[..],
        b"SSH-1.99-raw\r\n",
        b"SSH-1.5-raw\r\n",
    ] {
        let listener = TcpListener::bind("127.0.0.1:0").expect("listener");
        let port = listener.local_addr().expect("address").port();
        let server = thread::spawn(move || {
            let (mut stream, _) = listener.accept().expect("client connects");
            stream.write_all(greeting).expect("greeting");
            stream.set_read_timeout(Some(Duration::from_secs(10))).expect("read timeout");
            let mut rest = Vec::new();
            let _ = stream.read_to_end(&mut rest);
        });
        match connect(port) {
            Err(Error::Protocol { detail }) => {
                assert!(detail.contains("unsupported SSH identification"), "{detail}")
            }
            Err(other) => panic!("expected a protocol failure, got {other:?}"),
            Ok(_) => panic!("{:?} was accepted", String::from_utf8_lossy(greeting)),
        }
        server.join().expect("raw server");
    }
}

#[test]
fn the_default_limits_are_the_documented_ones() {
    assert_eq!(
        RekeyLimits::default(),
        RekeyLimits {
            bytes: 1 << 30,
            packets: 1 << 28,
            interval: Duration::from_secs(3600),
        }
    );
    assert_eq!(DEFAULT_PHASE_DEADLINE, Duration::from_secs(30));
    let config = |timeout| {
        ClientConfig::pinned("127.0.0.1", 22, "tester", "/nonexistent", ANY_PIN, timeout).expect("pin")
    };
    assert_eq!(config(Duration::from_secs(10)).deadline, Duration::from_secs(30));
    assert_eq!(config(Duration::from_secs(60)).deadline, Duration::from_secs(60));
    assert_eq!(config(Duration::from_secs(10)).rekey, RekeyLimits::default());
    assert_eq!(ExecOptions::default().max_output, 16 * 1024 * 1024);
    assert_eq!(ExecOptions::default().timeout, None);
}
