mod support;

use std::time::Duration;

use support::*;
use oxish_client::{Connection, Error};

const TIMEOUT: Duration = Duration::from_secs(5);
const DEBUG: u8 = 4;
const UNIMPLEMENTED: u8 = 3;

#[cfg(target_os = "linux")]
enum AgentStop {
    Deadline,
    Cancellation,
}

#[cfg(target_os = "linux")]
fn authentication_with_a_full_agent_backlog(stop: AgentStop) -> Error {
    use std::os::unix::net::{UnixListener, UnixStream};
    use std::sync::{Arc, atomic::{AtomicBool, Ordering}, mpsc};
    use rustix::net::{AddressFamily, SocketAddrUnix, SocketFlags, SocketType, bind, listen, socket_with};

    let peer = spawn(Behavior::default(), |link| link.linger());
    let directory = tempfile::tempdir().expect("agent directory");
    let path = directory.path().join("agent.sock");
    let socket = socket_with(AddressFamily::UNIX, SocketType::STREAM, SocketFlags::CLOEXEC, None).expect("socket");
    bind(&socket, &SocketAddrUnix::new(&path).expect("address")).expect("bind");
    listen(&socket, 0).expect("listen");
    let listener = UnixListener::from(socket);
    let _queued = UnixStream::connect(&path).expect("fill backlog");
    let cancelled = Arc::new(AtomicBool::new(false));
    let mut config = peer.config(Duration::from_secs(3));
    config.deadline = Duration::from_millis(100);
    config.identity = oxish_client::Identity::Agent {
        socket: path,
        fingerprint: oxish_client::Fingerprint::parse(&peer.pin).expect("fingerprint"),
    };
    let flag = cancelled.clone();
    config.interrupt = Some(Arc::new(move || flag.load(Ordering::SeqCst)));
    let mut connection = Connection::connect(&config).expect("verified host connection");
    cancelled.store(matches!(stop, AgentStop::Cancellation), Ordering::SeqCst);
    let (sender, receiver) = mpsc::channel();
    let child = std::thread::spawn(move || {
        let result = connection.authenticate();
        drop(connection);
        sender.send(result).expect("send authentication outcome");
    });
    let result = receiver.recv_timeout(Duration::from_secs(1));
    if result.is_err() {
        let _ = listener.accept().expect("release blocked connect");
    }
    child.join().expect("authentication worker");
    peer.finish();
    result.expect("agent socket establishment must honor authentication bounds").expect_err("full agent queue")
}

#[cfg(target_os = "linux")]
#[test]
fn authentication_deadline_covers_agent_socket_establishment() {
    let error = authentication_with_a_full_agent_backlog(AgentStop::Deadline);
    assert!(matches!(error, Error::Timeout { certainty: oxish_client::Certainty::NotSubmitted }));
}

#[cfg(target_os = "linux")]
#[test]
fn authentication_cancellation_covers_agent_socket_establishment() {
    let error = authentication_with_a_full_agent_backlog(AgentStop::Cancellation);
    assert!(matches!(error, Error::Cancelled {
        certainty: oxish_client::Certainty::NotSubmitted, ..
    }));
}

fn transport_noise() -> Vec<Vec<u8>> {
    vec![
        message(IGNORE, &[&text(b"padding")]),
        message(DEBUG, &[&[1], &text(b"note"), &text(b"")]),
        message(UNIMPLEMENTED, &[&number(0)]),
    ]
}

#[test]
fn transport_messages_before_the_service_accept_do_not_break_authentication() {
    for noise in transport_noise() {
        let peer = spawn(Behavior::default(), move |link| {
            link.expect(SERVICE_REQUEST);
            link.send(&noise);
            link.send(&message(SERVICE_ACCEPT, &[&text(b"ssh-userauth")]));
            link.expect(USERAUTH_REQUEST);
            link.send(&[USERAUTH_SUCCESS]);
        });
        let mut connection = Connection::connect(&peer.config(TIMEOUT)).expect("connect");
        connection.authenticate().expect("noise is skipped");
        drop(connection);
        peer.finish();
    }
}

#[test]
fn transport_messages_while_the_server_decides_do_not_break_authentication() {
    for noise in transport_noise() {
        let peer = spawn(Behavior::default(), move |link| {
            link.accept_service();
            link.expect(USERAUTH_REQUEST);
            link.send(&noise);
            link.send(&[USERAUTH_SUCCESS]);
        });
        let mut connection = Connection::connect(&peer.config(TIMEOUT)).expect("connect");
        connection.authenticate().expect("noise is skipped");
        drop(connection);
        peer.finish();
    }
}

#[test]
fn a_service_accept_for_another_service_is_refused() {
    let peer = spawn(Behavior::default(), |link| {
        link.expect(SERVICE_REQUEST);
        link.send(&message(SERVICE_ACCEPT, &[&text(b"ssh-connection")]));
    });
    let mut connection = Connection::connect(&peer.config(TIMEOUT)).expect("connect");
    match connection.authenticate() {
        Err(Error::Protocol { detail }) => assert!(detail.contains("different service"), "{detail}"),
        other => panic!("expected a protocol failure, got {other:?}"),
    }
    drop(connection);
    peer.finish();
}

fn authenticate_with_key_at(prepare: impl FnOnce(&std::path::Path)) -> Result<(), Error> {
    let peer = spawn(Behavior::default(), |link| link.linger());
    prepare(&peer.key);
    let mut connection = Connection::connect(&peer.config(TIMEOUT)).expect("connect");
    let (sender, receiver) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let outcome = connection.authenticate();
        let _ = sender.send(outcome);
    });
    let outcome = receiver
        .recv_timeout(Duration::from_secs(3))
        .expect("authentication returns instead of blocking on the key file");
    drop(peer);
    outcome
}

fn key_file_failure(outcome: Result<(), Error>) -> String {
    match outcome {
        Err(Error::KeyFile { detail }) => detail,
        other => panic!("expected a key file failure, got {other:?}"),
    }
}

#[test]
fn a_private_key_readable_by_others_is_refused() {
    use std::os::unix::fs::PermissionsExt;
    for mode in [0o640, 0o604, 0o644, 0o660] {
        let detail = key_file_failure(authenticate_with_key_at(|path| {
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).expect("chmod");
        }));
        assert!(detail.contains("too open"), "{mode:o}: {detail}");
    }
}

#[test]
fn a_fifo_at_the_key_path_is_refused_without_blocking() {
    let detail = key_file_failure(authenticate_with_key_at(|path| {
        std::fs::remove_file(path).expect("remove key");
        let status = std::process::Command::new("mkfifo").arg(path).status().expect("mkfifo");
        assert!(status.success());
    }));
    assert!(detail.contains("not a regular file"), "{detail}");
}

#[test]
fn a_key_file_past_the_size_bound_is_refused() {
    let detail = key_file_failure(authenticate_with_key_at(|path| {
        std::fs::write(path, vec![b'a'; 1 << 20]).expect("write");
    }));
    assert!(detail.contains("larger than"), "{detail}");
}

fn strings(body: &[u8]) -> Vec<Vec<u8>> {
    let mut parts = Vec::new();
    let mut at = 0;
    while at + 4 <= body.len() {
        let length = u32::from_be_bytes(body[at..at + 4].try_into().expect("length")) as usize;
        if at + 4 + length > body.len() {
            break;
        }
        parts.push(body[at + 4..at + 4 + length].to_vec());
        at += 4 + length;
    }
    parts
}

fn other_pin(peer: &Peer) -> String {
    oxish_client::host_key::fingerprint(&peer.other_host_key_blob, oxish_client::DEFAULT_PROVIDER)
        .expect("fingerprint")
}

fn known_hosts_line(peer: &Peer, blob: &[u8]) -> String {
    format!("[127.0.0.1]:{} ssh-ed25519 {}\n", peer.port, data_encoding::BASE64.encode(blob))
}

fn trust_from(directory: &std::path::Path, lines: &str) -> oxish_client::HostTrust {
    use std::os::unix::fs::PermissionsExt;
    let path = directory.join("known_hosts");
    std::fs::write(&path, lines).expect("known_hosts");
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o444)).expect("read-only");
    oxish_client::HostTrust::KnownHosts(oxish_client::KnownHosts::from_file(&path).expect("parses"))
}

/// Every file name, size and modification time under `directory`.
fn snapshot(directory: &std::path::Path) -> Vec<(std::ffi::OsString, u64, std::time::SystemTime)> {
    let mut entries: Vec<_> = std::fs::read_dir(directory)
        .expect("read_dir")
        .map(|entry| {
            let entry = entry.expect("entry");
            let metadata = entry.metadata().expect("metadata");
            (entry.file_name(), metadata.len(), metadata.modified().expect("mtime"))
        })
        .collect();
    entries.sort();
    entries
}

#[test]
fn a_refused_host_key_never_reaches_the_credential() {
    use std::io::ErrorKind;
    use std::os::unix::net::UnixListener;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Arc;

    // An agent identity: the agent socket is never connected to.
    for known_hosts in [None, Some(false), Some(true)] {
        // The peer's key exchange cannot finish, so its thread is left to fail on its own.
        let peer = spawn(Behavior::default(), |link| link.linger());
        let directory = tempfile::tempdir().expect("tempdir");
        let socket = directory.path().join("agent.sock");
        let listener = UnixListener::bind(&socket).expect("bind");
        listener.set_nonblocking(true).expect("nonblocking");
        let mut config = peer.config(TIMEOUT);
        config.identity = oxish_client::Identity::Agent {
            socket,
            fingerprint: oxish_client::Fingerprint::parse(&peer.pin).expect("fingerprint"),
        };
        config.trust = match known_hosts {
            None => oxish_client::HostTrust::Pinned(
                oxish_client::Fingerprint::parse(&other_pin(&peer)).expect("pin"),
            ),
            Some(listed) => {
                let line = if listed {
                    known_hosts_line(&peer, &peer.other_host_key_blob)
                } else {
                    format!("elsewhere ssh-ed25519 {}\n", data_encoding::BASE64.encode(&peer.host_key_blob))
                };
                trust_from(directory.path(), &line)
            }
        };
        let error = Connection::connect(&config).err().expect("the host key is refused");
        let expected = match known_hosts {
            Some(false) => matches!(error, Error::UnknownHostKey { .. }),
            _ => matches!(error, Error::HostKeyMismatch { .. }),
        };
        assert!(expected, "{known_hosts:?}: {error:?}");
        assert_eq!(
            listener.accept().err().map(|error| error.kind()),
            Some(ErrorKind::WouldBlock),
            "the agent was contacted before the host key was trusted"
        );
    }

    // A key file: the file is never opened. A writer blocks opening a FIFO until a reader does.
    let peer = spawn(Behavior::default(), |link| link.linger());
    std::fs::remove_file(&peer.key).expect("remove key");
    let status = std::process::Command::new("mkfifo").arg(&peer.key).status().expect("mkfifo");
    assert!(status.success());
    let opened = Arc::new(AtomicBool::new(false));
    let writer = {
        let (path, opened) = (peer.key.clone(), Arc::clone(&opened));
        std::thread::spawn(move || {
            let file = std::fs::OpenOptions::new().write(true).open(path).expect("writer");
            opened.store(true, Ordering::SeqCst);
            drop(file);
        })
    };
    let mut config = peer.config(TIMEOUT);
    config.trust =
        oxish_client::HostTrust::Pinned(oxish_client::Fingerprint::parse(&other_pin(&peer)).expect("pin"));
    let error = Connection::connect(&config).err().expect("the host key is refused");
    assert!(matches!(error, Error::HostKeyMismatch { .. }), "{error:?}");
    std::thread::sleep(Duration::from_millis(200));
    assert!(!opened.load(Ordering::SeqCst), "the key file was opened before the host key was trusted");
    let release = std::fs::File::open(&peer.key).expect("release the writer");
    writer.join().expect("writer");
    drop(release);
}

#[test]
fn known_hosts_is_never_written() {
    let directory = tempfile::tempdir().expect("tempdir");
    for case in ["trusted", "changed", "unknown"] {
        let accepts = case == "trusted";
        let peer = spawn(Behavior::default(), move |link| {
            if accepts {
                link.accept_authentication();
            }
            link.linger();
        });
        let lines = match case {
            "trusted" => known_hosts_line(&peer, &peer.host_key_blob),
            "changed" => known_hosts_line(&peer, &peer.other_host_key_blob),
            _ => format!("elsewhere ssh-ed25519 {}\n", data_encoding::BASE64.encode(&peer.host_key_blob)),
        };
        let path = directory.path().join("known_hosts");
        if path.exists() {
            std::fs::remove_file(&path).expect("remove the previous file");
        }
        let mut config = peer.config(TIMEOUT);
        config.trust = trust_from(directory.path(), &lines);
        let before = snapshot(directory.path());
        std::thread::sleep(Duration::from_millis(20));
        match Connection::connect(&config) {
            Ok(mut connection) => {
                assert!(accepts, "{case}: connected");
                connection.authenticate().expect("authenticate");
                drop(connection);
                peer.finish();
            }
            Err(error) => {
                assert!(!accepts, "{case}: {error:?}");
                assert!(
                    matches!(error, Error::HostKeyMismatch { .. } | Error::UnknownHostKey { .. }),
                    "{case}: {error:?}"
                );
            }
        }
        assert_eq!(snapshot(directory.path()), before, "{case}: the trust directory changed");
        assert_eq!(std::fs::read_to_string(&path).expect("known_hosts"), lines, "{case}");
    }
}

#[test]
fn authentication_tries_publickey_once_whatever_methods_the_server_offers() {
    let (sender, received) = std::sync::mpsc::channel();
    let peer = spawn(Behavior::default(), move |link| {
        link.accept_service();
        let request = link.expect(USERAUTH_REQUEST);
        link.send(&message(
            USERAUTH_FAILURE,
            &[&text(b"password,keyboard-interactive,hostbased,publickey"), &[0]],
        ));
        let mut later = Vec::new();
        while let Ok(frame) = link.try_recv() {
            later.push(frame.kind);
        }
        let _ = sender.send((request.body, later));
    });
    let mut connection = Connection::connect(&peer.config(TIMEOUT)).expect("connect");
    let error = connection.authenticate().expect_err("rejected");
    assert!(matches!(error, Error::Authentication { .. }), "{error:?}");
    drop(connection);
    let (request, later) = received.recv_timeout(Duration::from_secs(10)).expect("peer");
    let parts = strings(&request);
    assert_eq!(parts[0], b"tester");
    assert_eq!(parts[1], b"ssh-connection");
    assert_eq!(parts[2], b"publickey");
    let after_method = 4 * 3 + parts[0].len() + parts[1].len() + parts[2].len();
    assert_eq!(request[after_method], 1, "the request carries a signature");
    let signed = strings(&request[after_method + 1..]);
    assert_eq!(signed[0], b"ssh-ed25519");
    assert!(
        !later.contains(&USERAUTH_REQUEST),
        "the client tried another authentication request: {later:?}"
    );
    peer.finish();
}

struct AgentRequest {
    kind: u8,
    key: Vec<u8>,
    data: Vec<u8>,
    flags: u32,
}

/// A local agent that lists a decoy identity and then `chosen_algorithm`'s key, and signs every
/// request with the latter. It returns the chosen key's public blob, and on join the requests and its listener.
fn recording_agent(
    socket: std::path::PathBuf,
    chosen_algorithm: &'static [u8],
) -> (Vec<u8>, std::thread::JoinHandle<(Vec<AgentRequest>, std::os::unix::net::UnixListener)>) {
    use std::io::{Read, Write};
    use oxish_client::oxish_proto::named::PublicKeyAlgorithm;

    let listener = std::os::unix::net::UnixListener::bind(&socket).expect("bind");
    let (blob_sender, blob) = std::sync::mpsc::channel();
    let thread = std::thread::spawn(move || {
        let provider = oxish_client::DEFAULT_PROVIDER;
        let (key, _) = provider.generate_signing_key(&PublicKeyAlgorithm::Ed25519).expect("agent key");
        let (decoy, _) = provider.generate_signing_key(&PublicKeyAlgorithm::Ed25519).expect("decoy key");
        let blob_of = |name: &[u8], public: &[u8]| [text(name), text(public)].concat();
        let chosen = blob_of(chosen_algorithm, key.public_key());
        blob_sender.send(chosen.clone()).expect("blob");
        let mut requests = Vec::new();
        let (mut stream, _) = listener.accept().expect("the client connects to the agent");
        loop {
            let mut length = [0u8; 4];
            if stream.read_exact(&mut length).is_err() {
                break;
            }
            let mut body = vec![0u8; u32::from_be_bytes(length) as usize];
            stream.read_exact(&mut body).expect("agent request");
            let reply = match body[0] {
                11 => {
                    let mut reply = vec![12];
                    reply.extend_from_slice(&2u32.to_be_bytes());
                    reply.extend_from_slice(&text(&blob_of(b"ssh-ed25519", decoy.public_key())));
                    reply.extend_from_slice(&text(b"decoy"));
                    reply.extend_from_slice(&text(&chosen));
                    reply.extend_from_slice(&text(b"chosen"));
                    requests.push(AgentRequest { kind: 11, key: Vec::new(), data: Vec::new(), flags: 0 });
                    reply
                }
                13 => {
                    let parts = strings(&body[1..]);
                    let used = 1 + 8 + parts[0].len() + parts[1].len();
                    let flags = u32::from_be_bytes(body[used..used + 4].try_into().expect("flags"));
                    let signature = blob_of(b"ssh-ed25519", &key.sign(&parts[1]));
                    requests.push(AgentRequest {
                        kind: 13,
                        key: parts[0].clone(),
                        data: parts[1].clone(),
                        flags,
                    });
                    [vec![14], text(&signature)].concat()
                }
                other => {
                    requests.push(AgentRequest { kind: other, key: Vec::new(), data: Vec::new(), flags: 0 });
                    vec![5]
                }
            };
            let framed = [(reply.len() as u32).to_be_bytes().to_vec(), reply].concat();
            stream.write_all(&framed).expect("agent reply");
        }
        (requests, listener)
    });
    (blob.recv().expect("agent blob"), thread)
}

#[test]
fn the_agent_signs_only_for_the_chosen_identity_and_is_never_forwarded() {
    let (sender, received) = std::sync::mpsc::channel();
    let peer = spawn(Behavior::default(), move |link| {
        link.accept_authentication();
        let open = link.expect(CHANNEL_OPEN);
        let client = open.u32_at(4 + open.u32_at(0) as usize);
        let kind = open.string_at(0).to_vec();
        link.send(&message(
            CHANNEL_CONFIRMATION,
            &[&number(client), &number(SERVER_CHANNEL), &number(1 << 20), &number(32768)],
        ));
        let mut requests = Vec::new();
        loop {
            let frame = link.recv();
            match frame.kind {
                CHANNEL_REQUEST => {
                    let name = frame.string_at(4).to_vec();
                    requests.push(name.clone());
                    if name == b"exec" {
                        break;
                    }
                }
                CHANNEL_OPEN | GLOBAL_REQUEST => requests.push(vec![frame.kind]),
                _ => {}
            }
        }
        link.send(&message(CHANNEL_SUCCESS, &[&number(client)]));
        link.exit_status(client, 0);
        link.eof(client);
        link.close(client);
        let mut later = Vec::new();
        while let Ok(frame) = link.try_recv() {
            if matches!(frame.kind, CHANNEL_OPEN | CHANNEL_REQUEST | GLOBAL_REQUEST) {
                later.push(frame.kind);
            }
        }
        let _ = sender.send((kind, requests, later));
    });
    let directory = tempfile::tempdir().expect("tempdir");
    let socket = directory.path().join("agent.sock");
    let (chosen, agent) = recording_agent(socket.clone(), b"ssh-ed25519");
    let mut config = peer.config(TIMEOUT);
    config.identity = oxish_client::Identity::Agent {
        socket,
        fingerprint: oxish_client::Fingerprint::parse(
            &oxish_client::host_key::fingerprint(&chosen, oxish_client::DEFAULT_PROVIDER).expect("fingerprint"),
        )
        .expect("fingerprint"),
    };
    let mut connection = Connection::connect(&config).expect("connect");
    connection.authenticate().expect("authenticate through the agent");
    let result = connection
        .exec("command", &oxish_client::ExecOptions::default())
        .expect("exec");
    assert_eq!(result.status, oxish_client::ExecStatus::Exited(0));
    drop(connection);

    let (requests, listener) = agent.join().expect("agent");
    let kinds: Vec<u8> = requests.iter().map(|request| request.kind).collect();
    assert_eq!(kinds, [11, 13], "the agent saw one identity listing and one signature request");
    let sign = &requests[1];
    assert_eq!(sign.key, chosen, "the agent was asked to sign with another identity");
    assert_eq!(sign.flags, 0);
    assert!(sign.data.ends_with(&text(&chosen)), "the signed data is not this user's request");
    assert!(sign.data.windows(6).any(|window| window == b"tester"));
    listener.set_nonblocking(true).expect("nonblocking");
    assert!(listener.accept().is_err(), "the client connected to the agent again");

    let (kind, requests, later) = received.recv_timeout(Duration::from_secs(10)).expect("peer");
    assert_eq!(kind, b"session");
    assert_eq!(requests, [b"exec".to_vec()], "the session carried requests besides exec");
    assert!(later.is_empty(), "the client opened or requested more: {later:?}");
    peer.finish();
}

#[test]
fn an_agent_identity_that_is_not_ed25519_is_refused_before_signing() {
    let peer = spawn(Behavior::default(), |link| link.linger());
    let directory = tempfile::tempdir().expect("tempdir");
    let socket = directory.path().join("agent.sock");
    let (chosen, agent) = recording_agent(socket.clone(), b"ecdsa-sha2-nistp256");
    let mut config = peer.config(TIMEOUT);
    config.identity = oxish_client::Identity::Agent {
        socket,
        fingerprint: oxish_client::Fingerprint::parse(
            &oxish_client::host_key::fingerprint(&chosen, oxish_client::DEFAULT_PROVIDER).expect("fingerprint"),
        )
        .expect("fingerprint"),
    };
    let mut connection = Connection::connect(&config).expect("connect");
    let error = connection.authenticate().expect_err("refused");
    assert!(matches!(&error, Error::Agent { detail } if detail.contains("Ed25519")), "{error:?}");
    drop(connection);
    let (requests, _) = agent.join().expect("agent");
    assert!(requests.iter().all(|request| request.kind != 13), "the agent was asked to sign");
    drop(peer);
}

/// Run a search against a peer that rejects the first `rejections` keys, and return the outcome and
/// the public keys the client offered.
fn search(
    rejections: usize,
    identity: impl FnOnce(&Peer) -> oxish_client::Identity,
) -> (Result<(), Error>, Vec<Vec<u8>>, Peer) {
    let (sender, received) = std::sync::mpsc::channel();
    let peer = spawn(Behavior::default(), move |link| {
        if link.try_recv().is_err() {
            return;
        }
        link.send(&message(SERVICE_ACCEPT, &[&text(b"ssh-userauth")]));
        let mut left = rejections;
        while let Ok(request) = link.try_recv() {
            if request.kind != USERAUTH_REQUEST {
                continue;
            }
            let method_end = strings(&request.body)[..3].iter().map(|part| 4 + part.len()).sum::<usize>();
            sender.send(strings(&request.body[method_end + 1..])[1].clone()).expect("offered key");
            let refused = text(b"publickey");
            let answer = if left == 0 { vec![USERAUTH_SUCCESS] } else { message(USERAUTH_FAILURE, &[&refused, &[0]]) };
            left = left.saturating_sub(1);
            link.send(&answer);
        }
    });
    let mut config = peer.config(TIMEOUT);
    config.identity = identity(&peer);
    let mut connection = Connection::connect(&config).expect("connect");
    let outcome = connection.authenticate();
    drop(connection);
    (outcome, received.iter().collect(), peer)
}

fn public_key(path: &std::path::Path) -> Vec<u8> {
    let line = std::fs::read_to_string(path.with_extension("pub")).expect("public key");
    data_encoding::BASE64
        .decode(line.split_whitespace().nth(1).expect("key field").as_bytes())
        .expect("base64")
}

#[test]
fn a_search_offers_each_file_and_then_each_agent_identity_until_one_is_accepted() {
    let directory = tempfile::tempdir().expect("tempdir");
    let socket = directory.path().join("agent.sock");
    let (last, agent) = recording_agent(socket.clone(), b"ssh-ed25519");
    let (outcome, offered, peer) = search(2, |peer| oxish_client::Identity::Search {
        files: vec![directory.path().join("absent"), peer.key.clone(), peer.key.clone()],
        agent: Some(socket),
        files_only: false,
    });
    outcome.expect("the third identity is accepted");
    assert_eq!(offered.len(), 3, "a key was offered twice or left out");
    assert_eq!(offered[0], public_key(&peer.key));
    assert_eq!(offered[2], last);
    let (requests, _) = agent.join().expect("agent");
    assert_eq!(requests.iter().map(|request| request.kind).collect::<Vec<_>>(), [11, 13, 13]);
    peer.finish();
}

#[test]
fn a_search_limited_to_files_never_contacts_the_agent() {
    let directory = tempfile::tempdir().expect("tempdir");
    let socket = directory.path().join("agent.sock");
    let listener = std::os::unix::net::UnixListener::bind(&socket).expect("bind");
    listener.set_nonblocking(true).expect("nonblocking");
    let absent = directory.path().join("absent");
    let (outcome, offered, peer) = search(9, |peer| oxish_client::Identity::Search {
        files: vec![absent.clone(), peer.key.clone()],
        agent: Some(socket),
        files_only: true,
    });
    match outcome {
        Err(Error::Authentication { detail }) => {
            assert!(detail.contains(&format!("not offered: {}", absent.display())), "{detail}");
        }
        other => panic!("expected a rejection, got {other:?}"),
    }
    assert_eq!(offered, [public_key(&peer.key)]);
    assert!(listener.accept().is_err(), "the agent was contacted");
    peer.finish();
}

#[test]
fn a_dead_agent_socket_does_not_hide_a_usable_key_file() {
    let directory = tempfile::tempdir().expect("tempdir");
    let socket = directory.path().join("gone.sock");
    let named = socket.display().to_string();
    let (outcome, offered, peer) = search(9, |peer| oxish_client::Identity::Search {
        files: vec![peer.key.clone()],
        agent: Some(socket),
        files_only: false,
    });
    assert!(
        matches!(&outcome, Err(Error::Authentication { detail }) if detail.contains(&named)),
        "{outcome:?}"
    );
    assert_eq!(offered.len(), 1);
    peer.finish();
}
