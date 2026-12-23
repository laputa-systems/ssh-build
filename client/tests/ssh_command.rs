mod support;

use std::path::Path;
use std::process::{Command, Output, Stdio};
use std::sync::mpsc;
use std::time::{Duration, Instant};

use support::*;

struct Home(tempfile::TempDir);

impl Home {
    fn new(known_hosts: Option<&str>, config: &str) -> Self {
        let home = Self(tempfile::tempdir().expect("home"));
        std::fs::create_dir(home.0.path().join("bin")).expect("bin");
        std::os::unix::fs::symlink(env!("CARGO_BIN_EXE_oxish"), home.0.path().join("bin/ssh")).expect("install as ssh");
        std::fs::create_dir(home.ssh()).expect(".ssh");
        std::fs::write(home.ssh().join("config"), config).expect("config");
        if let Some(lines) = known_hosts {
            std::fs::write(home.ssh().join("known_hosts"), lines).expect("known_hosts");
        }
        home
    }

    fn ssh(&self) -> std::path::PathBuf {
        self.0.path().join(".ssh")
    }

    fn run(&self, args: &[&str]) -> Output {
        Command::new(self.0.path().join("bin/ssh"))
            .env_clear()
            .env("HOME", self.0.path())
            .env("USER", "local")
            .env("GIT_PROTOCOL", "version=2")
            .args(args)
            .stdin(Stdio::null())
            .output()
            .expect("run ssh")
    }
}

fn known_hosts_line(peer: &Peer, marker: &str, blob: &[u8]) -> String {
    format!(
        "{marker}[127.0.0.1]:{} ssh-ed25519 {}\n",
        peer.port,
        data_encoding::BASE64.encode(blob)
    )
}

fn stderr(output: &Output) -> String {
    String::from_utf8(output.stderr.clone()).expect("UTF-8 diagnostics")
}

struct Served {
    user: String,
    offered: Vec<(String, String)>,
    command: String,
}

/// A peer that accepts any key and one command, and reports what the client asked for.
fn serving_peer() -> (Peer, mpsc::Receiver<Served>) {
    let (sender, served) = mpsc::channel();
    let peer = spawn(Behavior::default(), move |link| {
        link.accept_service();
        let user = String::from_utf8(link.expect(USERAUTH_REQUEST).string_at(0).to_vec()).expect("user");
        link.send(&[USERAUTH_SUCCESS]);
        let open = link.expect(CHANNEL_OPEN);
        let client = open.u32_at(4 + open.u32_at(0) as usize);
        link.send(&message(
            CHANNEL_CONFIRMATION,
            &[&number(client), &number(SERVER_CHANNEL), &number(1 << 20), &number(32768)],
        ));
        let mut offered = Vec::new();
        let command = loop {
            let request = link.expect(CHANNEL_REQUEST);
            let kind = request.string_at(4).to_vec();
            let wants_reply = request.body[8 + kind.len()] != 0;
            let body = 9 + kind.len();
            let text = |at: usize| String::from_utf8(request.string_at(at).to_vec()).expect("UTF-8");
            if kind == b"exec" {
                break text(body);
            }
            assert_eq!((kind.as_slice(), wants_reply), (&b"env"[..], false));
            let name = text(body);
            offered.push((name.clone(), text(body + 4 + name.len())));
        };
        link.send(&message(CHANNEL_SUCCESS, &[&number(client)]));
        link.data(client, b"done\n");
        link.exit_status(client, 7);
        link.eof(client);
        link.close(client);
        sender.send(Served { user, offered, command }).expect("report");
        link.linger();
    });
    (peer, served)
}

fn config_for(peer: &Peer) -> String {
    format!(
        "Include /nonexistent/config\nHost work\n  HostName 127.0.0.1\n  Port {}\n  User remote\n  PreferredAuthentications publickey\n  IdentityFile {}\nHost other\n  ProxyJump gate\n",
        peer.port,
        peer.key.display()
    )
}

#[test]
fn gits_invocation_uses_the_default_known_hosts_and_offers_git_protocol() {
    let (peer, served) = serving_peer();
    let home = Home::new(Some(&known_hosts_line(&peer, "", &peer.host_key_blob)), "");
    std::fs::copy(&peer.key, home.ssh().join("id_ed25519")).expect("default key");
    let port = peer.port.to_string();
    let output = home.run(&["-o", "SendEnv=GIT_PROTOCOL", "-p", &port, "git@127.0.0.1", "git-upload-pack '/a.git'"]);
    assert_eq!((output.status.code(), output.stdout.as_slice()), (Some(7), &b"done\n"[..]), "{}", stderr(&output));
    let served = served.recv().expect("served");
    assert_eq!(served.user, "git");
    assert_eq!(served.command, "git-upload-pack '/a.git'");
    assert_eq!(served.offered, [("GIT_PROTOCOL".to_owned(), "version=2".to_owned())]);
    peer.finish();
}

#[test]
fn usrs_fleet_sync_invocation_resolves_the_host_through_the_config() {
    let (peer, served) = serving_peer();
    let home = Home::new(Some(&known_hosts_line(&peer, "", &peer.host_key_blob)), &config_for(&peer));
    let script = "export PATH=\"$HOME/.local/bin\"; cd ~/usr\nsh sync pull --json";
    let output = home.run(&["-o", "BatchMode=yes", "-o", "ConnectTimeout=8", "work", script]);
    assert_eq!(output.status.code(), Some(7), "{}", stderr(&output));
    let served = served.recv().expect("served");
    assert_eq!((served.user.as_str(), served.command.as_str()), ("remote", script));
    assert!(served.offered.is_empty());
    peer.finish();
}

#[test]
fn unknown_changed_and_revoked_host_keys_are_refused_before_authentication() {
    for case in ["missing file", "unknown", "changed", "revoked"] {
        // The peer's key exchange cannot finish, so its thread is left to fail on its own.
        let peer = spawn(Behavior::default(), |link| link.linger());
        let trusted = known_hosts_line(&peer, "", &peer.host_key_blob);
        let (known_hosts, expected) = match case {
            "missing file" => (None, "no trusted host key for 127.0.0.1"),
            "unknown" => (Some(trusted.replace("[127.0.0.1]", "[elsewhere]")), "no trusted host key for 127.0.0.1"),
            "changed" => (Some(known_hosts_line(&peer, "", &peer.other_host_key_blob)), "host key mismatch"),
            _ => (Some(trusted.clone() + &known_hosts_line(&peer, "@revoked ", &peer.host_key_blob)), "is revoked"),
        };
        let home = Home::new(known_hosts.as_deref(), &config_for(&peer));
        let output = home.run(&["work", "true"]);
        let diagnostics = stderr(&output);
        assert_eq!(output.status.code(), Some(255), "{case}: {diagnostics}");
        let last = diagnostics.lines().last().expect("a reason");
        assert!(last.contains(expected), "{case}: {diagnostics}");
        assert_eq!(
            diagnostics.contains(trusted.trim_end()),
            expected.starts_with("no trusted"),
            "{case}: only an unknown host comes with the line that would trust it: {diagnostics}"
        );
        let after = std::fs::read_to_string(home.ssh().join("known_hosts")).ok();
        assert_eq!(after, known_hosts, "{case}: known_hosts was written");
    }
}

#[test]
fn a_config_setting_that_cannot_be_honored_stops_only_the_hosts_it_applies_to() {
    let peer = spawn(Behavior::default(), |link| link.linger());
    let home = Home::new(None, &config_for(&peer));
    let output = home.run(&["other", "true"]);
    assert_eq!(output.status.code(), Some(255));
    assert!(stderr(&output).contains("proxyjump is not supported"), "{}", stderr(&output));
    let output = home.run(&["-F", "none", "-G", "other"]);
    assert_eq!(output.stdout, b"user local\nhostname other\nport 22\n");
    let output = home.run(&["-G", "-o", "SendEnv=GIT_PROTOCOL", "work"]);
    assert_eq!(
        String::from_utf8_lossy(&output.stdout),
        format!("user remote\nhostname 127.0.0.1\nport {}\n", peer.port)
    );
    assert_eq!(output.status.code(), Some(0));
}

#[test]
fn connect_timeout_bounds_a_server_that_never_answers() {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("listener");
    let port = listener.local_addr().expect("address").port().to_string();
    let home = Home::new(None, "");
    let started = Instant::now();
    let output = home.run(&["-o", "BatchMode=yes", "-o", "ConnectTimeout=1", "-p", &port, "127.0.0.1", "true"]);
    assert!(started.elapsed() < Duration::from_secs(10), "took {:?}", started.elapsed());
    assert_eq!(output.status.code(), Some(255));
    assert!(stderr(&output).lines().last().expect("a reason").contains("timed out"), "{}", stderr(&output));
}

#[test]
fn without_an_identity_the_reasons_are_named() {
    let peer = spawn(Behavior::default(), |link| link.linger());
    let home = Home::new(Some(&known_hosts_line(&peer, "", &peer.host_key_blob)), "");
    let output = home.run(&["-p", &peer.port.to_string(), "127.0.0.1", "true"]);
    assert_eq!(output.status.code(), Some(255));
    let missing = home.ssh().join("id_ed25519");
    assert!(stderr(&output).contains(&format!("no usable identity: {}", Path::new(&missing).display())), "{}", stderr(&output));
}
