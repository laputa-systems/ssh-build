use std::path::Path;
use std::process::{Command, Output};

fn variable(name: &str) -> String {
    std::env::var(name).unwrap_or_else(|_| {
        panic!("{name} is not set; run this test through client/fixture/ssh-fixture.sh exec")
    })
}

struct Client {
    home: tempfile::TempDir,
}

impl Client {
    /// A home directory whose only trace of the server is a hashed `known_hosts` line and a
    /// `Host` block, with the client installed as `ssh` first on `PATH`.
    fn new(known_hosts_key: &str) -> Self {
        let home = tempfile::tempdir().expect("home");
        let at = |name: &str| home.path().join(name);
        std::fs::create_dir(at("bin")).expect("bin");
        std::os::unix::fs::symlink(env!("CARGO_BIN_EXE_oxish"), at("bin/ssh")).expect("install as ssh");
        std::fs::create_dir(at(".ssh")).expect(".ssh");
        let port = variable("XINFRA_FIXTURE_A_PORT");
        let config = format!(
            "Host 127.0.0.1\n  IdentityFile {key}\nHost fixture\n  HostName 127.0.0.1\n  Port {port}\n  User {user}\n  IdentityFile {key}\n",
            key = variable("XINFRA_FIXTURE_KEY"),
            user = variable("XINFRA_FIXTURE_USER"),
        );
        std::fs::write(at(".ssh/config"), config).expect("config");
        let public: Vec<&str> = known_hosts_key.split_whitespace().take(2).collect();
        std::fs::write(at(".ssh/known_hosts"), format!("[127.0.0.1]:{port} {}\n", public.join(" "))).expect("known_hosts");
        let hashed = Command::new("ssh-keygen").args(["-q", "-H", "-f"]).arg(at(".ssh/known_hosts")).output();
        assert!(hashed.expect("ssh-keygen").status.success());
        let hashed = std::fs::read_to_string(at(".ssh/known_hosts")).expect("known_hosts");
        assert!(hashed.starts_with("|1|"), "{hashed}");
        Self { home }
    }

    fn git(&self, directory: &Path, args: &[&str]) -> Output {
        let path = std::env::var("PATH").expect("PATH");
        Command::new("git")
            .env_remove("GIT_SSH")
            .env_remove("GIT_SSH_COMMAND")
            .env_remove("GIT_SSH_VARIANT")
            .env_remove("SSH_AUTH_SOCK")
            .env("PATH", format!("{}:{path}", self.home.path().join("bin").display()))
            .env("HOME", self.home.path())
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_TRACE_PACKET", self.home.path().join("packets"))
            .args(["-c", "user.name=t", "-c", "user.email=t@example.invalid", "-c", "init.defaultBranch=main"])
            .args(["-c", "protocol.version=2"])
            .args(args)
            .current_dir(directory)
            .output()
            .expect("git runs")
    }

    fn must(&self, directory: &Path, args: &[&str]) -> String {
        let output = self.git(directory, args);
        assert!(output.status.success(), "git {args:?}: {}", String::from_utf8_lossy(&output.stderr));
        String::from_utf8(output.stdout).expect("UTF-8").trim().to_owned()
    }
}

fn server(script: &str) {
    let status = Command::new("docker")
        .args(["exec", "-u", &variable("XINFRA_FIXTURE_USER"), &variable("XINFRA_FIXTURE_A_CONTAINER"), "sh", "-c", script])
        .status()
        .expect("docker");
    assert!(status.success(), "{script}");
}

#[test]
fn git_clones_pushes_and_lists_over_both_url_forms_with_protocol_v2() {
    let client = Client::new(&variable("XINFRA_FIXTURE_A_HOST_KEY_PUB"));
    let user = variable("XINFRA_FIXTURE_USER");
    let port = variable("XINFRA_FIXTURE_A_PORT");
    for (name, url) in [
        ("scp.git", format!("{user}@fixture:scp.git")),
        ("uri.git", format!("ssh://{user}@127.0.0.1:{port}/home/{user}/uri.git")),
    ] {
        server(&format!("rm -rf ~/{name} && git init -q --bare -b main ~/{name}"));
        let work = tempfile::tempdir().expect("work");
        let seed = work.path().join("seed");
        client.must(work.path(), &["init", "-q", "seed"]);
        let content = vec![b'x'; 3 << 20];
        std::fs::write(seed.join("file"), &content).expect("file");
        client.must(&seed, &["add", "file"]);
        client.must(&seed, &["commit", "-q", "-m", "seed"]);
        client.must(&seed, &["push", "-q", &url, "main"]);
        let head = client.must(&seed, &["rev-parse", "HEAD"]);

        let packets = client.home.path().join("packets");
        std::fs::remove_file(&packets).expect("trace of the push");
        assert_eq!(client.must(work.path(), &["ls-remote", &url, "refs/heads/main"]), format!("{head}\trefs/heads/main"));
        client.must(work.path(), &["clone", "-q", &url, "clone"]);
        assert_eq!(std::fs::read(work.path().join("clone/file")).expect("cloned file"), content);
        let trace = std::fs::read_to_string(&packets).expect("packet trace");
        assert_eq!(trace.matches("< version 2").count(), 2, "{name}: protocol v2 was not negotiated");
    }
}

#[test]
fn usrs_fleet_sync_invocation_runs_a_script_by_host_alias() {
    let client = Client::new(&variable("XINFRA_FIXTURE_A_HOST_KEY_PUB"));
    let run = |host: &str| {
        Command::new(client.home.path().join("bin/ssh"))
            .env("HOME", client.home.path())
            .env_remove("SSH_AUTH_SOCK")
            .args(["-o", "BatchMode=yes", "-o", "ConnectTimeout=8", host, "cd ~ && id -un\nexit 3"])
            .stdin(std::process::Stdio::null())
            .output()
            .expect("ssh runs")
    };
    let output = run("fixture");
    assert_eq!(output.status.code(), Some(3), "{output:?}");
    assert_eq!(output.stdout, format!("{}\n", variable("XINFRA_FIXTURE_USER")).into_bytes());
    let unresolved = run("no-such-host.invalid");
    assert_eq!(unresolved.status.code(), Some(255));
    let diagnostics = String::from_utf8(unresolved.stderr).expect("UTF-8");
    assert!(
        diagnostics.lines().last().is_some_and(|line| line.contains("Could not resolve hostname")),
        "usr's fleet sync classifies failures by these words: {diagnostics}"
    );
}

#[test]
fn git_fails_when_the_hashed_entry_lists_another_key() {
    let client = Client::new(&variable("XINFRA_FIXTURE_B_HOST_KEY_PUB"));
    let output = client.git(client.home.path(), &["ls-remote", "fixture:any.git"]);
    assert_eq!(output.status.code(), Some(128));
    assert!(String::from_utf8_lossy(&output.stderr).contains("host key mismatch"), "{output:?}");
}
