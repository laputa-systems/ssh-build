use std::path::Path;

use data_encoding::BASE64;

use crate::error::Error;
use crate::hashed_host::HashedHost;

#[derive(Debug, Clone, PartialEq, Eq)]
enum Hosts {
    Patterns(Vec<String>),
    Hashed(HashedHost),
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct Entry {
    revoked: bool,
    hosts: Hosts,
    blob: Vec<u8>,
}

/// Host keys read from an OpenSSH `known_hosts` file.
///
/// Plain host names, `[host]:port` forms, comma lists, `*` and `?` wildcards,
/// `!` negation, hashed names and `@revoked` markers are honored. A line that
/// cannot make a host trusted here (`@cert-authority`, an unknown marker, a
/// malformed entry) is skipped, which can only trust less than its author
/// meant. A `@revoked` line that cannot be read fails the whole file, because
/// skipping it would trust more.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct KnownHosts {
    entries: Vec<Entry>,
}

/// What a `known_hosts` file says about the key a server presented.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    /// An entry for this endpoint lists exactly this key.
    Trusted,
    /// A `@revoked` entry for this endpoint lists this key.
    Revoked,
    /// Entries exist for this endpoint, and none lists this key.
    Changed,
    /// No entry names this endpoint.
    Unknown,
}

fn invalid(line: usize, detail: &str) -> Error {
    Error::InvalidTrust {
        detail: format!("known_hosts line {line}: {detail}"),
    }
}

fn parse_entry(fields: &mut std::str::SplitWhitespace<'_>, revoked: bool) -> Result<Entry, &'static str> {
    let names = fields.next().ok_or("missing host")?;
    let key_type = fields.next().ok_or("missing key type")?;
    let encoded = fields.next().ok_or("missing key")?;
    let blob = BASE64.decode(encoded.as_bytes()).map_err(|_| "key is not base64")?;
    let declared = blob
        .get(4..)
        .zip(blob.get(..4))
        .and_then(|(rest, length)| {
            let length = u32::from_be_bytes(length.try_into().ok()?) as usize;
            rest.get(..length)
        })
        .ok_or("key blob is truncated")?;
    if declared != key_type.as_bytes() {
        return Err("key type differs from the key blob");
    }
    let hosts = if names.starts_with('|') {
        Hosts::Hashed(HashedHost::parse(names).ok_or("malformed hashed host name")?)
    } else {
        let patterns = names
            .split(',')
            .map(|pattern| pattern.to_ascii_lowercase())
            .collect::<Vec<_>>();
        if patterns.iter().any(|pattern| pattern.is_empty() || pattern == "!") {
            return Err("empty host pattern");
        }
        Hosts::Patterns(patterns)
    };
    Ok(Entry { revoked, hosts, blob })
}

/// The name `known_hosts` lists an endpoint under.
pub(crate) fn endpoint_name(host: &str, port: u16) -> String {
    let host = host.to_ascii_lowercase();
    if port == 22 { host } else { format!("[{host}]:{port}") }
}

impl KnownHosts {
    /// Read and parse a `known_hosts` file.
    pub fn from_file(path: &Path) -> Result<Self, Error> {
        let bytes = std::fs::read(path).map_err(|error| Error::InvalidTrust {
            detail: format!("cannot read {}: {error}", path.display()),
        })?;
        Self::parse(&String::from_utf8_lossy(&bytes))
    }

    /// Parse `known_hosts` text. Only a malformed `@revoked` line is an error.
    pub fn parse(text: &str) -> Result<Self, Error> {
        let mut entries = Vec::new();
        for (index, line) in text.lines().enumerate() {
            let line = line.trim();
            if line.starts_with('#') {
                continue;
            }
            let mut fields = line.split_whitespace();
            let revoked = line.starts_with("@revoked") && fields.next() == Some("@revoked");
            if !revoked && line.starts_with('@') {
                continue;
            }
            match parse_entry(&mut fields, revoked) {
                Ok(entry) => entries.push(entry),
                Err(detail) if revoked => return Err(invalid(index + 1, detail)),
                Err(_) => {}
            }
        }
        Ok(Self { entries })
    }

    /// Judge the key a server presented for an endpoint.
    pub fn judge(&self, host: &str, port: u16, blob: &[u8]) -> Verdict {
        let name = endpoint_name(host, port);
        let mut named = false;
        let mut trusted = false;
        for entry in self.entries.iter().filter(|entry| entry.matches(&name)) {
            if entry.blob == blob {
                if entry.revoked {
                    return Verdict::Revoked;
                }
                trusted = true;
            } else if !entry.revoked {
                named = true;
            }
        }
        match (trusted, named) {
            (true, _) => Verdict::Trusted,
            (false, true) => Verdict::Changed,
            (false, false) => Verdict::Unknown,
        }
    }
}

impl Entry {
    fn matches(&self, name: &str) -> bool {
        match &self.hosts {
            Hosts::Patterns(patterns) => matches_patterns(patterns, name),
            Hosts::Hashed(hashed) => hashed.matches(name),
        }
    }
}

/// Whether `name` matches a pattern of the list and none of its `!` patterns.
pub(crate) fn matches_patterns(patterns: &[String], name: &str) -> bool {
    let mut matched = false;
    for pattern in patterns {
        match pattern.strip_prefix('!') {
            Some(negated) if glob(negated, name) => return false,
            Some(_) => {}
            None => matched |= glob(pattern, name),
        }
    }
    matched
}

fn glob(pattern: &str, name: &str) -> bool {
    let pattern = pattern.as_bytes();
    let name = name.as_bytes();
    let (mut p, mut n) = (0, 0);
    let mut backtrack: Option<(usize, usize)> = None;
    while n < name.len() {
        if p < pattern.len() && (pattern[p] == b'?' || pattern[p] == name[n]) {
            p += 1;
            n += 1;
        } else if p < pattern.len() && pattern[p] == b'*' {
            backtrack = Some((p, n));
            p += 1;
        } else if let Some((star, matched)) = backtrack {
            p = star + 1;
            n = matched + 1;
            backtrack = Some((star, matched + 1));
        } else {
            return false;
        }
    }
    pattern[p..].iter().all(|byte| *byte == b'*')
}

#[cfg(test)]
mod tests {
    use super::*;

    fn blob(label: &str) -> Vec<u8> {
        let mut blob = Vec::new();
        blob.extend_from_slice(&11u32.to_be_bytes());
        blob.extend_from_slice(b"ssh-ed25519");
        blob.extend_from_slice(&(label.len() as u32).to_be_bytes());
        blob.extend_from_slice(label.as_bytes());
        blob
    }

    fn line(hosts: &str, label: &str) -> String {
        format!("{hosts} ssh-ed25519 {}\n", BASE64.encode(&blob(label)))
    }

    #[test]
    fn a_listed_key_is_trusted_for_its_host_only() {
        let hosts = KnownHosts::parse(&line("web.example", "a")).expect("parses");
        assert_eq!(hosts.judge("web.example", 22, &blob("a")), Verdict::Trusted);
        assert_eq!(hosts.judge("WEB.example", 22, &blob("a")), Verdict::Trusted);
        assert_eq!(hosts.judge("db.example", 22, &blob("a")), Verdict::Unknown);
    }

    #[test]
    fn a_different_key_for_a_known_host_is_a_change_not_an_unknown() {
        let hosts = KnownHosts::parse(&line("web.example", "a")).expect("parses");
        assert_eq!(hosts.judge("web.example", 22, &blob("b")), Verdict::Changed);
    }

    #[test]
    fn nonstandard_ports_need_the_bracket_form() {
        let text = line("web.example", "a") + &line("[web.example]:2222", "b");
        let hosts = KnownHosts::parse(&text).expect("parses");
        assert_eq!(hosts.judge("web.example", 2222, &blob("b")), Verdict::Trusted);
        assert_eq!(hosts.judge("web.example", 2222, &blob("a")), Verdict::Changed);
        assert_eq!(hosts.judge("web.example", 22, &blob("a")), Verdict::Trusted);
        assert_eq!(hosts.judge("web.example", 2223, &blob("b")), Verdict::Unknown);
    }

    #[test]
    fn wildcards_negation_and_lists_follow_openssh() {
        let hosts = KnownHosts::parse(&line("*.example,!secret.example,10.0.0.?", "a")).expect("parses");
        assert_eq!(hosts.judge("web.example", 22, &blob("a")), Verdict::Trusted);
        assert_eq!(hosts.judge("secret.example", 22, &blob("a")), Verdict::Unknown);
        assert_eq!(hosts.judge("10.0.0.7", 22, &blob("a")), Verdict::Trusted);
        assert_eq!(hosts.judge("10.0.0.17", 22, &blob("a")), Verdict::Unknown);
    }

    #[test]
    fn a_revocation_overrides_a_trusting_line() {
        let text = line("web.example", "a") + &format!("@revoked {}", line("*", "a"));
        let hosts = KnownHosts::parse(&text).expect("parses");
        assert_eq!(hosts.judge("web.example", 22, &blob("a")), Verdict::Revoked);
        assert_eq!(hosts.judge("web.example", 22, &blob("b")), Verdict::Changed);
    }

    #[test]
    fn comments_and_blank_lines_are_ignored() {
        let text = format!("# trusted\n\n{}   \n", line("web.example", "a").trim_end());
        let hosts = KnownHosts::parse(&text).expect("parses");
        assert_eq!(hosts.judge("web.example", 22, &blob("a")), Verdict::Trusted);
    }

    // `ssh-keygen -H` wrote these for web.example and [web.example]:2222.
    const HASHED: &str = "|1|BByjtf+n8QUlcC7UdgdY/JvAne8=|ioGuqmPvUT4hCP8697+J57axll8=";
    const HASHED_2222: &str = "|1|fsRwPoKrgRYL3bWHtpXZewqA000=|aV2nb1ICaYj9k8/Es5kEA/W+vIU=";

    #[test]
    fn a_hashed_name_is_looked_up_like_a_plain_one() {
        let hosts = KnownHosts::parse(&(line(HASHED, "a") + &line(HASHED_2222, "b"))).expect("parses");
        assert_eq!(hosts.judge("WEB.example", 22, &blob("a")), Verdict::Trusted);
        assert_eq!(hosts.judge("web.example", 22, &blob("b")), Verdict::Changed);
        assert_eq!(hosts.judge("web.example", 2222, &blob("b")), Verdict::Trusted);
        assert_eq!(hosts.judge("db.example", 22, &blob("a")), Verdict::Unknown);
        assert_eq!(hosts.judge("web.example", 2223, &blob("b")), Verdict::Unknown);
    }

    #[test]
    fn a_revocation_can_name_a_hashed_host() {
        let text = line("web.example", "a") + &format!("@revoked {}", line(HASHED, "a"));
        let hosts = KnownHosts::parse(&text).expect("parses");
        assert_eq!(hosts.judge("web.example", 22, &blob("a")), Verdict::Revoked);
    }

    #[test]
    fn unusable_lines_trust_nothing_and_leave_the_rest_usable() {
        let authority = format!("@cert-authority {}", line("*.example", "ca"));
        for unusable in [
            authority.as_str(),
            "@bogus web.example ssh-ed25519 AAAA\n",
            "web.example ssh-ed25519\n",
            "web.example ssh-ed25519 not*base64\n",
            "web.example ssh-rsa AAAAC3NzaC1lZDI1NTE5AAAAIA==\n",
            "web.example,,x ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAAA==\n",
            "|1|c2FsdA==|aGFzaA== ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAAA==\n",
            "|2|x|y ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAAA==\n",
            "web.example 1024 35 1234567890\n",
        ] {
            let alone = KnownHosts::parse(unusable).expect("skipped");
            assert_eq!(alone, KnownHosts::default(), "{unusable:?}");
            let mixed = KnownHosts::parse(&(unusable.to_owned() + &line("web.example", "a"))).expect("parses");
            assert_eq!(mixed.judge("web.example", 22, &blob("a")), Verdict::Trusted, "{unusable:?}");
            assert_eq!(mixed.judge("web.example", 22, &blob("ca")), Verdict::Changed, "{unusable:?}");
        }
    }

    #[test]
    fn an_unreadable_revocation_fails_the_whole_file() {
        for bad in [
            "@revoked\n",
            "@revoked web.example ssh-ed25519\n",
            "@revoked web.example ssh-ed25519 not*base64\n",
            "@revoked web.example ssh-rsa AAAAC3NzaC1lZDI1NTE5AAAAIA==\n",
            "@revoked |1|c2FsdA==|aGFzaA== ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAAA==\n",
        ] {
            let text = line("web.example", "a") + bad;
            assert!(matches!(KnownHosts::parse(&text), Err(Error::InvalidTrust { .. })), "{bad:?}");
        }
    }

    #[test]
    fn arbitrary_text_is_parsed_or_refused_never_panicked_on() {
        let mut state = 0x9e37_79b9_7f4a_7c15u64;
        let mut next = move || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state
        };
        let alphabet = b"@|*?!,[]:# \tabcssh-ed25519AAAAC3NzaC1lZDI1NTE5\n=/+";
        for _ in 0..4000 {
            let length = (next() % 120) as usize;
            let text: String = (0..length)
                .map(|_| alphabet[(next() % alphabet.len() as u64) as usize] as char)
                .collect();
            let _ = KnownHosts::parse(&text);
        }
    }

    #[test]
    fn an_empty_file_trusts_nothing() {
        let hosts = KnownHosts::parse("").expect("parses");
        assert_eq!(hosts.judge("web.example", 22, &blob("a")), Verdict::Unknown);
    }
}
