use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::time::Duration;

use crate::channel::validate_environment;
use crate::known_hosts::matches_patterns;

const MAX_INCLUDE_DEPTH: usize = 16;

/// Connection settings named by `-o` options or an OpenSSH `ssh_config` file.
///
/// The first value given for a setting wins, as in OpenSSH, so apply options before files. Only the
/// keywords handled here are accepted. Any other keyword that applies to the connection is an
/// error, because dropping it could drop a restriction the user relies on.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Settings {
    /// The address to connect to instead of the name given (`HostName`).
    pub host_name: Option<String>,
    /// The remote user (`User`).
    pub user: Option<String>,
    /// The SSH port (`Port`).
    pub port: Option<u16>,
    /// Private keys to offer, in order (`IdentityFile`).
    pub identity_files: Vec<PathBuf>,
    /// Whether to offer only the identity files (`IdentitiesOnly`).
    pub identities_only: Option<bool>,
    /// The most time connecting may take (`ConnectTimeout`).
    pub connect_timeout: Option<Duration>,
    /// Environment variables to offer to the server when they are set (`SendEnv`).
    pub send_env: Vec<String>,
}

impl Settings {
    /// Apply one `Keyword=value` or `Keyword value` setting.
    pub fn apply(&mut self, setting: &str) -> Result<(), String> {
        let (keyword, values) = split_setting(setting)?.ok_or("empty setting")?;
        self.set(&keyword, &values)
    }

    /// Apply the settings `path` holds for `host`, the name as the user gave it.
    pub fn read_file(&mut self, path: &Path, host: &str) -> Result<(), String> {
        self.read(path, host, 0)
    }

    /// Apply `~/.ssh/config` for `host`. A missing file, or no `HOME`, applies nothing.
    pub fn read_user_file(&mut self, host: &str) -> Result<(), String> {
        match home_directory() {
            Some(home) => self.read_if_present(&home.join(".ssh/config"), host, 0),
            None => Ok(()),
        }
    }

    fn read_if_present(&mut self, path: &Path, host: &str, depth: usize) -> Result<(), String> {
        match std::fs::metadata(path) {
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
            _ => self.read(path, host, depth),
        }
    }

    fn read(&mut self, path: &Path, host: &str, depth: usize) -> Result<(), String> {
        let refuse = |detail: String| format!("{}: {detail}", path.display());
        let metadata = std::fs::metadata(path).map_err(|error| refuse(format!("cannot read: {error}")))?;
        let owner = metadata.uid();
        if metadata.is_file()
            && (metadata.mode() & 0o022 != 0 || (owner != 0 && owner != rustix::process::getuid().as_raw()))
        {
            return Err(refuse("must belong to you or root and be writable by nobody else".to_owned()));
        }
        let text = std::fs::read_to_string(path).map_err(|error| refuse(format!("cannot read: {error}")))?;
        let mut applies = true;
        for (index, line) in text.lines().enumerate() {
            self.read_line(line, host, depth, &mut applies)
                .map_err(|detail| format!("{}:{}: {detail}", path.display(), index + 1))?;
        }
        Ok(())
    }

    fn read_line(&mut self, line: &str, host: &str, depth: usize, applies: &mut bool) -> Result<(), String> {
        if line.trim_start().starts_with('#') {
            return Ok(());
        }
        let in_other_block = !*applies;
        let Some((keyword, values)) = (match split_setting(line) {
            Err(_) if in_other_block => return Ok(()),
            split => split?,
        }) else {
            return Ok(());
        };
        match keyword.as_str() {
            "host" if values.is_empty() => Err("Host needs a pattern".to_owned()),
            "host" => {
                *applies = matches_patterns(&values, host);
                Ok(())
            }
            "match" => Err("Match blocks are not supported".to_owned()),
            _ if in_other_block => Ok(()),
            "include" => values.iter().try_for_each(|value| self.include(value, host, depth)),
            _ => self.set(&keyword, &values),
        }
    }

    fn include(&mut self, value: &str, host: &str, depth: usize) -> Result<(), String> {
        if depth == MAX_INCLUDE_DEPTH {
            return Err("too many nested Include files".to_owned());
        }
        if value.contains(['*', '?', '[']) {
            return Err("Include does not support wildcards".to_owned());
        }
        let mut path = local_path(value)?;
        if path.is_relative() {
            path = home_directory().ok_or("HOME is unset")?.join(".ssh").join(path);
        }
        self.read_if_present(&path, host, depth + 1)
    }

    fn set(&mut self, keyword: &str, values: &[String]) -> Result<(), String> {
        if keyword == "sendenv" {
            for name in values {
                validate_environment(&[(name.clone(), String::new())])
                    .map_err(|_| format!("SendEnv supports plain variable names only, not {name}"))?;
            }
            self.send_env.extend_from_slice(values);
            return Ok(());
        }
        let [value] = values else {
            return Err(format!("{keyword} needs one value"));
        };
        match keyword {
            "hostname" => keep_first(&mut self.host_name, literal(value)?),
            "user" => keep_first(&mut self.user, literal(value)?),
            "port" => match value.parse() {
                Ok(port) if port > 0 => keep_first(&mut self.port, port),
                _ => return Err(format!("{value} is not a port number")),
            },
            "identityfile" => self.identity_files.push(local_path(value)?),
            "identitiesonly" => keep_first(&mut self.identities_only, yes_or_no(value)?),
            "connecttimeout" => match value.parse() {
                Ok(count) if count > 0 => keep_first(&mut self.connect_timeout, Duration::from_secs(count)),
                _ => return Err("ConnectTimeout needs a whole number of seconds above zero".to_owned()),
            },
            // The client never prompts, so both values describe it.
            "batchmode" => {
                yes_or_no(value)?;
            }
            "stricthostkeychecking" => {
                if !value.eq_ignore_ascii_case("ask") && !matches!(yes_or_no(value), Ok(true)) {
                    return Err(format!(
                        "StrictHostKeyChecking={value} is not supported: unknown and changed host keys are always refused"
                    ));
                }
            }
            "preferredauthentications" => {
                if !value.split(',').any(|method| method == "publickey") {
                    return Err("PreferredAuthentications must allow publickey, the only supported method".to_owned());
                }
            }
            _ => return Err(format!("{keyword} is not supported")),
        }
        Ok(())
    }
}

fn keep_first<T>(slot: &mut Option<T>, value: T) {
    slot.get_or_insert(value);
}

fn yes_or_no(value: &str) -> Result<bool, String> {
    match value.to_ascii_lowercase().as_str() {
        "yes" | "true" => Ok(true),
        "no" | "false" => Ok(false),
        _ => Err(format!("expected yes or no, not {value}")),
    }
}

/// Refuse the `%` tokens and `${}` variables OpenSSH would expand, and an empty value.
fn literal(value: &str) -> Result<String, String> {
    if value.is_empty() || value.contains('%') || value.contains("${") {
        return Err(format!("{value:?} is empty or uses % tokens or variables, which are not supported"));
    }
    Ok(value.to_owned())
}

fn local_path(value: &str) -> Result<PathBuf, String> {
    let value = literal(value)?;
    match value.strip_prefix("~/") {
        Some(rest) => Ok(home_directory().ok_or("HOME is unset")?.join(rest)),
        None if value.starts_with('~') => Err(format!("{value}: only ~/ is supported")),
        None => Ok(PathBuf::from(value)),
    }
}

pub(crate) fn home_directory() -> Option<PathBuf> {
    std::env::var_os("HOME").filter(|home| !home.is_empty()).map(PathBuf::from)
}

/// Split a setting into its lowercase keyword and its values. A blank one is `None`.
fn split_setting(text: &str) -> Result<Option<(String, Vec<String>)>, String> {
    let text = text.trim();
    if text.is_empty() {
        return Ok(None);
    }
    let end = text
        .find(|character: char| character == '=' || character.is_whitespace())
        .unwrap_or(text.len());
    let (keyword, rest) = text.split_at(end);
    let rest = rest.trim_start();
    let mut rest = rest.strip_prefix('=').unwrap_or(rest).trim_start();
    let mut values = Vec::new();
    while !rest.is_empty() && !rest.starts_with('#') {
        let (value, after) = if let Some(quoted) = rest.strip_prefix('"') {
            quoted.split_once('"').ok_or("unterminated quote")?
        } else {
            rest.split_at(rest.find(char::is_whitespace).unwrap_or(rest.len()))
        };
        if value.contains(['"', '\'', '\\']) || !(after.is_empty() || after.starts_with(char::is_whitespace)) {
            return Err("only whole values in double quotes are supported".to_owned());
        }
        values.push(value.to_owned());
        rest = after.trim_start();
    }
    Ok(Some((keyword.to_ascii_lowercase(), values)))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn read(text: &str, host: &str) -> Result<Settings, String> {
        let directory = tempfile::tempdir().expect("tempdir");
        let path = directory.path().join("config");
        std::fs::write(&path, text).expect("config");
        let mut settings = Settings::default();
        settings.read_file(&path, host).map(|()| settings)
    }

    #[test]
    fn options_and_files_share_keywords_and_the_first_value_wins() {
        let directory = tempfile::tempdir().expect("tempdir");
        let path = directory.path().join("config");
        std::fs::write(
            &path,
            "User file # trailing comment\nport = 2200\nIdentityFile /k/one\nIdentityFile \"/k/a b\"\nHostName 10.0.0.1\n",
        )
        .expect("config");
        let mut settings = Settings::default();
        for option in ["user=option", "ConnectTimeout 8", "SendEnv=GIT_PROTOCOL LANG", "IdentityFile=/k/zero"] {
            settings.apply(option).expect(option);
        }
        settings.read_file(&path, "any").expect("reads");
        assert_eq!(
            settings,
            Settings {
                host_name: Some("10.0.0.1".to_owned()),
                user: Some("option".to_owned()),
                port: Some(2200),
                identity_files: ["/k/zero", "/k/one", "/k/a b"].map(PathBuf::from).to_vec(),
                identities_only: None,
                connect_timeout: Some(Duration::from_secs(8)),
                send_env: vec!["GIT_PROTOCOL".to_owned(), "LANG".to_owned()],
            }
        );
    }

    #[test]
    fn only_matching_host_blocks_apply() {
        let text = "Port 1\nHost web *.example !secret.example\n  User web\nHost other\n  User other\n  ProxyJump gate\n  Broken 'x\nHost *\n  IdentitiesOnly yes\n";
        let user = |host: &str| read(text, host).expect("reads").user;
        assert_eq!(user("web").as_deref(), Some("web"));
        assert_eq!(user("a.example").as_deref(), Some("web"));
        assert_eq!(user("secret.example"), None);
        let elsewhere = read(text, "elsewhere").expect("a block for another host is not judged");
        assert_eq!((elsewhere.port, elsewhere.identities_only), (Some(1), Some(true)));
        let error = read(text, "other").expect_err("ProxyJump applies");
        assert!(error.contains("config:6: proxyjump is not supported"), "{error}");
    }

    #[test]
    fn settings_the_client_cannot_honor_are_refused() {
        for option in [
            "StrictHostKeyChecking=no",
            "StrictHostKeyChecking=off",
            "StrictHostKeyChecking=accept-new",
            "UserKnownHostsFile=/dev/null",
            "ProxyCommand=nc %h %p",
            "ForwardAgent=yes",
            "PreferredAuthentications=password",
            "PubkeyAuthentication=no",
            "HostKeyAlgorithms=ssh-rsa",
            "SendEnv=LC_*",
            "SendEnv=-LANG",
            "BatchMode=maybe",
            "ConnectTimeout=0",
            "Port=0",
            "Port=65536",
            "HostName=%h.example",
            "IdentityFile=~root/key",
            "IdentityFile=${KEY}",
            "User=",
            "User",
            "User=a b",
            "User=\"a",
            "",
        ] {
            assert!(Settings::default().apply(option).is_err(), "{option:?} was accepted");
        }
        for option in [
            "BatchMode=yes",
            "batchmode no",
            "StrictHostKeyChecking=yes",
            "StrictHostKeyChecking=ask",
            "PreferredAuthentications=password,publickey",
        ] {
            assert_eq!(
                Settings::default().apply(option),
                Ok(()),
                "{option:?} describes what the client does anyway"
            );
        }
    }

    #[test]
    fn match_blocks_and_files_others_can_write_are_refused() {
        use std::os::unix::fs::PermissionsExt;
        assert!(read("Match all\n", "web").expect_err("Match").contains("Match"));
        let directory = tempfile::tempdir().expect("tempdir");
        let path = directory.path().join("config");
        std::fs::write(&path, "User web\n").expect("config");
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o620)).expect("chmod");
        assert!(Settings::default().read_file(&path, "web").expect_err("mode").contains("writable"));
        assert!(Settings::default().read_file(&directory.path().join("absent"), "web").is_err());
        Settings::default().read_file(Path::new("/dev/null"), "web").expect("an empty device");
    }

    #[test]
    fn includes_apply_in_place_and_missing_ones_are_skipped() {
        let directory = tempfile::tempdir().expect("tempdir");
        let at = |name: &str| directory.path().join(name);
        std::fs::write(at("more"), "Host web\n  User included\nHost none\n").expect("more");
        std::fs::write(at("loop"), format!("Include {}\n", at("loop").display())).expect("loop");
        std::fs::write(
            at("config"),
            format!("Include {} {}\nPort 7\nUser main\n", at("absent").display(), at("more").display()),
        )
        .expect("config");
        let mut settings = Settings::default();
        settings.read_file(&at("config"), "web").expect("reads");
        assert_eq!((settings.user.as_deref(), settings.port), (Some("included"), Some(7)));
        assert!(Settings::default().read_file(&at("loop"), "web").expect_err("loop").contains("nested"));
        assert!(read("Include /etc/ssh/*.conf\n", "web").is_err());
    }
}
