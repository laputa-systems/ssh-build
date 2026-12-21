//! Git-only command policy
//!
//! Turns the command string of an SSH `exec` request into a fixed argument vector for one of
//! the Git service programs found in a trusted directory chosen by the server operator. A
//! client never selects an executable, a filesystem path outside the repository root, or an
//! option.
//!
//! Trust boundary: the repository root and the Git binary directory must be owned by the
//! server's user and must not be writable by anyone else, and so must every repository
//! directory below the root (a repository that fails this is reported as not found). Repositories are trusted (their config and hooks run as the
//! server's user); a push cannot change them. Repository names are resolved component by
//! component without following symlinks, then the result is checked against the canonical
//! root. A writer who can replace a directory between that check and Git opening it is
//! outside the model.
//!
//! With a repositories file ([`GitPolicy::with_repositories()`]) the names clients use form a
//! closed set: the file maps each public name to a directory below the root, and a name it does
//! not hold is reported as not found without looking at the filesystem. Every key then needs a
//! scope naming the directories it may read and write. The file is read again for every command,
//! so a changed mapping applies without a restart; a missing, unsafe or malformed file refuses
//! every command.

use std::{
    collections::BTreeMap,
    ffi::OsString,
    fs, io,
    os::unix::fs::{MetadataExt, PermissionsExt},
    path::{Path, PathBuf},
};

pub use proto::auth::{GitAccess, GitScope, KeyOptions};
use thiserror::Error;

use crate::private_file::read_private_file;

/// Longest accepted `exec` command, in bytes
const MAX_COMMAND_LEN: usize = 4096;
/// Longest accepted repository name, in bytes
const MAX_NAME_LEN: usize = 1024;
/// Deepest accepted repository name, in path components
const MAX_NAME_DEPTH: usize = 8;

/// The Git programs a client may reach over SSH
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GitService {
    /// `git-upload-pack`: fetch, clone, `ls-remote`
    UploadPack,
    /// `git-receive-pack`: push
    ReceivePack,
    /// `git-upload-archive`: `git archive --remote`, only served with a repositories file
    UploadArchive,
}

impl GitService {
    fn parse(word: &str) -> Option<Self> {
        match word {
            "git-upload-pack" => Some(Self::UploadPack),
            "git-receive-pack" => Some(Self::ReceivePack),
            "git-upload-archive" => Some(Self::UploadArchive),
            _ => None,
        }
    }

    fn program(self) -> &'static str {
        match self {
            Self::UploadPack => "git-upload-pack",
            Self::ReceivePack => "git-receive-pack",
            Self::UploadArchive => "git-upload-archive",
        }
    }

    fn required_access(self) -> GitAccess {
        match self {
            Self::UploadPack | Self::UploadArchive => GitAccess::Read,
            Self::ReceivePack => GitAccess::Write,
        }
    }
}

/// A validated Git invocation: absolute program, explicit arguments, fixed environment
#[derive(Debug, PartialEq, Eq)]
pub struct GitCommand {
    /// Which service was requested
    pub service: GitService,
    /// Absolute path of the service program inside the trusted Git directory
    pub program: PathBuf,
    /// Arguments, ending with the canonical repository path
    pub args: Vec<OsString>,
    /// Complete environment of the child; nothing is inherited
    pub env: Vec<(OsString, OsString)>,
}

/// Why a command or the policy configuration was rejected
#[derive(Debug, Error, PartialEq, Eq)]
pub enum PolicyError {
    /// The command is not exactly `<git-service> <repository>`
    #[error("command is not a supported Git command")]
    Command,
    /// The command names a service this server does not run
    #[error("unsupported Git service")]
    Service,
    /// The repository argument is malformed
    #[error("malformed repository argument")]
    Argument,
    /// The repository name is not an acceptable relative name
    #[error("invalid repository name")]
    Name,
    /// The repository does not exist under the root or is not a bare repository
    #[error("repository not found")]
    NotFound,
    /// The key does not carry the access the service needs
    #[error("access denied")]
    Denied,
    /// The server configuration is unsafe
    #[error("{0}")]
    Config(String),
}

/// Immutable Git policy: where repositories live and which Git binaries run
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GitPolicy {
    repo_root: PathBuf,
    git_dir: PathBuf,
    repositories: Option<PathBuf>,
}

impl GitPolicy {
    /// Validate and canonicalize the repository root and the trusted Git binary directory
    pub fn new(repo_root: &Path, git_dir: &Path) -> Result<Self, PolicyError> {
        let repo_root = trusted_dir(repo_root, "repository root")?;
        let git_dir = trusted_dir(git_dir, "git directory")?;
        for program in ["git", "git-upload-pack", "git-receive-pack"] {
            trusted_program(&git_dir, program)?;
        }
        Ok(Self { repo_root, git_dir, repositories: None })
    }

    /// Serve only the public names in `file`, to keys that carry a repository scope
    ///
    /// The file is TOML with one `"public/name" = "directory"` line per name. Names are written
    /// without `.git`, compared without case, and reached with or without `.git`. Directories are
    /// relative to the repository root. The file must be as private as the authorized keys file.
    /// It is read for every command, and while it is missing or malformed every command is refused.
    pub fn with_repositories(mut self, file: &Path) -> Result<Self, PolicyError> {
        if !file.is_absolute() {
            return Err(config("repositories file must be an absolute path".to_owned()));
        }
        trusted_program(&self.git_dir, GitService::UploadArchive.program())?;
        self.repositories = Some(file.to_owned());
        Ok(self)
    }

    pub(crate) fn check_repositories(&self) -> Result<(), PolicyError> {
        match &self.repositories {
            Some(file) => PublicNames::load(file).map(|_| ()),
            None => Ok(()),
        }
    }

    /// The file of public names, when this policy serves only those
    pub fn repositories(&self) -> Option<&Path> {
        self.repositories.as_deref()
    }

    /// The canonical repository root
    pub fn repo_root(&self) -> &Path {
        &self.repo_root
    }

    /// The canonical trusted Git binary directory
    pub fn git_dir(&self) -> &Path {
        &self.git_dir
    }

    /// Validate an `exec` command for a key with the given options
    ///
    /// A key scope only counts with a repositories file and `git-access` only without one, so
    /// neither can stand in for the other.
    pub fn authorize(&self, command: &[u8], key: &KeyOptions) -> Result<GitCommand, PolicyError> {
        let command = parse_command(command)?;
        let service = GitService::parse(command.service).ok_or(PolicyError::Service)?;
        let repository = match &self.repositories {
            Some(file) => {
                let names = PublicNames::load(file)?;
                let directory = names.directory(&command.argument).ok_or(PolicyError::NotFound)?;
                let scope = key.git_scope.as_ref();
                if !scope.is_some_and(|scope| scope.allows(directory, service.required_access())) {
                    return Err(PolicyError::Denied);
                }
                self.resolve(directory)?
            }
            None if service == GitService::UploadArchive => return Err(PolicyError::Service),
            None => {
                if key.git_scope.is_some()
                    || !key.git_access.is_some_and(|granted| granted.allows(service.required_access()))
                {
                    return Err(PolicyError::Denied);
                }
                self.resolve(&normalize_name(&command.argument)?)?
            }
        };

        let mut args = Vec::new();
        if service == GitService::UploadPack {
            args.push(OsString::from("--strict"));
        }
        args.push(repository.into_os_string());

        Ok(GitCommand {
            service,
            program: self.git_dir.join(service.program()),
            args,
            env: self.environment(),
        })
    }

    fn environment(&self) -> Vec<(OsString, OsString)> {
        let git_dir = self.git_dir.as_os_str();
        let settings = [("receive.fsckObjects", "true"), ("transfer.fsckObjects", "true")];
        let mut env: Vec<(OsString, OsString)> = vec![
            ("PATH".into(), git_dir.into()),
            ("GIT_EXEC_PATH".into(), git_dir.into()),
            ("HOME".into(), self.repo_root.as_os_str().into()),
            ("GIT_CONFIG_NOSYSTEM".into(), "1".into()),
            ("GIT_CONFIG_GLOBAL".into(), "/dev/null".into()),
            ("LC_ALL".into(), "C".into()),
            ("GIT_CONFIG_COUNT".into(), settings.len().to_string().into()),
        ];
        for (index, (key, value)) in settings.iter().enumerate() {
            env.push((format!("GIT_CONFIG_KEY_{index}").into(), (*key).into()));
            env.push((format!("GIT_CONFIG_VALUE_{index}").into(), (*value).into()));
        }
        env
    }

    fn resolve(&self, name: &str) -> Result<PathBuf, PolicyError> {
        let mut path = self.repo_root.clone();
        let components: Vec<&str> = name.split('/').collect();
        for (index, component) in components.iter().enumerate() {
            path.push(component);
            let meta = fs::symlink_metadata(&path).map_err(not_found)?;
            if !meta.file_type().is_dir() {
                return Err(PolicyError::NotFound);
            }
            if index + 1 < components.len() && looks_like_repository(&path) {
                return Err(PolicyError::NotFound);
            }
        }

        if !looks_like_repository(&path) {
            return Err(PolicyError::NotFound);
        }
        let meta = fs::symlink_metadata(&path).map_err(not_found)?;
        if meta.uid() != rustix::process::geteuid().as_raw() || meta.permissions().mode() & 0o022 != 0 {
            return Err(PolicyError::NotFound);
        }

        let canonical = fs::canonicalize(&path).map_err(not_found)?;
        if canonical != path || !canonical.starts_with(&self.repo_root) {
            return Err(PolicyError::NotFound);
        }
        Ok(canonical)
    }
}

/// The public names clients may use, in lower case, with the directory each one serves
struct PublicNames(BTreeMap<String, String>);

impl PublicNames {
    fn load(file: &Path) -> Result<Self, PolicyError> {
        let refuse = |reason: String| config(format!("repositories file {}: {reason}", file.display()));
        let text = read_private_file(file, "repositories").map_err(|error| refuse(format!("{error:#}")))?;
        let entries = toml::from_str::<BTreeMap<String, String>>(&text).map_err(|error| refuse(error.to_string()))?;
        let mut names = BTreeMap::new();
        for (name, directory) in entries {
            if !is_public_name(&name) {
                return Err(refuse(format!("{name:?} is not a public repository name")));
            }
            if directory.starts_with('/') || normalize_name(&directory).is_err() {
                return Err(refuse(format!("{directory:?} is not a directory below the repository root")));
            }
            if names.insert(name.to_ascii_lowercase(), directory).is_some() {
                return Err(refuse(format!("{name:?} appears twice")));
            }
        }
        Ok(Self(names))
    }

    fn directory(&self, argument: &str) -> Option<&str> {
        let name = argument.strip_prefix('/').unwrap_or(argument).to_ascii_lowercase();
        self.0.get(name.strip_suffix(".git").unwrap_or(&name)).map(String::as_str)
    }
}

/// Unlike a directory, a public name may have a component such as `.github`
fn is_public_name(name: &str) -> bool {
    name.len() <= MAX_NAME_LEN
        && !name.to_ascii_lowercase().ends_with(".git")
        && name.split('/').count() <= MAX_NAME_DEPTH
        && name.split('/').all(|component| {
            !matches!(component, "" | "." | "..")
                && !component.starts_with('-')
                && component.chars().all(is_name_char)
        })
}

/// A validated `GIT_PROTOCOL` value to pass to the child, if the client's value is acceptable
pub fn validate_protocol(value: &str) -> Option<&'static str> {
    match value {
        "version=2" => Some("version=2"),
        _ => None,
    }
}

struct ParsedCommand<'a> {
    service: &'a str,
    argument: String,
}

fn parse_command(command: &[u8]) -> Result<ParsedCommand<'_>, PolicyError> {
    if command.len() > MAX_COMMAND_LEN {
        return Err(PolicyError::Command);
    }
    let command = core::str::from_utf8(command).map_err(|_| PolicyError::Command)?;
    if command.chars().any(char::is_control) {
        return Err(PolicyError::Command);
    }
    let (service, rest) = command.split_once(' ').ok_or(PolicyError::Command)?;
    if service.is_empty() || rest.is_empty() || rest.starts_with(' ') {
        return Err(PolicyError::Command);
    }
    Ok(ParsedCommand {
        service,
        argument: unquote(rest)?,
    })
}

/// Parse exactly what Git's `sq_quote` produces, or a bare word of safe characters
///
/// Quoted form: single-quoted runs, with `'\''` for a quote and `'\!'` for an exclamation
/// mark. Nothing may follow the argument.
fn unquote(argument: &str) -> Result<String, PolicyError> {
    if !argument.starts_with('\'') {
        let safe = |c: char| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-' | '/' | '~');
        return match argument.chars().all(safe) {
            true => Ok(argument.to_owned()),
            false => Err(PolicyError::Argument),
        };
    }

    let mut out = String::new();
    let mut rest = argument;
    while !rest.is_empty() {
        if let Some(after) = rest.strip_prefix('\'') {
            let (literal, after) = after.split_once('\'').ok_or(PolicyError::Argument)?;
            out.push_str(literal);
            rest = after;
        } else if let Some(after) = rest.strip_prefix("\\'") {
            out.push('\'');
            rest = after;
        } else if let Some(after) = rest.strip_prefix("\\!") {
            out.push('!');
            rest = after;
        } else {
            return Err(PolicyError::Argument);
        }
    }
    Ok(out)
}

/// Turn the client's repository argument into a root-relative name
///
/// `ssh://host/repo.git` URLs always send a leading slash, so one is stripped; the name is
/// then relative to the repository root either way. A client can never name a path outside
/// the root: every component is a plain word.
fn normalize_name(argument: &str) -> Result<String, PolicyError> {
    let name = argument.strip_prefix('/').unwrap_or(argument);
    if name.is_empty() || name.len() > MAX_NAME_LEN {
        return Err(PolicyError::Name);
    }
    let components: Vec<&str> = name.split('/').collect();
    if components.len() > MAX_NAME_DEPTH {
        return Err(PolicyError::Name);
    }
    let valid = |component: &&str| {
        !component.is_empty()
            && !component.starts_with(['.', '-'])
            && component.chars().all(is_name_char)
    };
    match components.iter().all(valid) {
        true => Ok(name.to_owned()),
        false => Err(PolicyError::Name),
    }
}

fn is_name_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-')
}

/// A bare repository has a `HEAD` file and `objects` and `refs` directories, none of them symlinks
fn looks_like_repository(path: &Path) -> bool {
    [("HEAD", false), ("objects", true), ("refs", true)]
        .iter()
        .all(|(entry, want_dir)| {
            fs::symlink_metadata(path.join(entry)).is_ok_and(|meta| {
                let kind = meta.file_type();
                !kind.is_symlink() && kind.is_dir() == *want_dir
            })
        })
}

fn trusted_program(git_dir: &Path, program: &str) -> Result<(), PolicyError> {
    let path = git_dir.join(program);
    let resolved = fs::canonicalize(&path).map_err(|error| config(format!("{}: {error}", path.display())))?;
    if resolved.parent() != Some(git_dir) {
        return Err(config(format!("{} resolves outside the git directory", path.display())));
    }
    let meta = fs::metadata(&resolved).map_err(|error| config(format!("{}: {error}", resolved.display())))?;
    if !meta.is_file() || meta.permissions().mode() & 0o111 == 0 {
        return Err(config(format!("{} is not an executable file", resolved.display())));
    }
    check_owner_and_mode(&resolved, &meta)
}

fn trusted_dir(path: &Path, what: &str) -> Result<PathBuf, PolicyError> {
    if !path.is_absolute() {
        return Err(config(format!("{what} must be an absolute path")));
    }
    let canonical = fs::canonicalize(path).map_err(|error| config(format!("{what} {}: {error}", path.display())))?;
    let meta = fs::metadata(&canonical).map_err(|error| config(format!("{what} {}: {error}", canonical.display())))?;
    if !meta.is_dir() {
        return Err(config(format!("{what} {} is not a directory", canonical.display())));
    }
    check_owner_and_mode(&canonical, &meta)?;
    Ok(canonical)
}

fn check_owner_and_mode(path: &Path, meta: &fs::Metadata) -> Result<(), PolicyError> {
    let euid = rustix::process::geteuid().as_raw();
    if meta.uid() != euid && meta.uid() != 0 {
        return Err(config(format!("{} is not owned by the server user or root", path.display())));
    }
    if meta.permissions().mode() & 0o022 != 0 {
        return Err(config(format!("{} is writable by group or others", path.display())));
    }
    Ok(())
}

fn config(message: String) -> PolicyError {
    PolicyError::Config(message)
}

fn not_found(_: io::Error) -> PolicyError {
    PolicyError::NotFound
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::symlink;

    use tempfile::TempDir;

    use super::*;

    struct Fixture {
        _dir: TempDir,
        policy: GitPolicy,
        root: PathBuf,
    }

    fn mkdir(path: &Path) {
        fs::create_dir_all(path).unwrap();
        fs::set_permissions(path, fs::Permissions::from_mode(0o755)).unwrap();
    }

    fn bare_repo(path: &Path) {
        mkdir(&path.join("objects"));
        mkdir(&path.join("refs"));
        fs::write(path.join("HEAD"), "ref: refs/heads/main\n").unwrap();
    }

    fn fixture() -> Fixture {
        let dir = tempfile::tempdir().unwrap();
        let base = fs::canonicalize(dir.path()).unwrap();
        fs::set_permissions(&base, fs::Permissions::from_mode(0o755)).unwrap();
        let root = base.join("repos");
        let bin = base.join("bin");
        mkdir(&root);
        mkdir(&bin);
        fs::write(bin.join("git"), "#!/bin/sh\n").unwrap();
        fs::set_permissions(bin.join("git"), fs::Permissions::from_mode(0o755)).unwrap();
        symlink("git", bin.join("git-upload-pack")).unwrap();
        symlink("git", bin.join("git-receive-pack")).unwrap();
        bare_repo(&root.join("a.git"));
        bare_repo(&root.join("team").join("b.git"));
        let policy = GitPolicy::new(&root, &bin).unwrap();
        Fixture { _dir: dir, policy, root }
    }

    fn authorize(fixture: &Fixture, command: &str, access: GitAccess) -> Result<GitCommand, PolicyError> {
        fixture.policy.authorize(command.as_bytes(), &granted(access))
    }

    fn granted(access: GitAccess) -> KeyOptions {
        KeyOptions { git_access: Some(access), git_scope: None }
    }

    fn scoped(options: &str) -> KeyOptions {
        const KEY: &str = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIMPdEXeWrpzl1Lgk7akX7+7x4B1eoyV5tyD6674DIh3R";
        let key = proto::auth::AuthorizedKey::from_str(&format!("{options} {KEY}"), crate::DEFAULT_PROVIDER);
        key.unwrap().options
    }

    /// `a.git` is public as `alice/site` and `a`, `team/b.git` as `Alice/.Tools`
    const PUBLIC: &str = r#"
        "alice/site" = "a.git"
        "a" = "a.git"
        "Alice/.Tools" = "team/b.git"
        "alice/gone" = "gone.git"
        "alice/link" = "link.git"
    "#;

    fn publish(f: &Fixture, text: &str) -> PathBuf {
        let file = f.root.parent().unwrap().join("repositories.toml");
        fs::write(&file, text).unwrap();
        fs::set_permissions(&file, fs::Permissions::from_mode(0o600)).unwrap();
        file
    }

    fn public_fixture() -> Fixture {
        let mut f = fixture();
        symlink("git", f.policy.git_dir().join("git-upload-archive")).unwrap();
        symlink(f.root.join("a.git"), f.root.join("link.git")).unwrap();
        f.policy = f.policy.clone().with_repositories(&publish(&f, PUBLIC)).unwrap();
        f
    }

    #[test]
    fn accepts_git_client_syntax() {
        let f = fixture();
        for command in [
            "git-upload-pack 'a.git'",
            "git-upload-pack '/a.git'",
            "git-upload-pack a.git",
            "git-upload-pack '/team/b.git'",
        ] {
            let parsed = authorize(&f, command, GitAccess::Read).unwrap();
            assert_eq!(parsed.service, GitService::UploadPack);
            assert_eq!(parsed.program, f.policy.git_dir().join("git-upload-pack"));
            assert_eq!(parsed.args[0], "--strict");
            assert!(Path::new(parsed.args.last().unwrap()).starts_with(&f.root));
        }
        let push = authorize(&f, "git-receive-pack 'a.git'", GitAccess::Write).unwrap();
        assert_eq!(push.args, [f.root.join("a.git").into_os_string()]);
    }

    #[test]
    fn executable_is_never_client_supplied() {
        let f = fixture();
        for command in [
            "/usr/bin/git-upload-pack 'a.git'",
            "./git-upload-pack 'a.git'",
            "../bin/git-upload-pack 'a.git'",
            "git upload-pack 'a.git'",
            "git-upload-archive 'a.git'",
            "git-upload-pack-evil 'a.git'",
            "GIT-UPLOAD-PACK 'a.git'",
            "sh -c 'git-upload-pack a.git'",
            "git-shell -c 'a.git'",
            "",
            " ",
        ] {
            assert!(authorize(&f, command, GitAccess::Write).is_err(), "{command:?}");
        }
        let parsed = authorize(&f, "git-upload-pack 'a.git'", GitAccess::Read).unwrap();
        assert!(parsed.program.starts_with(f.policy.git_dir()));
    }

    #[test]
    fn rejects_injection_and_malformed_quoting() {
        let f = fixture();
        for command in [
            "git-upload-pack 'a.git'; id",
            "git-upload-pack 'a.git' extra",
            "git-upload-pack  'a.git'",
            "git-upload-pack\t'a.git'",
            "git-upload-pack 'a.git",
            "git-upload-pack a.git'",
            "git-upload-pack \"a.git\"",
            "git-upload-pack 'a.git'\\'",
            "git-upload-pack $(id)",
            "git-upload-pack `id`",
            "git-upload-pack a.git|id",
            "git-upload-pack a.git&&id",
            "git-upload-pack 'a.git'\nid",
            "git-upload-pack 'a\0.git'",
            "git-upload-pack 'a.git\u{7f}'",
            "git-upload-pack --help",
            "git-upload-pack -- 'a.git'",
            "git-upload-pack '--strict'",
            "git-upload-pack '-C'",
        ] {
            assert!(authorize(&f, command, GitAccess::Write).is_err(), "{command:?}");
        }
        assert!(f.policy.authorize(b"git-upload-pack '\xff.git'", &granted(GitAccess::Read)).is_err());
        let long = format!("git-upload-pack '{}'", "a".repeat(5000));
        assert!(authorize(&f, &long, GitAccess::Read).is_err());
    }

    #[test]
    fn rejects_traversal_and_absolute_paths() {
        let f = fixture();
        let absolute = format!("git-upload-pack '{}'", f.root.join("a.git").display());
        for command in [
            "git-upload-pack '../a.git'",
            "git-upload-pack 'team/../a.git'",
            "git-upload-pack './a.git'",
            "git-upload-pack 'team/./b.git'",
            "git-upload-pack '//a.git'",
            "git-upload-pack 'team//b.git'",
            "git-upload-pack '/'",
            "git-upload-pack ''",
            "git-upload-pack '~/a.git'",
            "git-upload-pack '.git'",
            "git-upload-pack 'a.git/'",
            "git-upload-pack 'a.git/objects/..'",
            "git-upload-pack '/etc/passwd'",
            "git-upload-pack 'a.git/.git/hooks'",
            &absolute,
        ] {
            assert!(authorize(&f, command, GitAccess::Read).is_err(), "{command:?}");
        }
    }

    #[test]
    fn rejects_symlink_escapes_and_non_repositories() {
        let f = fixture();
        let outside = f.root.parent().unwrap().join("outside.git");
        bare_repo(&outside);
        symlink(&outside, f.root.join("link.git")).unwrap();
        symlink(f.root.join("a.git"), f.root.join("alias.git")).unwrap();
        mkdir(&f.root.join("team2"));
        symlink(&outside, f.root.join("team2").join("c.git")).unwrap();
        symlink(f.root.parent().unwrap(), f.root.join("up")).unwrap();
        mkdir(&f.root.join("plain"));
        mkdir(&f.root.join("headlink.git").join("objects"));
        mkdir(&f.root.join("headlink.git").join("refs"));
        symlink("/etc/passwd", f.root.join("headlink.git").join("HEAD")).unwrap();
        for command in [
            "git-upload-pack 'link.git'",
            "git-upload-pack 'alias.git'",
            "git-upload-pack 'team2/c.git'",
            "git-upload-pack 'up/outside.git'",
            "git-upload-pack 'plain'",
            "git-upload-pack 'missing.git'",
            "git-upload-pack 'headlink.git'",
        ] {
            assert_eq!(authorize(&f, command, GitAccess::Read), Err(PolicyError::NotFound), "{command:?}");
        }
    }

    #[test]
    fn directories_inside_a_repository_are_not_repositories() {
        let f = fixture();
        let fake = f.root.join("a.git").join("refs").join("heads").join("x");
        bare_repo(&fake);
        let nested = f.root.join("a.git").join("refs").join("heads");
        assert!(nested.is_dir());
        for command in [
            "git-upload-pack 'a.git/refs/heads/x'",
            "git-upload-pack 'team/b.git/refs'",
        ] {
            assert_eq!(authorize(&f, command, GitAccess::Read), Err(PolicyError::NotFound), "{command:?}");
        }
    }

    #[test]
    fn repositories_writable_by_others_are_refused() {
        let f = fixture();
        bare_repo(&f.root.join("loose.git"));
        fs::set_permissions(f.root.join("loose.git"), fs::Permissions::from_mode(0o775)).unwrap();
        assert_eq!(authorize(&f, "git-upload-pack 'loose.git'", GitAccess::Read), Err(PolicyError::NotFound));
    }

    #[test]
    fn read_access_cannot_push() {
        let f = fixture();
        assert_eq!(authorize(&f, "git-receive-pack 'a.git'", GitAccess::Read), Err(PolicyError::Denied));
        assert!(authorize(&f, "git-upload-pack 'a.git'", GitAccess::Write).is_ok());
        assert_eq!(f.policy.authorize(b"git-upload-pack 'a.git'", &KeyOptions::default()), Err(PolicyError::Denied));
    }

    #[test]
    fn public_names_reach_their_directory_in_every_accepted_spelling() {
        let f = public_fixture();
        let key = scoped(r#"git-write="*""#);
        for (argument, directory) in [
            ("/alice/site.git", "a.git"),
            ("/alice/site", "a.git"),
            ("alice/site.git", "a.git"),
            ("/Alice/SITE.GIT", "a.git"),
            ("a.git", "a.git"),
            ("/alice/.tools", "team/b.git"),
        ] {
            for service in ["git-upload-pack", "git-receive-pack", "git-upload-archive"] {
                let command = format!("{service} '{argument}'");
                let parsed = f.policy.authorize(command.as_bytes(), &key).unwrap();
                assert_eq!(parsed.args.last().unwrap(), f.root.join(directory).as_os_str(), "{command}");
                assert_eq!(parsed.program, f.policy.git_dir().join(service));
            }
        }
    }

    #[test]
    fn names_outside_the_repositories_file_are_not_found() {
        let f = public_fixture();
        let key = scoped(r#"git-write="*""#);
        for argument in [
            "team/b.git", "/team/b", "link.git", "alice/gone", "alice/link", "alice/site/", "alice/site.git/",
            "alice//site", "//alice/site", "alice/site.git.git", "alice/../a.git", "../a.git", "./a", "alice",
            "alice/site.git/objects", "", "/", "~/a.git", ".git",
        ] {
            for service in ["git-upload-pack", "git-receive-pack", "git-upload-archive"] {
                let command = format!("{service} '{argument}'");
                assert_eq!(f.policy.authorize(command.as_bytes(), &key), Err(PolicyError::NotFound), "{command}");
            }
        }
    }

    #[test]
    fn a_scope_limits_a_key_to_its_repositories() {
        let f = public_fixture();
        let run = |service: &str, name: &str, options: &str| {
            f.policy.authorize(format!("{service} '{name}'").as_bytes(), &scoped(options)).map(|_| ())
        };
        let mixed = r#"git-read="a.git",git-write="team/b.git""#;
        assert_eq!(run("git-upload-pack", "alice/site", mixed), Ok(()));
        assert_eq!(run("git-upload-archive", "a", mixed), Ok(()));
        assert_eq!(run("git-receive-pack", "alice/site", mixed), Err(PolicyError::Denied));
        assert_eq!(run("git-receive-pack", "alice/.tools", mixed), Ok(()));
        assert_eq!(run("git-upload-pack", "alice/.tools", mixed), Ok(()));
        for name in ["alice/site", "ALICE/Site.git", "a", "/a.git"] {
            for service in ["git-upload-pack", "git-receive-pack", "git-upload-archive"] {
                assert_eq!(run(service, name, r#"git-write="team/b.git""#), Err(PolicyError::Denied), "{service} {name}");
            }
        }
    }

    #[test]
    fn a_key_without_a_scope_is_never_treated_as_unlimited() {
        let f = public_fixture();
        for key in [KeyOptions::default(), granted(GitAccess::Read), granted(GitAccess::Write)] {
            assert_eq!(f.policy.authorize(b"git-upload-pack 'a'", &key), Err(PolicyError::Denied));
        }
        let open = fixture();
        let limited = scoped(r#"git-write="*""#);
        assert_eq!(open.policy.authorize(b"git-upload-pack 'a.git'", &limited), Err(PolicyError::Denied));
    }

    #[test]
    fn a_changed_repositories_file_applies_to_the_next_command() {
        let f = public_fixture();
        let key = scoped(r#"git-read="*""#);
        let fetch = |name: &str| f.policy.authorize(format!("git-upload-pack '{name}'").as_bytes(), &key).map(|_| ());
        let file = publish(&f, r#""alice/renamed" = "a.git""#);
        assert_eq!(fetch("alice/renamed"), Ok(()));
        assert_eq!(fetch("alice/site"), Err(PolicyError::NotFound));
        publish(&f, "\"alice/renamed\" = ");
        assert!(matches!(fetch("alice/renamed"), Err(PolicyError::Config(_))));
        fs::remove_file(&file).unwrap();
        assert!(matches!(fetch("alice/renamed"), Err(PolicyError::Config(_))));
    }

    #[test]
    fn unsafe_or_malformed_repositories_files_are_rejected() {
        let f = public_fixture();
        let load = |file: &Path| f.policy.clone().with_repositories(file).and_then(|policy| policy.check_repositories());
        assert_eq!(load(&publish(&f, "")), Ok(()));
        for text in [
            "garbage",
            r#""alice/site" = 1"#,
            r#""alice/site" = ["a.git"]"#,
            "[alice]\nsite = \"a.git\"",
            "\"a\" = \"a.git\"\n\"a\" = \"b.git\"",
            "\"a\" = \"a.git\"\n\"A\" = \"b.git\"",
            r#""alice/site.git" = "a.git""#,
            r#""/alice/site" = "a.git""#,
            r#""alice/../site" = "a.git""#,
            r#""alice/si te" = "a.git""#,
            r#""" = "a.git""#,
            r#""a" = "/a.git""#,
            r#""a" = "../a.git""#,
            r#""a" = "*""#,
            r#""a" = """#,
        ] {
            assert!(matches!(load(&publish(&f, text)), Err(PolicyError::Config(_))), "accepted {text}");
        }

        let file = publish(&f, PUBLIC);
        let link = file.with_file_name("link.toml");
        symlink(&file, &link).unwrap();
        assert!(load(&link).is_err());
        assert!(load(Path::new("repositories.toml")).is_err());
        assert!(load(&file.with_file_name("missing.toml")).is_err());
        assert!(load(&f.root).is_err());
        fs::set_permissions(&file, fs::Permissions::from_mode(0o620)).unwrap();
        assert!(load(&file).is_err());
        fs::set_permissions(&file, fs::Permissions::from_mode(0o600)).unwrap();
        fs::remove_file(f.policy.git_dir().join("git-upload-archive")).unwrap();
        assert!(load(&file).is_err());
    }

    #[test]
    fn environment_is_closed_and_pinned_to_the_git_directory() {
        let f = fixture();
        let parsed = authorize(&f, "git-upload-pack 'a.git'", GitAccess::Read).unwrap();
        let get = |key: &str| parsed.env.iter().find(|(k, _)| k == key).map(|(_, v)| v.clone());
        assert_eq!(get("PATH").unwrap(), f.policy.git_dir().as_os_str());
        assert_eq!(get("GIT_EXEC_PATH").unwrap(), f.policy.git_dir().as_os_str());
        assert_eq!(get("GIT_CONFIG_GLOBAL").unwrap(), "/dev/null");
        assert_eq!(get("GIT_CONFIG_NOSYSTEM").unwrap(), "1");
        assert_eq!(get("GIT_CONFIG_COUNT").unwrap(), "2");
        assert!(get("GIT_PROTOCOL").is_none());
        assert!(get("GIT_DIR").is_none());
    }

    #[test]
    fn protocol_allows_only_version_two() {
        assert_eq!(validate_protocol("version=2"), Some("version=2"));
        for value in ["version=1", "version=0", "version=2:x=y", "version=2 ", "", "version=2\n", "x"] {
            assert_eq!(validate_protocol(value), None, "{value:?}");
        }
    }

    #[test]
    fn unsafe_configuration_is_rejected() {
        let dir = tempfile::tempdir().unwrap();
        let base = fs::canonicalize(dir.path()).unwrap();
        let writable = base.join("writable");
        mkdir(&writable);
        fs::set_permissions(&writable, fs::Permissions::from_mode(0o777)).unwrap();
        let f = fixture();
        assert!(GitPolicy::new(&writable, f.policy.git_dir()).is_err());
        assert!(GitPolicy::new(f.policy.repo_root(), &writable).is_err());
        assert!(GitPolicy::new(Path::new("relative"), f.policy.git_dir()).is_err());
        assert!(GitPolicy::new(&base.join("missing"), f.policy.git_dir()).is_err());
        let empty = base.join("empty");
        mkdir(&empty);
        assert!(GitPolicy::new(f.policy.repo_root(), &empty).is_err());
        let evil = base.join("evil");
        mkdir(&evil);
        for name in ["git", "git-upload-pack", "git-receive-pack"] {
            symlink(f.policy.git_dir().join("git"), evil.join(name)).unwrap();
        }
        assert!(GitPolicy::new(f.policy.repo_root(), &evil).is_err());
    }
}
