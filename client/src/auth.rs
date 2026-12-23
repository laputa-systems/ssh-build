use std::cell::RefCell;
use std::collections::VecDeque;
use std::fs::{File, OpenOptions};
use std::io::Read;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::str::FromStr;

use data_encoding::BASE64;
use zeroize::Zeroizing;
use oxish_proto::auth::SignatureData;
use oxish_proto::crypto::{CryptoProvider, SigningKey};
use oxish_proto::named::{MethodName, PublicKeyAlgorithm, ServiceName};
use oxish_proto::{Encode, MessageType, OpenSshKeyV1};

use crate::agent::Agent;
use crate::client::Connection;
use crate::error::Error;
use crate::host_key::Fingerprint;
use crate::wire::{SshReader, Transport, plain_text, put_string};

const SERVICE_USERAUTH: &str = "ssh-userauth";
const MAX_KEY_FILE_BYTES: u64 = 64 * 1024;

/// Load an unencrypted Ed25519 key from an OpenSSH private-key file.
pub fn load_key(
    path: &Path,
    provider: &dyn CryptoProvider,
) -> Result<Box<dyn SigningKey>, Error> {
    let text = read_key_file(path)?;
    if is_encrypted(&text) {
        return Err(Error::EncryptedKey);
    }
    let file = OpenSshKeyV1::from_str(&text).map_err(|error| Error::KeyFile {
        detail: format!("cannot parse {}: {error}", path.display()),
    })?;
    let pkcs8 = file
        .pkcs8_keys()
        .next()
        .ok_or_else(|| Error::KeyFile {
            detail: "key file contains no keys".to_owned(),
        })?;
    let key = provider
        .signing_key_from_pkcs8(&pkcs8)
        .map_err(|error| Error::KeyFile {
            detail: format!("cannot load {}: {error}", path.display()),
        })?;
    if key.algorithm() != PublicKeyAlgorithm::Ed25519 {
        return Err(Error::KeyFile {
            detail: "only Ed25519 keys are supported".to_owned(),
        });
    }
    Ok(key)
}

fn read_key_file(path: &Path) -> Result<Zeroizing<String>, Error> {
    let refuse = |detail: String| Error::KeyFile {
        detail: format!("{}: {detail}", path.display()),
    };
    let file: File = OpenOptions::new()
        .read(true)
        .custom_flags(rustix::fs::OFlags::NONBLOCK.bits() as i32)
        .open(path)
        .map_err(|error| refuse(format!("cannot read: {error}")))?;
    let metadata = file
        .metadata()
        .map_err(|error| refuse(format!("cannot read: {error}")))?;
    if !metadata.is_file() {
        return Err(refuse("not a regular file".to_owned()));
    }
    if metadata.uid() == rustix::process::getuid().as_raw() && metadata.mode() & 0o077 != 0 {
        return Err(refuse(format!(
            "permissions {:04o} are too open; a private key must not be accessible by group or others",
            metadata.mode() & 0o7777
        )));
    }
    if metadata.len() > MAX_KEY_FILE_BYTES {
        return Err(refuse(format!("larger than {MAX_KEY_FILE_BYTES} bytes")));
    }
    let mut bytes = Zeroizing::new(Vec::with_capacity(MAX_KEY_FILE_BYTES as usize + 1));
    file.take(MAX_KEY_FILE_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(|error| refuse(format!("cannot read: {error}")))?;
    if bytes.len() as u64 > MAX_KEY_FILE_BYTES {
        return Err(refuse(format!("larger than {MAX_KEY_FILE_BYTES} bytes")));
    }
    let text = std::str::from_utf8(&bytes)
        .map_err(|_| refuse("not text".to_owned()))?
        .to_owned();
    Ok(Zeroizing::new(text))
}

fn is_encrypted(text: &str) -> bool {
    text.contains("Proc-Type: 4,ENCRYPTED")
        || open_envelope(text).is_some_and(|envelope| {
            SshReader::new(&envelope)
                .string()
                .is_ok_and(|cipher| cipher != b"none")
        })
}

/// The first public key blob of an OpenSSH private key, which encryption leaves readable.
fn public_blob(text: &str) -> Option<Vec<u8>> {
    let envelope = open_envelope(text)?;
    let mut reader = SshReader::new(&envelope);
    let _cipher = reader.string().ok()?;
    let _kdf = reader.string().ok()?;
    let _kdf_options = reader.string().ok()?;
    let _count = reader.u32().ok()?;
    Some(reader.string().ok()?.to_vec())
}

/// The decoded body of an OpenSSH private key after its magic.
fn open_envelope(text: &str) -> Option<Zeroizing<Vec<u8>>> {
    let body = text
        .split("-----BEGIN OPENSSH PRIVATE KEY-----")
        .nth(1)?
        .split("-----END OPENSSH PRIVATE KEY-----")
        .next()?;
    let mut compact = Zeroizing::new(String::with_capacity(body.len()));
    compact.extend(body.chars().filter(|character| !character.is_whitespace()));
    let size = BASE64.decode_len(compact.len()).ok()?;
    let mut decoded = Zeroizing::new(vec![0; size]);
    let size = BASE64.decode_mut(compact.as_bytes(), &mut decoded).ok()?;
    decoded.truncate(size);
    decoded
        .strip_prefix(b"openssh-key-v1\0")
        .map(|rest| Zeroizing::new(rest.to_vec()))
}

/// Where the signing key lives.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Identity {
    /// An unencrypted Ed25519 OpenSSH private-key file read by this process.
    KeyFile(PathBuf),
    /// One Ed25519 identity, chosen by fingerprint, held by a local ssh-agent.
    Agent {
        /// The agent's Unix socket.
        socket: PathBuf,
        /// The fingerprint of the identity to sign with.
        fingerprint: Fingerprint,
    },
    /// Several Ed25519 identities, offered in turn until the server accepts one.
    ///
    /// Each usable key file comes first, in order; an encrypted one signs through the agent when
    /// the agent holds it. The agent's other identities follow unless `files_only` is set.
    Search {
        /// Private-key files. An unusable one is passed over and named if no identity works.
        files: Vec<PathBuf>,
        /// An ssh-agent's Unix socket, contacted only once an identity from it is needed.
        agent: Option<PathBuf>,
        /// Whether to leave out agent identities that no file names.
        files_only: bool,
    },
}

type Signer = dyn FnMut(&[u8]) -> Result<Vec<u8>, Error>;

struct Credential {
    public_key: Vec<u8>,
    sign: Box<Signer>,
}

fn file_credential(key: Box<dyn SigningKey>) -> Credential {
    let mut public_key = Vec::new();
    key.algorithm().encode(&mut public_key);
    key.public_key().encode(&mut public_key);
    Credential {
        public_key,
        sign: Box::new(move |data| {
            let mut signature = Vec::new();
            key.algorithm().encode(&mut signature);
            key.sign(data).as_slice().encode(&mut signature);
            Ok(signature)
        }),
    }
}

fn is_ed25519(blob: &[u8]) -> bool {
    SshReader::new(blob)
        .string()
        .is_ok_and(|algorithm| algorithm == b"ssh-ed25519")
}

fn connect_agent(socket: &Path, transport: &Transport) -> Result<Agent, Error> {
    Agent::connect_bounded(
        socket,
        transport.idle_timeout(),
        transport.deadline(),
        transport.interrupt(),
    )
}

/// The credential of an identity that names exactly one key.
fn agent_credential(
    socket: &Path,
    fingerprint: &Fingerprint,
    transport: &Transport,
    provider: &dyn CryptoProvider,
) -> Result<Credential, Error> {
    let mut agent = connect_agent(socket, transport)?;
    let mut chosen = None;
    for blob in agent.identities()? {
        if crate::host_key::fingerprint(&blob, provider)? == fingerprint.as_str() {
            chosen = Some(blob);
            break;
        }
    }
    let public_key = chosen.ok_or_else(|| Error::Agent {
        detail: format!("agent holds no identity {}", fingerprint.as_str()),
    })?;
    if !is_ed25519(&public_key) {
        return Err(Error::Agent {
            detail: "only Ed25519 identities are supported".to_owned(),
        });
    }
    let blob = public_key.clone();
    Ok(Credential {
        public_key,
        sign: Box::new(move |data| agent.sign(&blob, data)),
    })
}

struct OpenAgent {
    agent: Rc<RefCell<Agent>>,
    identities: VecDeque<Vec<u8>>,
}

impl OpenAgent {
    fn credential(&self, blob: Vec<u8>) -> Credential {
        let agent = Rc::clone(&self.agent);
        Credential {
            public_key: blob.clone(),
            sign: Box::new(move |data| agent.borrow_mut().sign(&blob, data)),
        }
    }
}

/// The credentials still to offer.
enum Offers {
    One(Option<Credential>),
    Search(Search),
}

struct Search {
    files: VecDeque<PathBuf>,
    socket: Option<PathBuf>,
    agent: Option<OpenAgent>,
    files_only: bool,
    offered: Vec<Vec<u8>>,
    passed_over: Vec<String>,
}

impl Offers {
    fn new(
        identity: &Identity,
        transport: &Transport,
        provider: &dyn CryptoProvider,
    ) -> Result<Self, Error> {
        Ok(match identity {
            Identity::KeyFile(path) => Self::One(Some(file_credential(load_key(path, provider)?))),
            Identity::Agent { socket, fingerprint } => {
                Self::One(Some(agent_credential(socket, fingerprint, transport, provider)?))
            }
            Identity::Search { files, agent, files_only } => Self::Search(Search {
                files: files.iter().cloned().collect(),
                socket: agent.clone(),
                agent: None,
                files_only: *files_only,
                offered: Vec::new(),
                passed_over: Vec::new(),
            }),
        })
    }

    fn next(&mut self, transport: &Transport, provider: &dyn CryptoProvider) -> Result<Option<Credential>, Error> {
        match self {
            Self::One(credential) => Ok(credential.take()),
            Self::Search(search) => search.next(transport, provider),
        }
    }

    /// Why some of the named identities were not offered; empty when all were.
    fn passed_over(&self) -> String {
        match self {
            Self::One(_) => String::new(),
            Self::Search(search) => search.passed_over.join("; "),
        }
    }

    fn nothing_usable(&self) -> Error {
        let reasons = self.passed_over();
        let reasons = if reasons.is_empty() { "ssh-agent holds no Ed25519 identity".to_owned() } else { reasons };
        Error::KeyFile {
            detail: format!("no usable identity: {reasons}"),
        }
    }
}

impl Search {
    fn next(&mut self, transport: &Transport, provider: &dyn CryptoProvider) -> Result<Option<Credential>, Error> {
        loop {
            let credential = if let Some(path) = self.files.pop_front() {
                self.load_file(&path, transport, provider)?
            } else if self.files_only {
                return Ok(None);
            } else {
                let Some(agent) = self.open_agent(transport)? else {
                    return Ok(None);
                };
                let Some(blob) = agent.identities.pop_front() else {
                    return Ok(None);
                };
                Some(agent.credential(blob))
            };
            if let Some(credential) = credential
                && !self.offered.contains(&credential.public_key)
            {
                self.offered.push(credential.public_key.clone());
                return Ok(Some(credential));
            }
        }
    }

    fn load_file(
        &mut self,
        path: &Path,
        transport: &Transport,
        provider: &dyn CryptoProvider,
    ) -> Result<Option<Credential>, Error> {
        match load_key(path, provider) {
            Ok(key) => return Ok(Some(file_credential(key))),
            Err(Error::EncryptedKey) => {}
            Err(Error::KeyFile { detail }) => {
                self.passed_over.push(detail);
                return Ok(None);
            }
            Err(error) => return Err(error),
        }
        let public = public_blob(&read_key_file(path)?);
        if let Some(agent) = self.open_agent(transport)?
            && let Some(blob) = agent.identities.iter().find(|blob| Some(*blob) == public.as_ref())
        {
            return Ok(Some(agent.credential(blob.clone())));
        }
        self.passed_over.push(format!("{}: {}", path.display(), Error::EncryptedKey));
        Ok(None)
    }

    fn open_agent(&mut self, transport: &Transport) -> Result<Option<&mut OpenAgent>, Error> {
        if let Some(socket) = self.socket.take() {
            let opened = connect_agent(&socket, transport).and_then(|mut agent| {
                let identities = agent.identities()?.into_iter().filter(|blob| is_ed25519(blob)).collect();
                Ok(OpenAgent {
                    agent: Rc::new(RefCell::new(agent)),
                    identities,
                })
            });
            match opened {
                Ok(agent) => self.agent = Some(agent),
                Err(Error::Agent { detail }) => self.passed_over.push(detail),
                Err(error) => return Err(error),
            }
        }
        Ok(self.agent.as_mut())
    }
}

/// Authenticate the user with the chosen identity.
pub(crate) fn authenticate(
    connection: &mut Connection,
    user: &str,
    identity: &Identity,
    session_id: &[u8],
    provider: &dyn CryptoProvider,
) -> Result<(), Error> {
    let mut offers = Offers::new(identity, connection.transport(), provider)?;
    let Some(mut credential) = offers.next(connection.transport(), provider)? else {
        return Err(offers.nothing_usable());
    };

    connection.transport().send_raw(&service_request(SERVICE_USERAUTH))?;
    loop {
        let packet = connection.next_message()?;
        match packet.message_type {
            MessageType::ServiceAccept => {
                let mut reader = SshReader::new(&packet.payload);
                let service = reader.string()?;
                reader.finish()?;
                if service != SERVICE_USERAUTH.as_bytes() {
                    return Err(Error::Protocol {
                        detail: "server accepted a different service than the one requested"
                            .to_owned(),
                    });
                }
                break;
            }
            MessageType::UserAuthBanner => continue,
            MessageType::Disconnect => {
                return Err(Error::Authentication {
                    detail: "server disconnected before authentication".to_owned(),
                });
            }
            other => {
                return Err(Error::Protocol {
                    detail: format!("expected service accept, got {other:?}"),
                });
            }
        }
    }

    loop {
        let (detail, may_offer_another) = match offer(connection, user, credential, session_id)? {
            Answer::Accepted => return Ok(()),
            Answer::Rejected { detail, may_offer_another } => (detail, may_offer_another),
        };
        let another = if may_offer_another {
            offers.next(connection.transport(), provider)?
        } else {
            None
        };
        credential = another.ok_or_else(|| Error::Authentication {
            detail: match offers.passed_over() {
                reasons if reasons.is_empty() => detail,
                reasons => format!("{detail}; not offered: {reasons}"),
            },
        })?;
    }
}

enum Answer {
    Accepted,
    Rejected { detail: String, may_offer_another: bool },
}

fn offer(
    connection: &mut Connection,
    user: &str,
    mut credential: Credential,
    session_id: &[u8],
) -> Result<Answer, Error> {
    let algorithm = PublicKeyAlgorithm::Ed25519;
    let signature_input = SignatureData {
        session_id,
        user_name: user,
        service_name: ServiceName::Connection,
        algorithm: algorithm.clone(),
        public_key: &credential.public_key,
    }
    .encode();
    let signature = (credential.sign)(signature_input.as_bytes())?;

    let mut request = Vec::new();
    MessageType::UserAuthRequest.encode(&mut request);
    put_string(&mut request, user.as_bytes());
    ServiceName::Connection.encode(&mut request);
    MethodName::PublicKey.encode(&mut request);
    request.push(1);
    algorithm.encode(&mut request);
    put_string(&mut request, &credential.public_key);
    put_string(&mut request, &signature);
    connection.transport().send_raw(&request)?;

    loop {
        let packet = connection.next_message()?;
        match packet.message_type {
            MessageType::UserAuthSuccess => return Ok(Answer::Accepted),
            MessageType::UserAuthBanner => continue,
            MessageType::UserAuthFailure => {
                let mut reader = SshReader::new(&packet.payload);
                let methods = reader.name_list()?;
                let partial = reader.u8()? != 0;
                return Ok(Answer::Rejected {
                    may_offer_another: !partial && methods.iter().any(|method| method == "publickey"),
                    detail: format!(
                        "server rejected publickey; methods={} partial={partial}",
                        plain_text(&methods.join(","))
                    ),
                });
            }
            MessageType::UserAuthPkOk => continue,
            MessageType::Disconnect => {
                return Err(Error::Authentication {
                    detail: "server disconnected during authentication".to_owned(),
                });
            }
            other => {
                return Err(Error::Protocol {
                    detail: format!("unexpected authentication message {other:?}"),
                });
            }
        }
    }
}

fn service_request(service: &str) -> Vec<u8> {
    let mut request = Vec::new();
    MessageType::ServiceRequest.encode(&mut request);
    put_string(&mut request, service.as_bytes());
    request
}
