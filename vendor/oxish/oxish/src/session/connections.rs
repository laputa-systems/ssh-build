use core::{
    fmt,
    future::Future,
    pin::Pin,
    task::{Context, Poll},
    time::Duration,
};
use std::{collections::BTreeMap, ffi::OsString, os::unix::process::ExitStatusExt as _, sync::Arc};

use proto::{
    IncomingPacket, MAX_PACKET_LEN, MessageType, ProtoError, WriteState,
    auth::{GitAccess, KeyOptions},
    channels::{
        ChannelClose, ChannelData, ChannelEof, ChannelExtendedData, ChannelOpen,
        ChannelOpenConfirmation, ChannelOpenFailure, ChannelRequest, ChannelRequestFailure,
        ChannelRequestSuccess, ChannelRequestType, ChannelWindowAdjust, EXTENDED_DATA_STDERR, Env,
        Exec, ExitSignal, PtyReq, Subsystem, WindowChange,
    },
    named::ChannelType,
};
use tokio::{
    sync::{OwnedSemaphorePermit, Semaphore},
    time::{Instant, Sleep, sleep},
};
use tracing::{debug, info, warn};

use crate::{
    DEFAULT_PROVIDER, Error, GitPolicy, LoginSession, PolicyError,
    login::valid_term,
    platform::{Output, Process, STOP_LIMIT},
    sftp::Core,
    validate_protocol,
};

/// Open session channels of one connection
pub(crate) struct Channels {
    next_id: u32,
    channels: BTreeMap<u32, Channel>,
    /// Channel to poll first, so one busy channel cannot starve the others
    cursor: u32,
    /// One permit per live Git process, held until it is reaped, even after its channel closed
    processes: Arc<Semaphore>,
}

impl Default for Channels {
    fn default() -> Self {
        Self {
            next_id: 0,
            channels: BTreeMap::new(),
            cursor: 0,
            processes: Arc::new(Semaphore::new(MAX_PROCESSES)),
        }
    }
}

/// What the connection allows the current channel request to do
pub(crate) struct Grant<'a> {
    pub(crate) policy: &'a GitPolicy,
    pub(crate) options: &'a KeyOptions,
}

impl Channels {
    /// Whether any channel has a running command or an SFTP session
    pub(crate) fn busy(&self) -> bool {
        self.channels
            .values()
            .any(|channel| matches!(channel.run, Run::Active(_) | Run::Sftp(_)))
    }

    pub(crate) fn open(
        &mut self,
        open: ChannelOpen<'_>,
        write: &mut WriteState,
    ) -> Result<(), Error> {
        if open.r#type != ChannelType::Session {
            write.encode(&ChannelOpenFailure::unknown_type(open.sender_channel))?;
            return Ok(());
        }

        if open.maximum_packet_size < MIN_PACKET_SIZE {
            write.encode(&ChannelOpenFailure::packet_size_too_small(open.sender_channel))?;
            return Ok(());
        }

        if self.channels.len() >= MAX_CHANNELS {
            write.encode(&ChannelOpenFailure::resource_shortage(open.sender_channel))?;
            return Ok(());
        }

        let local_id = self.next_id;
        self.next_id = self.next_id.wrapping_add(1);
        if self.channels.contains_key(&local_id) {
            write.encode(&ChannelOpenFailure::duplicate_id(open.sender_channel))?;
            return Ok(());
        }

        let channel = Channel {
            remote_id: open.sender_channel,
            send_window: open.initial_window_size,
            receive_window: INITIAL_WINDOW_SIZE,
            credit: 0,
            maximum_packet_size: open.maximum_packet_size,
            protocol: None,
            terminal: None,
            env: Vec::new(),
            run: Run::Idle,
            close_sent: false,
        };

        write.encode(&ChannelOpenConfirmation {
            recipient_channel: channel.remote_id,
            sender_channel: local_id,
            initial_window_size: INITIAL_WINDOW_SIZE,
            maximum_packet_size: MAX_PACKET_LEN - 64, // Leave some room for packet overhead
        })?;
        self.channels.insert(local_id, channel);
        Ok(())
    }

    pub(crate) fn request(
        &mut self,
        request: ChannelRequest<'_>,
        write: &mut WriteState,
        grant: &Grant<'_>,
    ) -> Result<(), Error> {
        let processes = self.processes.clone();
        let Some(channel) = self.channels.get_mut(&request.recipient_channel) else {
            return Err(ProtoError::InvalidPacket("channel request for unknown channel ID").into());
        };

        let accepted = match request.r#type {
            ChannelRequestType::Env(env) => match (env.name, &channel.run) {
                ("GIT_PROTOCOL", Run::Idle) => match validate_protocol(env.value) {
                    Some(protocol) => {
                        channel.protocol = Some(protocol);
                        true
                    }
                    None => {
                        debug!(value = env.value, "rejecting GIT_PROTOCOL value");
                        false
                    }
                },
                _ => {
                    debug!(name = env.name, "rejecting environment variable request");
                    false
                }
            },
            ChannelRequestType::Exec(exec) => {
                if !matches!(channel.run, Run::Idle) {
                    warn!("rejecting second exec request on a channel");
                    false
                } else if let Ok(permit) = processes.try_acquire_owned() {
                    match grant.policy.authorize(exec.command, grant.options) {
                        Ok(command) => match Process::spawn_git(&command, channel.protocol, permit) {
                            Ok(process) => {
                                info!(service = ?command.service, "running git command");
                                channel.run = Run::Active(Box::new(Active::new(Some(process))));
                                true
                            }
                            Err(error) => {
                                warn!(%error, "failed to spawn git");
                                false
                            }
                        },
                        Err(error @ (PolicyError::NotFound | PolicyError::Denied)) => {
                            info!(%error, "refusing git command");
                            let mut active = Active::new(None);
                            active.stderr_backlog.extend_from_slice(DENIED_MESSAGE);
                            active.outcome = Some(Outcome::Exited(1));
                            channel.run = Run::Active(Box::new(active));
                            true
                        }
                        Err(error) => {
                            warn!(%error, "rejecting exec request");
                            false
                        }
                    }
                } else {
                    warn!("rejecting exec request: too many live commands");
                    false
                }
            }
            other => {
                warn!(request_type = ?other, "rejecting unsupported channel request");
                false
            }
        };

        if request.want_reply {
            match accepted {
                true => write.encode(&ChannelRequestSuccess {
                    recipient_channel: channel.remote_id,
                })?,
                false => write.encode(&ChannelRequestFailure {
                    recipient_channel: channel.remote_id,
                })?,
            }
        }
        Ok(())
    }

    /// Handle a channel request of login mode: terminal, locale, shell, command and window size
    ///
    /// The `sftp` subsystem is served in-process. Everything else (forwarding, agent, X11, other
    /// subsystems, other variables) is refused.
    pub(crate) fn request_login(
        &mut self,
        request: ChannelRequest<'_>,
        write: &mut WriteState,
        login: &LoginSession,
    ) -> Result<(), Error> {
        let processes = self.processes.clone();
        let Some(channel) = self.channels.get_mut(&request.recipient_channel) else {
            return Err(ProtoError::InvalidPacket("channel request for unknown channel ID").into());
        };

        let accepted = match request.r#type {
            ChannelRequestType::Exec(exec) => channel.start_login(login, Some(exec.command), &processes),
            _ if login.forced.is_some() => false,
            ChannelRequestType::PtyReq(req) => match (&channel.run, &channel.terminal) {
                (Run::Idle, None) if valid_term(&req.term) => {
                    channel.terminal = Some(req.into_owned());
                    true
                }
                _ => {
                    warn!("rejecting terminal request");
                    false
                }
            },
            ChannelRequestType::Env(env) => {
                if matches!(channel.run, Run::Idle)
                    && channel.env.len() < MAX_ENV
                    && login.accepts_env(env.name, env.value)
                {
                    channel.env.retain(|(name, _)| name != env.name);
                    channel.env.push((env.name.into(), env.value.into()));
                    true
                } else {
                    debug!(name = env.name, "rejecting environment variable request");
                    false
                }
            }
            ChannelRequestType::Shell => channel.start_login(login, None, &processes),
            ChannelRequestType::Subsystem(subsystem) => channel.start_sftp(login, &subsystem, &processes),
            ChannelRequestType::WindowChange(size) => channel.change_window(&size),
            other => {
                warn!(request_type = ?other, "rejecting unsupported channel request");
                false
            }
        };

        if request.want_reply {
            match accepted {
                true => write.encode(&ChannelRequestSuccess {
                    recipient_channel: channel.remote_id,
                })?,
                false => write.encode(&ChannelRequestFailure {
                    recipient_channel: channel.remote_id,
                })?,
            }
        }
        Ok(())
    }

    pub(crate) fn adjust_window(&mut self, adjust: &ChannelWindowAdjust) -> Result<(), ProtoError> {
        let Some(channel) = self.channels.get_mut(&adjust.recipient_channel) else {
            return Err(ProtoError::InvalidPacket(
                "channel window adjust for unknown channel ID",
            ));
        };

        channel.send_window = channel.send_window.saturating_add(adjust.bytes_to_add);
        Ok(())
    }

    /// Queue inbound channel data for the child's stdin
    pub(crate) fn data(&mut self, data: &ChannelData<'_>) -> Result<(), ProtoError> {
        let Some(channel) = self.channels.get_mut(&data.recipient_channel) else {
            return Err(ProtoError::InvalidPacket(
                "channel data for unknown channel ID",
            ));
        };

        let len = u32::try_from(data.data.len())
            .map_err(|_| ProtoError::InvalidPacket("channel data too large"))?;
        match channel.receive_window.checked_sub(len) {
            Some(window) => channel.receive_window = window,
            None => {
                return Err(ProtoError::InvalidPacket(
                    "channel data exceeds receive window",
                ));
            }
        }

        match &mut channel.run {
            Run::Active(active) => {
                let queued = active
                    .process
                    .as_mut()
                    .is_some_and(|process| process.queue_stdin(&data.data));
                if !queued {
                    channel.credit = channel.credit.saturating_add(len);
                }
            }
            Run::Sftp(sftp) => match sftp.failed {
                true => channel.credit = channel.credit.saturating_add(len),
                false => {
                    if let Err(fatal) = sftp.core.push(&data.data) {
                        warn!(%fatal, "closing the sftp session");
                        sftp.failed = true;
                    }
                }
            },
            Run::Idle | Run::Finished => channel.credit = channel.credit.saturating_add(len),
        }
        Ok(())
    }

    pub(crate) fn eof(&mut self, eof: &ChannelEof) -> Result<(), ProtoError> {
        let Some(channel) = self.channels.get_mut(&eof.recipient_channel) else {
            return Err(ProtoError::InvalidPacket(
                "channel eof for unknown channel ID",
            ));
        };

        match &mut channel.run {
            Run::Active(active) => {
                if let Some(process) = active.process.as_mut() {
                    process.close_stdin();
                }
            }
            Run::Sftp(sftp) => sftp.eof_received = true,
            Run::Idle | Run::Finished => {}
        }

        debug!(channel_id = %eof.recipient_channel, "received channel eof from client");
        Ok(())
    }

    pub(crate) fn close(
        &mut self,
        close: &ChannelClose,
        write: &mut WriteState,
    ) -> Result<(), Error> {
        let Some(channel) = self.channels.get_mut(&close.recipient_channel) else {
            warn!(channel_id = %close.recipient_channel, "channel close for unknown channel ID");
            return Ok(());
        };

        if !channel.close_sent {
            channel.close_sent = true;
            write.encode(&ChannelClose {
                recipient_channel: channel.remote_id,
            })?;
        }

        debug!(channel_id = %close.recipient_channel, "received channel close from client; removing");
        self.channels.remove(&close.recipient_channel);
        Ok(())
    }

    /// Drive every channel: feed stdin, forward output, report the exit
    ///
    /// Resolves once at least one message was written, after writing at most a bounded batch.
    pub(crate) fn poll(&mut self, cx: &mut Context<'_>, write: &mut WriteState) -> Poll<Result<(), Error>> {
        let ids: Vec<u32> = self
            .channels
            .range(self.cursor..)
            .chain(self.channels.range(..self.cursor))
            .map(|(&id, _)| id)
            .collect();

        let mut wrote = false;
        for id in ids {
            let Some(channel) = self.channels.get_mut(&id) else {
                continue;
            };

            match channel.poll(cx, write) {
                Ok(true) => wrote = true,
                Ok(false) => {}
                Err(error) => return Poll::Ready(Err(error)),
            }
            self.cursor = id.wrapping_add(1);
        }

        match wrote {
            true => Poll::Ready(Ok(())),
            false => Poll::Pending,
        }
    }

    /// Stop every running command, then wait until each one, including those whose channels
    /// closed earlier, has been reaped
    pub(crate) async fn shutdown(&mut self) {
        for channel in self.channels.values_mut() {
            match &mut channel.run {
                Run::Active(active) => {
                    if let Some(mut process) = active.process.take() {
                        process.terminate();
                    }
                }
                Run::Sftp(_) => channel.run = Run::Finished,
                Run::Idle | Run::Finished => {}
            }
        }

        let all = u32::try_from(MAX_PROCESSES).unwrap_or(u32::MAX);
        let _ = tokio::time::timeout(STOP_LIMIT + SHUTDOWN_GRACE, self.processes.acquire_many(all)).await;
    }
}

struct Channel {
    remote_id: u32,
    /// Bytes we may still send to the client
    send_window: u32,
    /// Bytes the client may still send to us
    receive_window: u32,
    /// Bytes the child has consumed that the client has not yet been told about
    credit: u32,
    maximum_packet_size: u32,
    protocol: Option<&'static str>,
    /// The terminal a `pty-req` asked for, applied when the shell or command starts (login mode)
    terminal: Option<PtyReq<'static>>,
    /// Locale variables the client may set (login mode)
    env: Vec<(OsString, OsString)>,
    run: Run,
    close_sent: bool,
}

enum Run {
    /// No command requested yet
    Idle,
    Active(Box<Active>),
    Sftp(Box<SftpRun>),
    /// The exit was reported and the channel close sent
    Finished,
}

struct SftpRun {
    core: Core,
    _permit: OwnedSemaphorePermit,
    eof_received: bool,
    failed: bool,
}

struct Active {
    process: Option<Process>,
    /// Diagnostics owed to the client on stderr before anything else
    stderr_backlog: Vec<u8>,
    outcome: Option<Outcome>,
    next_output: Output,
    eof_sent: bool,
    /// Bounds how long output may linger after the child exited
    drain: Option<Pin<Box<Sleep>>>,
    buf: Box<[u8; READ_CHUNK]>,
}

#[derive(Clone, Copy, Debug)]
enum Outcome {
    Exited(u32),
    Signaled(&'static str),
}

impl Active {
    fn new(process: Option<Process>) -> Self {
        Self {
            process,
            stderr_backlog: Vec::new(),
            outcome: None,
            next_output: Output::Stdout,
            eof_sent: false,
            drain: None,
            buf: Box::new([0; READ_CHUNK]),
        }
    }
}

impl Channel {
    /// Start the account's shell (`command` is `None`) or run `command` through it
    fn start_login(&mut self, login: &LoginSession, command: Option<&[u8]>, processes: &Arc<Semaphore>) -> bool {
        if !matches!(self.run, Run::Idle) {
            warn!("rejecting a second shell or command on a channel");
            return false;
        }
        let Ok(permit) = processes.clone().try_acquire_owned() else {
            warn!("rejecting request: too many live commands");
            return false;
        };

        let Some(mut spec) = login.command(command) else { return false };
        if let Some(terminal) = &self.terminal {
            if !terminal.term.is_empty() {
                spec.env.push(("TERM".into(), terminal.term.as_ref().into()));
            }
        }
        spec.env.extend(self.env.iter().cloned());
        match Process::spawn_login(&spec, self.terminal.as_ref(), &login.launcher, permit) {
            Ok(process) => {
                info!(account = %login.user.name, command = command.is_some(), terminal = self.terminal.is_some(), "started login command");
                self.run = Run::Active(Box::new(Active::new(Some(process))));
                true
            }
            Err(error) => {
                warn!(%error, "failed to start login command");
                false
            }
        }
    }

    fn start_sftp(&mut self, login: &LoginSession, subsystem: &Subsystem<'_>, processes: &Arc<Semaphore>) -> bool {
        if subsystem.name != "sftp" || !matches!(self.run, Run::Idle) || self.terminal.is_some() {
            warn!(name = subsystem.name, "rejecting subsystem request");
            return false;
        }
        let Ok(permit) = processes.clone().try_acquire_owned() else {
            warn!("rejecting request: too many live commands");
            return false;
        };
        match login.sftp() {
            Ok(engine) => {
                info!(account = %login.user.name, "started sftp session");
                self.run = Run::Sftp(Box::new(SftpRun {
                    core: Core::new(engine),
                    _permit: permit,
                    eof_received: false,
                    failed: false,
                }));
                true
            }
            Err(error) => {
                warn!(%error, "failed to start sftp session");
                false
            }
        }
    }

    /// Apply a `window-change`; before the command starts it updates the requested size
    fn change_window(&mut self, size: &WindowChange) -> bool {
        match &mut self.run {
            Run::Active(active) => match active.process.as_ref() {
                Some(process) if process.has_terminal() => match process.resize(size) {
                    Ok(()) => true,
                    Err(error) => {
                        warn!(%error, "failed to resize the terminal");
                        false
                    }
                },
                _ => false,
            },
            Run::Idle => match self.terminal.as_mut() {
                Some(terminal) => {
                    terminal.cols = size.cols;
                    terminal.rows = size.rows;
                    terminal.width_px = size.width_px;
                    terminal.height_px = size.height_px;
                    true
                }
                None => false,
            },
            Run::Sftp(_) | Run::Finished => false,
        }
    }

    fn poll_sftp(&mut self, write: &mut WriteState) -> Result<bool, Error> {
        let mut wrote = false;
        for _ in 0..MAX_PACKETS_PER_POLL {
            let Run::Sftp(sftp) = &mut self.run else {
                return Ok(wrote);
            };
            let mut progress = false;
            if !sftp.failed {
                match sftp.core.run() {
                    Ok(0) => {}
                    Ok(consumed) => {
                        self.credit = self.credit.saturating_add(consumed as u32);
                        progress = true;
                    }
                    Err(fatal) => {
                        warn!(%fatal, "closing the sftp session");
                        sftp.failed = true;
                    }
                }
            }
            if sftp.failed {
                self.credit = self.credit.saturating_add(sftp.core.discard() as u32);
            }

            let limit = (self.send_window as usize)
                .min(self.maximum_packet_size as usize)
                .min(READ_CHUNK);
            let chunk = sftp.core.output(limit);
            if !chunk.is_empty() {
                let sent = chunk.len();
                write.encode(&ChannelData {
                    recipient_channel: self.remote_id,
                    data: chunk.into(),
                })?;
                sftp.core.sent(sent);
                self.send_window -= sent as u32;
                progress = true;
                wrote = true;
            }
            if !progress {
                break;
            }
        }

        wrote |= self.return_credit(write)?;

        let Run::Sftp(sftp) = &self.run else {
            return Ok(wrote);
        };
        if (sftp.eof_received || sftp.failed) && !sftp.core.has_request() && !sftp.core.has_output() {
            let status = u32::from(sftp.failed);
            write.encode(&ChannelEof {
                recipient_channel: self.remote_id,
            })?;
            write.encode(&ChannelRequest {
                recipient_channel: self.remote_id,
                r#type: ChannelRequestType::ExitStatus(status),
                want_reply: false,
            })?;
            if !self.close_sent {
                self.close_sent = true;
                write.encode(&ChannelClose {
                    recipient_channel: self.remote_id,
                })?;
            }
            self.run = Run::Finished;
            wrote = true;
        }
        Ok(wrote)
    }

    /// Make progress; returns whether any message was written
    fn poll(&mut self, cx: &mut Context<'_>, write: &mut WriteState) -> Result<bool, Error> {
        if matches!(self.run, Run::Sftp(_)) {
            return self.poll_sftp(write);
        }
        let Run::Active(active) = &mut self.run else {
            return self.return_credit(write);
        };

        let mut wrote = false;
        if let Some(process) = active.process.as_mut() {
            while let Poll::Ready(moved) = process.poll_stdin(cx) {
                self.credit = self.credit.saturating_add(moved as u32);
            }
        }
        wrote |= self.return_credit(write)?;

        let Run::Active(active) = &mut self.run else {
            return Ok(wrote);
        };

        for _ in 0..MAX_PACKETS_PER_POLL {
            if self.send_window == 0 {
                break;
            }
            let limit = (self.send_window as usize)
                .min(self.maximum_packet_size as usize)
                .min(READ_CHUNK);

            if !active.stderr_backlog.is_empty() {
                let n = active.stderr_backlog.len().min(limit);
                write.encode(&ChannelExtendedData {
                    recipient_channel: self.remote_id,
                    data_type_code: EXTENDED_DATA_STDERR,
                    data: &active.stderr_backlog[..n],
                })?;
                active.stderr_backlog.drain(..n);
                self.send_window -= n as u32;
                wrote = true;
                continue;
            }

            let Some(process) = active.process.as_mut() else {
                break;
            };

            let mut sent = false;
            for output in [active.next_output, other(active.next_output)] {
                if !process.output_open(output) {
                    continue;
                }

                match process.poll_output(output, &mut active.buf[..limit], cx) {
                    Poll::Ready(Ok(0)) => {}
                    Poll::Ready(Ok(n)) => {
                        let data = &active.buf[..n];
                        match output {
                            Output::Stdout => write.encode(&ChannelData {
                                recipient_channel: self.remote_id,
                                data: data.into(),
                            })?,
                            Output::Stderr => write.encode(&ChannelExtendedData {
                                recipient_channel: self.remote_id,
                                data_type_code: EXTENDED_DATA_STDERR,
                                data,
                            })?,
                        }
                        self.send_window -= n as u32;
                        active.next_output = other(output);
                        if let Some(timer) = active.drain.as_mut() {
                            timer.as_mut().reset(Instant::now() + DRAIN_AFTER_EXIT);
                        }
                        sent = true;
                        break;
                    }
                    Poll::Ready(Err(error)) => {
                        warn!(%error, ?output, "error reading git output");
                    }
                    Poll::Pending => {}
                }
            }

            if !sent {
                break;
            }
            wrote = true;
        }

        if active.outcome.is_none() {
            if let Some(process) = active.process.as_mut() {
                match process.poll_exit(cx) {
                    Poll::Ready(Ok(status)) => {
                        active.outcome = Some(match status.code() {
                            Some(code) => Outcome::Exited(code as u32),
                            None => Outcome::Signaled(signal_name(status.signal())),
                        });
                        process.close_stdin();
                        active.drain = Some(Box::pin(sleep(DRAIN_AFTER_EXIT)));
                    }
                    Poll::Ready(Err(error)) => {
                        warn!(%error, "error waiting for git to exit");
                        active.outcome = Some(Outcome::Exited(255));
                    }
                    Poll::Pending => {}
                }
            }
        }

        if let (Some(timer), Some(process)) = (active.drain.as_mut(), active.process.as_mut()) {
            if self.send_window > 0 && !process.outputs_closed() && timer.as_mut().poll(cx).is_ready() {
                warn!("git exited but its output pipes stayed open; closing them");
                process.close_output(Output::Stdout);
                process.close_output(Output::Stderr);
            }
        }

        let outputs_done = active.stderr_backlog.is_empty()
            && active.process.as_ref().is_none_or(Process::outputs_closed);

        if outputs_done && !active.eof_sent && active.outcome.is_some() {
            write.encode(&ChannelEof {
                recipient_channel: self.remote_id,
            })?;
            active.eof_sent = true;
            wrote = true;
        }

        if active.eof_sent {
            if let Some(outcome) = active.outcome {
                match outcome {
                    Outcome::Exited(status) => write.encode(&ChannelRequest {
                        recipient_channel: self.remote_id,
                        r#type: ChannelRequestType::ExitStatus(status),
                        want_reply: false,
                    })?,
                    Outcome::Signaled(name) => write.encode(&ChannelRequest {
                        recipient_channel: self.remote_id,
                        r#type: ChannelRequestType::ExitSignal(ExitSignal { name }),
                        want_reply: false,
                    })?,
                }

                if !self.close_sent {
                    self.close_sent = true;
                    write.encode(&ChannelClose {
                        recipient_channel: self.remote_id,
                    })?;
                }
                self.run = Run::Finished;
                wrote = true;
            }
        }

        Ok(wrote)
    }

    /// Tell the client how much of its window the child has consumed
    fn return_credit(&mut self, write: &mut WriteState) -> Result<bool, Error> {
        let drained = match &self.run {
            Run::Active(active) => active.process.as_ref().is_none_or(Process::stdin_drained),
            Run::Sftp(sftp) => !sftp.core.has_request(),
            _ => true,
        };

        if self.close_sent || self.credit == 0 || (self.credit < INITIAL_WINDOW_SIZE / 4 && !drained) {
            return Ok(false);
        }

        write.encode(&ChannelWindowAdjust {
            recipient_channel: self.remote_id,
            bytes_to_add: self.credit,
        })?;
        self.receive_window = self.receive_window.saturating_add(self.credit);
        self.credit = 0;
        Ok(true)
    }
}

fn other(output: Output) -> Output {
    match output {
        Output::Stdout => Output::Stderr,
        Output::Stderr => Output::Stdout,
    }
}

fn signal_name(signal: Option<i32>) -> &'static str {
    match signal {
        Some(libc::SIGHUP) => "HUP",
        Some(libc::SIGINT) => "INT",
        Some(libc::SIGQUIT) => "QUIT",
        Some(libc::SIGABRT) => "ABRT",
        Some(libc::SIGILL) => "ILL",
        Some(libc::SIGFPE) => "FPE",
        Some(libc::SIGUSR1) => "USR1",
        Some(libc::SIGUSR2) => "USR2",
        Some(libc::SIGKILL) => "KILL",
        Some(libc::SIGSEGV) => "SEGV",
        Some(libc::SIGPIPE) => "PIPE",
        Some(libc::SIGALRM) => "ALRM",
        Some(libc::SIGTERM) => "TERM",
        _ => "KILL",
    }
}

impl fmt::Debug for Channel {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Channel")
            .field("remote_id", &self.remote_id)
            .field("send_window", &self.send_window)
            .field("receive_window", &self.receive_window)
            .finish_non_exhaustive()
    }
}

/// Resolves when [`Channels::poll`] has written something
pub(crate) struct ChannelsFuture<'a> {
    channels: &'a mut Channels,
    write: &'a mut WriteState,
}

impl<'a> ChannelsFuture<'a> {
    pub(crate) fn new(channels: &'a mut Channels, write: &'a mut WriteState) -> Self {
        Self { channels, write }
    }
}

impl Future for ChannelsFuture<'_> {
    type Output = Result<(), Error>;

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let Self { channels, write } = &mut *self;
        channels.poll(cx, write)
    }
}

#[derive(Debug)]
pub(crate) enum IncomingChannelMessage<'a> {
    Open(ChannelOpen<'a>),
    Request(ChannelRequest<'a>),
    Data(ChannelData<'a>),
    WindowAdjust(ChannelWindowAdjust),
    Eof(ChannelEof),
    Close(ChannelClose),
}

impl<'a> TryFrom<IncomingPacket<'a>> for IncomingChannelMessage<'a> {
    type Error = ProtoError;

    fn try_from(packet: IncomingPacket<'a>) -> Result<Self, Self::Error> {
        match packet.message_type {
            MessageType::ChannelOpen => {
                Ok(IncomingChannelMessage::Open(ChannelOpen::try_from(packet)?))
            }
            MessageType::ChannelRequest => Ok(IncomingChannelMessage::Request(
                ChannelRequest::try_from(packet)?,
            )),
            MessageType::ChannelData => {
                Ok(IncomingChannelMessage::Data(ChannelData::try_from(packet)?))
            }
            MessageType::ChannelWindowAdjust => Ok(IncomingChannelMessage::WindowAdjust(
                ChannelWindowAdjust::try_from(packet)?,
            )),
            MessageType::ChannelEof => {
                Ok(IncomingChannelMessage::Eof(ChannelEof::try_from(packet)?))
            }
            MessageType::ChannelClose => Ok(IncomingChannelMessage::Close(ChannelClose::try_from(
                packet,
            )?)),
            _ => Err(ProtoError::UnexpectedMessage(
                packet.message_type,
                &[
                    MessageType::ChannelOpen,
                    MessageType::ChannelRequest,
                    MessageType::ChannelData,
                    MessageType::ChannelWindowAdjust,
                    MessageType::ChannelEof,
                    MessageType::ChannelClose,
                ],
            )),
        }
    }
}

const DENIED_MESSAGE: &[u8] = b"oxish: repository not found or access denied\n";
const INITIAL_WINDOW_SIZE: u32 = 16 * MAX_PACKET_LEN;
/// Smallest maximum packet size a client may advertise; smaller channels are refused, never rounded up
const MIN_PACKET_SIZE: u32 = 128;
const READ_CHUNK: usize = 32 * 1024;
const _: () = assert!(crate::sftp::MAX_BUFFERED_INPUT >= INITIAL_WINDOW_SIZE as usize);
const MAX_PACKETS_PER_POLL: usize = 16;
/// Session channels one connection may hold open at once
const MAX_CHANNELS: usize = 8;
/// Locale variables one channel may set
const MAX_ENV: usize = 16;
/// Git commands (or login commands) one connection may run at once
const MAX_PROCESSES: usize = 4;
/// How long shutdown waits beyond the stop sequence for commands to be reaped
const SHUTDOWN_GRACE: Duration = Duration::from_secs(3);
/// How long output pipes may stay open after Git itself exited
const DRAIN_AFTER_EXIT: Duration = Duration::from_secs(5);

/// Drive the channel open/request/data/window/eof/close state machine without spawning commands.
///
/// Hidden entry for the `channel_state` libFuzzer target. Uses an empty repository root so
/// `authorize` never succeeds and no child process is spawned, then asserts the structural
/// invariants from the review findings: channel cap, exact packet-size honoring, unknown-ID
/// rejection, close removal, and no permit leak.
pub fn fuzz_channel_state(data: &[u8]) {
    let fixture = fuzz_fixture();
    let options = KeyOptions {
        git_access: Some(GitAccess::Read),
        git_scope: None,
    };
    let grant = Grant {
        policy: &fixture.policy,
        options: &options,
    };
    let mut channels = Channels::default();
    let mut write = WriteState::new(DEFAULT_PROVIDER.secure_random());
    let mut input = data;
    while input.len() >= 2 {
        let op = input[0] % 6;
        input = &input[1..];
        match op {
            0 => {
                if input.len() < 13 {
                    break;
                }
                let sender = u32::from_be_bytes(input[0..4].try_into().unwrap());
                let window = u32::from_be_bytes(input[4..8].try_into().unwrap());
                let max = u32::from_be_bytes(input[8..12].try_into().unwrap());
                let typ = input[12];
                input = &input[13..];
                let before_len = channels.channels.len();
                let before_next = channels.next_id;
                let r#type = match typ % 2 {
                    0 => ChannelType::Session,
                    _ => ChannelType::Unknown("x"),
                };
                let open = ChannelOpen {
                    r#type,
                    sender_channel: sender,
                    initial_window_size: window,
                    maximum_packet_size: max,
                };
                let _ = channels.open(open, &mut write);
                assert!(channels.channels.len() <= MAX_CHANNELS);
                for channel in channels.channels.values() {
                    assert!(channel.maximum_packet_size >= MIN_PACKET_SIZE);
                }
                if channels.channels.len() == before_len + 1 {
                    let channel = channels
                        .channels
                        .get(&before_next)
                        .expect("new channel at expected id");
                    assert_eq!(channel.maximum_packet_size, max);
                    assert_eq!(channel.send_window, window);
                    assert_eq!(channel.receive_window, INITIAL_WINDOW_SIZE);
                }
                assert_eq!(channels.processes.available_permits(), MAX_PROCESSES);
            }
            1 => {
                if input.len() < 7 {
                    break;
                }
                let recipient = u32::from_be_bytes(input[0..4].try_into().unwrap());
                let kind = input[4];
                let want_reply = input[5] % 2 == 1;
                let cmd_len = input[6] as usize;
                input = &input[7..];
                let take = core::cmp::min(cmd_len, input.len());
                let (command, rest) = input.split_at(take);
                input = rest;
                let known = channels.channels.contains_key(&recipient);
                let r#type = match kind % 5 {
                    0 => ChannelRequestType::Env(Env {
                        name: "GIT_PROTOCOL",
                        value: "version=2",
                    }),
                    1 => ChannelRequestType::Env(Env {
                        name: "FOO",
                        value: "bar",
                    }),
                    2 => ChannelRequestType::Shell,
                    3 => ChannelRequestType::Exec(Exec { command }),
                    _ => ChannelRequestType::Unknown("x-req"),
                };
                let request = ChannelRequest {
                    recipient_channel: recipient,
                    r#type,
                    want_reply,
                };
                let result = channels.request(request, &mut write, &grant);
                if !known {
                    assert!(result.is_err());
                }
                assert!(channels.channels.len() <= MAX_CHANNELS);
                assert_eq!(channels.processes.available_permits(), MAX_PROCESSES);
            }
            2 => {
                if input.len() < 6 {
                    break;
                }
                let recipient = u32::from_be_bytes(input[0..4].try_into().unwrap());
                let len = u16::from_be_bytes(input[4..6].try_into().unwrap()) as usize;
                input = &input[6..];
                let take = core::cmp::min(len, input.len());
                let (bytes, rest) = input.split_at(take);
                input = rest;
                let known = channels.channels.contains_key(&recipient);
                let data = ChannelData {
                    recipient_channel: recipient,
                    data: std::borrow::Cow::Borrowed(bytes),
                };
                let result = channels.data(&data);
                if !known {
                    assert!(result.is_err());
                }
                for channel in channels.channels.values() {
                    assert!(channel.receive_window <= INITIAL_WINDOW_SIZE);
                }
            }
            3 => {
                if input.len() < 8 {
                    break;
                }
                let recipient = u32::from_be_bytes(input[0..4].try_into().unwrap());
                let bytes_to_add = u32::from_be_bytes(input[4..8].try_into().unwrap());
                input = &input[8..];
                let known = channels.channels.contains_key(&recipient);
                let adjust = ChannelWindowAdjust {
                    recipient_channel: recipient,
                    bytes_to_add,
                };
                let result = channels.adjust_window(&adjust);
                if !known {
                    assert!(result.is_err());
                }
            }
            4 => {
                if input.len() < 4 {
                    break;
                }
                let recipient = u32::from_be_bytes(input[0..4].try_into().unwrap());
                input = &input[4..];
                let known = channels.channels.contains_key(&recipient);
                let result = channels.eof(&ChannelEof {
                    recipient_channel: recipient,
                });
                if !known {
                    assert!(result.is_err());
                }
            }
            _ => {
                if input.len() < 4 {
                    break;
                }
                let recipient = u32::from_be_bytes(input[0..4].try_into().unwrap());
                input = &input[4..];
                let known = channels.channels.contains_key(&recipient);
                let result = channels.close(
                    &ChannelClose {
                        recipient_channel: recipient,
                    },
                    &mut write,
                );
                assert!(result.is_ok());
                if known {
                    assert!(!channels.channels.contains_key(&recipient));
                }
                assert!(channels.channels.len() <= MAX_CHANNELS);
            }
        }
    }
}

struct FuzzFixture {
    policy: GitPolicy,
}

static FUZZ_FIXTURE: std::sync::OnceLock<FuzzFixture> = std::sync::OnceLock::new();

fn fuzz_fixture() -> &'static FuzzFixture {
    use std::os::unix::fs::PermissionsExt as _;
    FUZZ_FIXTURE.get_or_init(|| {
        let base = std::env::temp_dir().join(format!("oxish-fuzz-channels-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&base).unwrap();
        let base = std::fs::canonicalize(&base).unwrap();
        let (root, bin) = (base.join("repos"), base.join("bin"));
        std::fs::create_dir_all(&root).unwrap();
        std::fs::create_dir_all(&bin).unwrap();
        std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o755)).unwrap();
        std::fs::set_permissions(&bin, std::fs::Permissions::from_mode(0o755)).unwrap();
        std::fs::write(bin.join("git"), "#!/bin/sh\n").unwrap();
        std::fs::set_permissions(bin.join("git"), std::fs::Permissions::from_mode(0o755)).unwrap();
        std::os::unix::fs::symlink("git", bin.join("git-upload-pack")).unwrap();
        std::os::unix::fs::symlink("git", bin.join("git-receive-pack")).unwrap();
        let policy = GitPolicy::new(&root, &bin).unwrap();
        FuzzFixture { policy }
    })
}

#[cfg(test)]
mod tests {
    use std::{fs, os::unix::fs::{PermissionsExt as _, symlink}, path::Path};

    use proto::{auth::GitAccess, named::ChannelType};

    use super::*;
    use crate::DEFAULT_PROVIDER;

    fn directory(path: &Path) {
        fs::create_dir_all(path).unwrap();
        fs::set_permissions(path, fs::Permissions::from_mode(0o755)).unwrap();
    }

    fn open(id: u32, maximum_packet_size: u32) -> ChannelOpen<'static> {
        ChannelOpen {
            r#type: ChannelType::Session,
            sender_channel: id,
            initial_window_size: 1 << 20,
            maximum_packet_size,
        }
    }

    fn exec(channel: u32) -> ChannelRequest<'static> {
        ChannelRequest {
            recipient_channel: channel,
            r#type: ChannelRequestType::Exec(Exec {
                command: b"git-upload-pack 'a.git'",
            }),
            want_reply: true,
        }
    }

    #[tokio::test]
    async fn closed_channels_keep_their_slot_until_the_command_is_reaped() {
        let dir = tempfile::tempdir().unwrap();
        let base = fs::canonicalize(dir.path()).unwrap();
        directory(&base);
        let (repos, bin) = (base.join("repos"), base.join("bin"));
        directory(&repos.join("a.git").join("objects"));
        directory(&repos.join("a.git").join("refs"));
        fs::write(repos.join("a.git").join("HEAD"), "ref: refs/heads/main\n").unwrap();
        directory(&bin);
        fs::write(bin.join("git"), "#!/bin/sh\ntrap '' TERM\nPATH=/bin:/usr/bin\nsleep 30\n").unwrap();
        fs::set_permissions(bin.join("git"), fs::Permissions::from_mode(0o755)).unwrap();
        symlink("git", bin.join("git-upload-pack")).unwrap();
        symlink("git", bin.join("git-receive-pack")).unwrap();

        let policy = GitPolicy::new(&repos, &bin).unwrap();
        let options = KeyOptions {
            git_access: Some(GitAccess::Read),
            git_scope: None,
        };
        let grant = Grant {
            policy: &policy,
            options: &options,
        };
        let mut write = WriteState::new(DEFAULT_PROVIDER.secure_random());
        let mut channels = Channels::default();

        for id in 0..MAX_PROCESSES as u32 {
            channels.open(open(id, 32768), &mut write).unwrap();
            channels.request(exec(id), &mut write, &grant).unwrap();
            channels.close(&ChannelClose { recipient_channel: id }, &mut write).unwrap();
        }
        assert!(!channels.busy(), "every channel is closed");
        assert_eq!(channels.processes.available_permits(), 0, "the stopping commands still count");

        let next = MAX_PROCESSES as u32;
        channels.open(open(next, 32768), &mut write).unwrap();
        channels.request(exec(next), &mut write, &grant).unwrap();
        assert!(!channels.busy(), "a command beyond the live-process budget was started");

        channels.shutdown().await;
        assert_eq!(
            channels.processes.available_permits(),
            MAX_PROCESSES,
            "shutdown must wait for every stopping command"
        );
    }

    #[test]
    fn forced_exec_rejects_agent_x11_and_client_environment() {
        use crate::login::{ForcedExec, LoginPolicy, UserEntry};
        let user = UserEntry {
            name: "probe".into(), uid: 1001, gid: 100, groups: vec![100],
            home: "/home/probe".into(), shell: "/bin/sh".into(),
        };
        let mut policy = LoginPolicy::default();
        policy.accept_locale = true;
        let forced = ForcedExec::parse("/bin/echo ok").unwrap();
        let login = LoginSession::new(user, &policy, "/bin/oxish-session".into(), Some(forced));
        let mut channels = Channels::default();
        let mut write = WriteState::new(DEFAULT_PROVIDER.secure_random());
        channels.open(open(0, 32768), &mut write).unwrap();
        for request in [
            ChannelRequestType::AuthAgentReq,
            ChannelRequestType::Unknown("x11-req"),
            ChannelRequestType::Env(Env { name: "LANG", value: "C" }),
        ] {
            let offset = write.buffered().len();
            let packet = ChannelRequest { recipient_channel: 0, r#type: request, want_reply: true };
            channels.request_login(packet, &mut write, &login).unwrap();
            // The unencrypted packet starts with a four-byte length and a padding length.
            assert_eq!(write.buffered()[offset + 5], u8::from(proto::MessageType::ChannelFailure));
        }
    }

    #[test]
    fn channels_are_never_given_a_bigger_packet_size_than_the_peer_allows() {
        let mut write = WriteState::new(DEFAULT_PROVIDER.secure_random());
        let mut channels = Channels::default();
        channels.open(open(0, MIN_PACKET_SIZE - 1), &mut write).unwrap();
        assert!(channels.channels.is_empty(), "a channel too small to serve was accepted");
        channels.open(open(1, MIN_PACKET_SIZE), &mut write).unwrap();
        let channel = channels.channels.values().next().unwrap();
        assert_eq!(channel.maximum_packet_size, MIN_PACKET_SIZE);
    }
}
