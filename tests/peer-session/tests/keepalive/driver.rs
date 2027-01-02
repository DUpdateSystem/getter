use karet_jsonrpc::RpcError;
use peer_session_check::Session;
use std::{future::Future, time::Duration};
use tokio::time::{timeout_at, Instant};

pub const RETRY: Duration = Duration::from_secs(30);
// Lab limits, independent of the required offline retry interval.
pub const DIAL_TIMEOUT: Duration = Duration::from_secs(15);
pub const HEARTBEAT: Duration = Duration::from_secs(30);

pub enum Contact {
    Unreachable,
    Unpaired,
    WrongKey,
    Verified(Session),
}

#[derive(Debug, PartialEq)]
pub enum Event {
    Idle,
    DialFailed,
    ConfirmIdentity,
    IdentityMismatch,
    Connected,
    Pong,
    Missed,
    Disconnected,
}
use Event::*;

pub enum State {
    Offline,
    Confirming,
    Blocked,
    Online { session: Session, missed: bool },
}

// One owner drives a known peer. The dial future cannot outlive its attempt.
pub struct Peer {
    pub state: State,
    pub next: Instant,
}
impl Peer {
    pub fn offline() -> Self {
        Self {
            state: State::Offline,
            next: Instant::now() + RETRY,
        }
    }
    pub fn online(&mut self, session: Session) -> Event {
        self.state = State::Online {
            session,
            missed: false,
        };
        self.next = Instant::now() + HEARTBEAT;
        Connected
    }
    pub async fn connect(&mut self, dial: impl Future<Output = Contact>) -> Event {
        let start = Instant::now();
        self.next = start + RETRY;
        let deadline = start + DIAL_TIMEOUT;
        match timeout_at(deadline, dial).await {
            // Tokio polls the result first when both it and the timer are ready.
            _ if Instant::now() >= deadline => DialFailed,
            Err(_) | Ok(Contact::Unreachable) => DialFailed,
            Ok(Contact::WrongKey) => {
                self.state = State::Blocked;
                IdentityMismatch
            }
            Ok(Contact::Unpaired) => {
                self.state = State::Confirming;
                ConfirmIdentity
            }
            Ok(Contact::Verified(session)) => self.online(session),
        }
    }
    pub async fn tick(&mut self, dial: impl Future<Output = Contact>) -> Event {
        if Instant::now() < self.next {
            return Idle;
        }
        self.next = Instant::now() + HEARTBEAT;
        match &mut self.state {
            State::Offline => self.connect(dial).await,
            State::Confirming | State::Blocked => Idle,
            State::Online { session, missed } => match session.client.heartbeat().await {
                Ok(value) if value == "pong" => {
                    *missed = false;
                    Pong
                }
                Err(RpcError::QueueFull) => Idle,
                Err(RpcError::Timeout) if !*missed => {
                    *missed = true;
                    Missed
                }
                _ => {
                    *self = Self::offline();
                    Disconnected
                }
            },
        }
    }
}
