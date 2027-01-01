//! Authenticate a stream supplied by the local host. This module neither dials nor listens.
mod wire;

use super::Contact;
use getter_operations::local_settings::{
    local_node_key,
    pairing::{Failure, Target},
    Error,
};
use std::{future::Future, net::SocketAddr, path::Path, time::Duration};
use tokio::time::{timeout_at, Instant};
pub use wire::{Admitted, Socket};

pub enum Endpoint {
    Dial(Target),
    Incoming(SocketAddr),
}

/// A first contact still needs local approval and confirmation on the original stream.
/// The owner must admit the result before serving it, including on a reconnect.
pub async fn authenticate(
    dir: &Path,
    endpoint: Endpoint,
    socket: impl Socket + 'static,
) -> Result<Contact<Admitted, impl Future<Output = Result<Admitted, Error>>>, Error> {
    let deadline = Instant::now() + Duration::from_secs(15);
    let contact = timeout_at(deadline, async {
        let key = local_node_key(dir)?;
        let (stream, target) = match endpoint {
            Endpoint::Dial(target) => (wire::dial(key, socket).await, target),
            Endpoint::Incoming(addr) => (wire::accept(key, socket).await, Target::incoming(addr)),
        };
        let pending = stream.map_err(|_| Failure::Unconfirmed)?;
        pending.check_binding(dir, target).await
    })
    .await
    .map_err(|_| Failure::Unconfirmed)??;
    if Instant::now() >= deadline {
        return Err(Failure::Unconfirmed.into());
    }
    Ok(contact.into_contact())
}
