//! Authenticate a stream supplied by the local host. This module neither dials nor listens.
mod wire;

use super::Contact;
use getter_operations::local_settings::{
    pairing::{Failure, Target},
    protected_node_key, Error, KeyProtector,
};
use std::{future::Future, net::SocketAddr, path::Path, sync::Arc, time::Duration};
use tokio::time::{timeout_at, Instant};
pub use wire::{Admitted, Socket};

pub enum Endpoint {
    Dial(Target),
    Incoming(SocketAddr),
}

/// A first contact still needs local approval and confirmation on the original stream.
/// The owner must admit the result before serving it, including on a reconnect.
#[cfg(target_os = "linux")]
pub async fn authenticate(
    dir: &Path,
    endpoint: Endpoint,
    socket: impl Socket + 'static,
) -> Result<Contact<Admitted, impl Future<Output = Result<Admitted, Error>>>, Error> {
    authenticate_with(&Identity::Linux, dir, endpoint, socket).await
}

#[derive(Clone)]
pub(super) enum Identity {
    #[cfg(target_os = "linux")]
    Linux,
    #[cfg(target_os = "android")]
    Unavailable,
    Protected(Arc<dyn KeyProtector>),
}

pub(super) async fn authenticate_with(
    identity: &Identity,
    dir: &Path,
    endpoint: Endpoint,
    socket: impl Socket + 'static,
) -> Result<Contact<Admitted, impl Future<Output = Result<Admitted, Error>>>, Error> {
    let deadline = Instant::now() + Duration::from_secs(45);
    let contact = timeout_at(deadline, async {
        let key = match identity {
            #[cfg(target_os = "linux")]
            Identity::Linux => getter_operations::local_settings::local_node_key(dir)?,
            #[cfg(target_os = "android")]
            Identity::Unavailable => return Err(Failure::Unconfirmed.into()),
            Identity::Protected(vault) => {
                let load = || protected_node_key(dir, vault.as_ref());
                if tokio::runtime::Handle::current().runtime_flavor()
                    == tokio::runtime::RuntimeFlavor::MultiThread
                {
                    tokio::task::block_in_place(load)?
                } else {
                    load()?
                }
            }
        };
        if Instant::now() >= deadline {
            return Err(Failure::Unconfirmed.into());
        }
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
