//! Shared by local transport owners and the white-box stream fixtures.
use super::Contact;
use aws_lc_rs::signature::{ParsedPublicKey, ML_DSA_65};
use getter_operations::local_settings::{
    grants::PeerSession,
    local_node_id,
    pairing::{self, Failure, Target},
    Error as SettingsError,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{io, path::Path, sync::Arc, time::Duration};
use tokio::{
    io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader},
    time::{timeout_at, Instant},
};
use tokio_rustls::{
    rustls::{
        client::{
            danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier},
            AlwaysResolvesClientRawPublicKeys, Resumption,
        },
        crypto::{
            aws_lc_rs::{default_provider, kx_group},
            verify_tls13_signature_with_raw_key,
        },
        pki_types::{CertificateDer, ServerName, SubjectPublicKeyInfoDer, UnixTime},
        server::{
            danger::{ClientCertVerified, ClientCertVerifier},
            AlwaysResolvesServerRawPublicKeys,
        },
        sign::CertifiedKey,
        version::TLS13,
        ClientConfig, DigitallySignedStruct, DistinguishedName, Error, NamedGroup, ProtocolVersion,
        ServerConfig, SignatureScheme,
    },
    TlsAcceptor, TlsConnector, TlsStream,
};

pub trait Socket: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> Socket for T {}
pub(super) type Stream = TlsStream<Box<dyn Socket>>;
pub type Admitted = (BufReader<Stream>, Arc<PeerSession>);
type Fingerprint = [u8; 32];
pub(super) const CONFIRM_FOR: Duration = Duration::from_secs(60);
const CHANNEL_BINDING: &[u8] = b"EXPORTER-Channel-Binding";

pub(super) fn fingerprint(key: &CertifiedKey) -> io::Result<Fingerprint> {
    let spki = key.end_entity_cert().map_err(io::Error::other)?;
    Ok(Sha256::digest(spki).into())
}

// A first contact proves possession, not trust. Only the later out-of-band check identifies the peer.
#[derive(Debug)]
struct KeyProof;

fn check_key(key: &CertificateDer<'_>, chain: &[CertificateDer<'_>]) -> Result<(), Error> {
    if !chain.is_empty() || ParsedPublicKey::new(&ML_DSA_65, key).is_err() {
        return Err(Error::General("expected one ML-DSA-65 public key".into()));
    }
    Ok(())
}

impl ServerCertVerifier for KeyProof {
    fn requires_raw_public_keys(&self) -> bool {
        true
    }
    fn verify_server_cert(
        &self,
        key: &CertificateDer<'_>,
        chain: &[CertificateDer<'_>],
        _: &ServerName<'_>,
        _: &[u8],
        _: UnixTime,
    ) -> Result<ServerCertVerified, Error> {
        check_key(key, chain)?;
        Ok(ServerCertVerified::assertion())
    }
    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        vec![SignatureScheme::ML_DSA_65]
    }
    fn verify_tls12_signature(
        &self,
        _: &[u8],
        _: &CertificateDer<'_>,
        _: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        Err(Error::General("TLS 1.3 required".into()))
    }
    fn verify_tls13_signature(
        &self,
        msg: &[u8],
        key: &CertificateDer<'_>,
        sig: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        if sig.scheme != SignatureScheme::ML_DSA_65 {
            return Err(Error::General("ML-DSA-65 required".into()));
        }
        verify_tls13_signature_with_raw_key(
            msg,
            &SubjectPublicKeyInfoDer::from(key.as_ref()),
            sig,
            &default_provider().signature_verification_algorithms,
        )
    }
}

impl ClientCertVerifier for KeyProof {
    fn requires_raw_public_keys(&self) -> bool {
        true
    }
    fn root_hint_subjects(&self) -> &[DistinguishedName] {
        &[]
    }
    fn verify_client_cert(
        &self,
        key: &CertificateDer<'_>,
        chain: &[CertificateDer<'_>],
        _: UnixTime,
    ) -> Result<ClientCertVerified, Error> {
        check_key(key, chain)?;
        Ok(ClientCertVerified::assertion())
    }
    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        ServerCertVerifier::supported_verify_schemes(self)
    }
    fn verify_tls12_signature(
        &self,
        msg: &[u8],
        key: &CertificateDer<'_>,
        sig: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        ServerCertVerifier::verify_tls12_signature(self, msg, key, sig)
    }
    fn verify_tls13_signature(
        &self,
        msg: &[u8],
        key: &CertificateDer<'_>,
        sig: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        ServerCertVerifier::verify_tls13_signature(self, msg, key, sig)
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) struct Prompt {
    peer: Fingerprint,
    pub(super) channel: [u8; 32],
}
pub(super) struct Pending {
    pub(super) stream: BufReader<Stream>,
    local: Fingerprint,
    pub(super) prompt: Prompt,
    pub(super) expires: Instant,
    #[cfg(test)]
    pub(super) omit_ack: bool,
}

// One reserved request in each direction before the RPC pool owns the stream.
#[derive(Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub(super) struct Confirm<'a> {
    jsonrpc: &'a str,
    id: i64,
    method: &'a str,
    params: [Fingerprint; 1],
}
impl Confirm<'_> {
    pub(super) fn for_peer(peer: Fingerprint) -> Self {
        Self {
            jsonrpc: "2.0",
            id: -1,
            method: "pair.confirm",
            params: [peer],
        }
    }
}

#[derive(Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub(super) struct Ack<'a> {
    jsonrpc: &'a str,
    id: i64,
    result: bool,
}
pub(super) const ACK: Ack<'static> = Ack {
    jsonrpc: "2.0",
    id: -1,
    result: true,
};

pub(super) async fn send(
    stream: &mut BufReader<Stream>,
    message: &impl Serialize,
) -> io::Result<()> {
    let mut line = serde_json::to_vec(message)?;
    line.push(b'\n');
    stream.write_all(&line).await?;
    stream.flush().await
}

pub(super) async fn receive(stream: &mut BufReader<Stream>) -> io::Result<Vec<u8>> {
    let mut line = Vec::new();
    stream.take(513).read_until(b'\n', &mut line).await?;
    // Serde also accepts positional arrays for structs. Pairing uses one JSON-RPC object.
    if line.pop() != Some(b'\n') || !line.trim_ascii_start().starts_with(b"{") {
        return Err(io::ErrorKind::InvalidData.into());
    }
    Ok(line)
}

impl Pending {
    fn new(stream: Stream, local: Fingerprint) -> io::Result<Self> {
        let (_, state) = stream.get_ref();
        if state.protocol_version() != Some(ProtocolVersion::TLSv1_3)
            || state
                .negotiated_key_exchange_group()
                .map(|group| group.name())
                != Some(NamedGroup::X25519MLKEM768)
        {
            return Err(io::ErrorKind::InvalidData.into());
        }
        let Some([key]) = state.peer_certificates() else {
            return Err(io::ErrorKind::InvalidData.into());
        };
        let peer = Sha256::digest(key).into();
        let channel = match &stream {
            TlsStream::Client(s) => {
                s.get_ref()
                    .1
                    .export_keying_material([0; 32], CHANNEL_BINDING, Some(&[]))
            }
            TlsStream::Server(s) => {
                s.get_ref()
                    .1
                    .export_keying_material([0; 32], CHANNEL_BINDING, Some(&[]))
            }
        }
        .map_err(io::Error::other)?;
        Ok(Self {
            stream: BufReader::with_capacity(1024, stream),
            local,
            prompt: Prompt { peer, channel },
            expires: Instant::now() + CONFIRM_FOR,
            #[cfg(test)]
            omit_ack: false,
        })
    }
    pub(super) async fn confirm(
        self,
        shown: Prompt,
        checked: Option<Fingerprint>,
    ) -> Option<BufReader<Stream>> {
        if shown != self.prompt || checked != Some(shown.peer) || Instant::now() >= self.expires {
            return None;
        }
        let mut stream = self.stream;
        let exchange = async {
            send(&mut stream, &Confirm::for_peer(shown.peer))
                .await
                .ok()?;
            let request = receive(&mut stream).await.ok()?;
            if serde_json::from_slice::<Confirm>(&request).ok()? != Confirm::for_peer(self.local)
                || Instant::now() >= self.expires
            {
                return None;
            }
            #[cfg(test)]
            let acknowledge = !self.omit_ack;
            #[cfg(not(test))]
            let acknowledge = true;
            if acknowledge {
                send(&mut stream, &ACK).await.ok()?;
            }
            let reply = receive(&mut stream).await.ok()?;
            (serde_json::from_slice::<Ack>(&reply).ok()? == ACK).then_some(())
        };
        timeout_at(self.expires, exchange).await.ok()??;
        // Preserve any bytes already read from the first post-confirmation frame.
        (Instant::now() < self.expires).then_some(stream)
    }
}

fn provider() -> Arc<tokio_rustls::rustls::crypto::CryptoProvider> {
    let mut provider = default_provider();
    provider.kx_groups = vec![kx_group::X25519MLKEM768];
    Arc::new(provider)
}

pub(super) async fn dial(
    client: Arc<CertifiedKey>,
    socket: impl Socket + 'static,
) -> io::Result<Pending> {
    let local = fingerprint(&client)?;
    let mut dial = ClientConfig::builder_with_provider(provider())
        .with_protocol_versions(&[&TLS13])
        .map_err(io::Error::other)?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(KeyProof))
        .with_client_cert_resolver(Arc::new(AlwaysResolvesClientRawPublicKeys::new(client)));
    dial.resumption = Resumption::disabled();
    dial.enable_sni = false;
    let socket: Box<dyn Socket> = Box::new(socket);
    let stream = TlsConnector::from(Arc::new(dial))
        .connect("peer.invalid".try_into().map_err(io::Error::other)?, socket)
        .await?;
    Pending::new(stream.into(), local)
}

pub(super) async fn accept(
    server: Arc<CertifiedKey>,
    socket: impl Socket + 'static,
) -> io::Result<Pending> {
    let local = fingerprint(&server)?;
    let mut accept = ServerConfig::builder_with_provider(provider())
        .with_protocol_versions(&[&TLS13])
        .map_err(io::Error::other)?
        .with_client_cert_verifier(Arc::new(KeyProof))
        .with_cert_resolver(Arc::new(AlwaysResolvesServerRawPublicKeys::new(server)));
    accept.send_tls13_tickets = 0;
    let socket: Box<dyn Socket> = Box::new(socket);
    let stream = TlsAcceptor::from(Arc::new(accept)).accept(socket).await?;
    Pending::new(stream.into(), local)
}

#[derive(Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
struct Notice<'a, T> {
    jsonrpc: &'a str,
    method: &'a str,
    params: T,
}

pub(super) enum Admission {
    First(Review),
    Bound(BufReader<Stream>, Arc<PeerSession>),
}

pub(super) struct Review {
    pub(super) pending: Pending,
    pub(super) policy: Arc<PeerSession>,
    pub(super) review: Box<pairing::Review>,
}

impl Pending {
    async fn exchange(&mut self, message: &impl Serialize) -> Option<Vec<u8>> {
        let line = timeout_at(self.expires, async {
            send(&mut self.stream, message).await?;
            receive(&mut self.stream).await
        })
        .await
        .ok()?
        .ok()?;
        (Instant::now() < self.expires).then_some(line)
    }

    // A matching public marker is evidence of the same approval round, never authority.
    // A boolean is also accepted for records made before markers existed.
    // Under a dial deadline the owner must accept the result before merging hints.
    pub(super) async fn check_binding(
        mut self,
        dir: &Path,
        target: Target,
    ) -> Result<Admission, SettingsError> {
        let id = local_node_id(dir)?.to_string();
        let hello = Notice {
            jsonrpc: "2.0",
            method: "pair.hello",
            params: [id.as_str()],
        };
        let line = self.exchange(&hello).await.ok_or(Failure::Unconfirmed)?;
        let remote: Notice<[&str; 1]> =
            serde_json::from_slice(&line).map_err(|_| Failure::Unconfirmed)?;
        if remote.method != hello.method || remote.jsonrpc != hello.jsonrpc {
            return Err(Failure::Unconfirmed.into());
        }
        let peer = remote.params[0];
        let policy = PeerSession::from_transport(dir, &id, self.local, peer, self.prompt.peer)?
            .with_target(target);
        // The other side's claim can veto a reconnect, never supply a missing local grant.
        #[derive(Serialize, Deserialize, PartialEq)]
        #[serde(untagged)]
        enum Binding {
            Legacy(bool),
            Confirmed(String),
        }
        let record = policy.pairing_record()?;
        let local = match &record {
            Some((_, Some(tag))) => Binding::Confirmed(tag.clone()),
            _ => Binding::Legacy(record.is_some()),
        };
        let binding = |target| Notice {
            jsonrpc: "2.0",
            method: "pair.binding",
            params: (target, &local),
        };
        let line = self
            .exchange(&binding(peer))
            .await
            .ok_or(Failure::Unconfirmed)?;
        let other: Notice<(&str, Binding)> =
            serde_json::from_slice(&line).map_err(|_| Failure::Unconfirmed)?;
        if other.jsonrpc != "2.0"
            || other.method != "pair.binding"
            || other.params.0 != id
            || matches!(&other.params.1, Binding::Confirmed(tag) if !pairing::valid_digest(tag))
        {
            return Err(Failure::Unconfirmed.into());
        }
        if policy.pairing_record()? != record {
            return Err(Failure::BindingMismatch.into());
        }
        let recheck = other.params.1 != local;
        if !recheck && record.is_some() {
            return Ok(Admission::Bound(self.stream, Arc::new(policy)));
        }
        let (policy, review) =
            policy.review_connection(self.prompt.channel, record.map(|r| r.0), recheck)?;
        Ok(Admission::First(Review {
            pending: self,
            policy: Arc::new(policy),
            review: Box::new(review),
        }))
    }
}

impl Review {
    pub(super) async fn evidence(
        pending: Pending,
        policy: Arc<PeerSession>,
    ) -> Result<Admitted, SettingsError> {
        policy.check_target()?;
        let shown = pending.prompt;
        let deadline = pending.expires;
        let stream = pending
            .confirm(shown, Some(shown.peer))
            .await
            .ok_or(Failure::Unconfirmed)?;
        if Instant::now() >= deadline {
            return Err(Failure::Unconfirmed.into());
        }
        Ok((stream, policy))
    }
}

impl Admission {
    pub(super) fn into_contact(
        self,
    ) -> Contact<Admitted, impl std::future::Future<Output = Result<Admitted, SettingsError>>> {
        match self {
            Admission::Bound(stream, policy) => Contact::Bound((stream, policy)),
            Admission::First(Review {
                pending,
                policy,
                review,
            }) => Contact::First {
                review,
                channel: pending.prompt.channel,
                deadline: pending.expires,
                confirm: Review::evidence(pending, policy),
            },
        }
    }
}
