//! Host-only TLS key proof over memory streams or test loopback. No product listener.
#![cfg(not(target_os = "android"))]

#[path = "support/cli.rs"]
mod cli;
#[path = "keepalive/driver.rs"]
pub mod driver;
#[path = "identity/grants.rs"]
mod grants;

use aws_lc_rs::signature::{ParsedPublicKey, PqdsaKeyPair, ML_DSA_65, ML_DSA_65_SIGNING};
use peer_session_check::Pool;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{io, sync::Arc, time::Duration};
use tokio::{
    io::{duplex, AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader},
    time::{advance, timeout_at, Instant},
};
use tokio_rustls::{
    rustls::{
        client::{
            danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier},
            AlwaysResolvesClientRawPublicKeys, Resumption,
        },
        crypto::{
            aws_lc_rs::{default_provider, kx_group, sign},
            verify_tls13_signature_with_raw_key,
        },
        pki_types::{
            CertificateDer, PrivatePkcs8KeyDer, ServerName, SubjectPublicKeyInfoDer, UnixTime,
        },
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

trait Socket: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> Socket for T {}
type Stream = TlsStream<Box<dyn Socket>>;
type Fingerprint = [u8; 32];
const CONFIRM_FOR: Duration = Duration::from_secs(60);
const CHANNEL_BINDING: &[u8] = b"EXPORTER-Channel-Binding";

fn identity() -> Arc<CertifiedKey> {
    let pair = PqdsaKeyPair::generate(&ML_DSA_65_SIGNING).unwrap();
    let pkcs8 = pair.to_pkcs8v1().unwrap();
    let key = sign::any_supported_type(&PrivatePkcs8KeyDer::from(pkcs8.as_ref()).into()).unwrap();
    let spki = key.public_key().unwrap().to_vec();
    Arc::new(CertifiedKey::new(vec![spki.into()], key))
}

fn fingerprint(key: &CertifiedKey) -> Fingerprint {
    Sha256::digest(key.end_entity_cert().unwrap()).into()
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
struct Prompt {
    peer: Fingerprint,
    channel: [u8; 32],
}
struct Pending {
    stream: BufReader<Stream>,
    local: Fingerprint,
    prompt: Prompt,
    expires: Instant,
    omit_ack: bool,
}

// One reserved request in each direction before the RPC pool owns the stream.
#[derive(Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
struct Confirm<'a> {
    jsonrpc: &'a str,
    id: i64,
    method: &'a str,
    params: [Fingerprint; 1],
}
impl Confirm<'_> {
    fn for_peer(peer: Fingerprint) -> Self {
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
struct Ack<'a> {
    jsonrpc: &'a str,
    id: i64,
    result: bool,
}
const ACK: Ack<'static> = Ack {
    jsonrpc: "2.0",
    id: -1,
    result: true,
};

async fn send(stream: &mut BufReader<Stream>, message: &impl Serialize) -> io::Result<()> {
    let mut line = serde_json::to_vec(message)?;
    line.push(b'\n');
    stream.write_all(&line).await?;
    stream.flush().await
}

async fn receive(stream: &mut BufReader<Stream>) -> io::Result<Vec<u8>> {
    let mut line = Vec::new();
    stream.take(513).read_until(b'\n', &mut line).await?;
    if line.pop() != Some(b'\n') {
        return Err(io::ErrorKind::InvalidData.into());
    }
    Ok(line)
}

impl Pending {
    fn new(stream: Stream, local: Fingerprint) -> Self {
        let (_, state) = stream.get_ref();
        assert_eq!(state.protocol_version(), Some(ProtocolVersion::TLSv1_3));
        assert_eq!(
            state.negotiated_key_exchange_group().unwrap().name(),
            NamedGroup::X25519MLKEM768
        );
        let [key] = state.peer_certificates().unwrap() else {
            panic!("expected exactly one raw key")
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
        .unwrap();
        Self {
            stream: BufReader::with_capacity(1024, stream),
            local,
            prompt: Prompt { peer, channel },
            expires: Instant::now() + CONFIRM_FOR,
            omit_ack: false,
        }
    }
    async fn confirm(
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
            // Simulate losing this application reply, not a TLS packet.
            if !self.omit_ack {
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

async fn dial(client: Arc<CertifiedKey>, socket: impl Socket + 'static) -> io::Result<Pending> {
    let local = fingerprint(&client);
    let mut dial = ClientConfig::builder_with_provider(provider())
        .with_protocol_versions(&[&TLS13])
        .unwrap()
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(KeyProof))
        .with_client_cert_resolver(Arc::new(AlwaysResolvesClientRawPublicKeys::new(client)));
    dial.resumption = Resumption::disabled();
    dial.enable_sni = false;
    let socket: Box<dyn Socket> = Box::new(socket);
    let stream = TlsConnector::from(Arc::new(dial))
        .connect("peer.invalid".try_into().unwrap(), socket)
        .await?;
    Ok(Pending::new(stream.into(), local))
}

async fn accept(server: Arc<CertifiedKey>, socket: impl Socket + 'static) -> io::Result<Pending> {
    let local = fingerprint(&server);
    let mut accept = ServerConfig::builder_with_provider(provider())
        .with_protocol_versions(&[&TLS13])
        .unwrap()
        .with_client_cert_verifier(Arc::new(KeyProof))
        .with_cert_resolver(Arc::new(AlwaysResolvesServerRawPublicKeys::new(server)));
    accept.send_tls13_tickets = 0;
    let socket: Box<dyn Socket> = Box::new(socket);
    let stream = TlsAcceptor::from(Arc::new(accept)).accept(socket).await?;
    Ok(Pending::new(stream.into(), local))
}

async fn contact(
    client: Arc<CertifiedKey>,
    server: Arc<CertifiedKey>,
) -> io::Result<(Pending, Pending)> {
    let (a, b) = duplex(4096);
    let deadline = Instant::now() + Duration::from_secs(15);
    let streams = timeout_at(deadline, async {
        tokio::try_join!(dial(client, a), accept(server, b))
    })
    .await
    .map_err(|_| io::ErrorKind::TimedOut)??;
    if Instant::now() >= deadline {
        return Err(io::ErrorKind::TimedOut.into());
    }
    Ok(streams)
}

#[tokio::test(start_paused = true)]
async fn both_sides_check_the_other_key_before_a_same_stream_heartbeat() {
    let (a, b) = (identity(), identity());
    let (left, right) = contact(a.clone(), b.clone()).await.unwrap();
    let (x, y) = (left.prompt, right.prompt);
    assert!(x.channel == y.channel);
    let (client, server) = tokio::join!(
        left.confirm(x, Some(fingerprint(&b))),
        right.confirm(y, Some(fingerprint(&a)))
    );
    let (client, server) = (client.unwrap(), server.unwrap());
    let pool = Pool::default();
    let no_read = |_, _| async { panic!("pairing or heartbeat read the inventory") };
    let client = pool.open(client, no_read).unwrap();
    let server = pool.open(server, no_read).unwrap();
    // TLS confirmation alone does not install a local grant provider.
    let Err(karet_jsonrpc::RpcError::Peer { error, .. }) = client.client.permissions().await else {
        panic!("unexpected permission reply without a binding");
    };
    assert_eq!(error.code, -32601);
    assert_eq!(client.client.heartbeat().await.unwrap(), "pong");
    assert_eq!(server.client.heartbeat().await.unwrap(), "pong");
}

#[tokio::test(start_paused = true)]
async fn a_mismatched_signing_key_fails_before_either_prompt() {
    let mismatched = Arc::new(CertifiedKey::new(
        identity().cert.clone(),
        identity().key.clone(),
    ));
    for result in [
        contact(mismatched.clone(), identity()).await,
        contact(identity(), mismatched).await,
    ] {
        let Err(error) = result else {
            panic!("mismatched key was accepted")
        };
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
    }
}

#[tokio::test(start_paused = true)]
async fn consent_cannot_move_to_a_new_connection_with_the_same_keys() {
    let (a, b) = (identity(), identity());
    let (old, _) = contact(a.clone(), b.clone()).await.unwrap();
    let stale = old.prompt;
    drop(old);
    let (new, _other) = contact(a, b.clone()).await.unwrap();
    assert!(new.prompt.channel != stale.channel);
    let deadline = new.expires;
    assert!(new.confirm(stale, Some(fingerprint(&b))).await.is_none());
    assert!(Instant::now() < deadline);
}

#[tokio::test(start_paused = true)]
async fn one_local_yes_cannot_open_a_session_after_the_peer_cancels() {
    let (a, b) = (identity(), identity());
    let (left, right) = contact(a, b.clone()).await.unwrap();
    let (x, y) = (left.prompt, right.prompt);
    let (l, r) = tokio::join!(biased;
        left.confirm(x, Some(fingerprint(&b))),
        right.confirm(y, None)
    );
    assert!(l.is_none() && r.is_none());
}

#[tokio::test(start_paused = true)]
async fn missing_peer_decision_or_ack_retires_the_attempt() {
    let (a, b) = (identity(), identity());
    for send_decision in [false, true] {
        let (left, right) = contact(a.clone(), b.clone()).await.unwrap();
        let deadline = left.expires;
        advance(Duration::from_secs(40)).await;
        let x = left.prompt;
        let mut remote = right.stream;
        let (outcome, ()) = tokio::join!(left.confirm(x, Some(fingerprint(&b))), async {
            receive(&mut remote).await.unwrap();
            if send_decision {
                send(&mut remote, &Confirm::for_peer(fingerprint(&a)))
                    .await
                    .unwrap();
                receive(&mut remote).await.unwrap();
            }
        });
        assert!(outcome.is_none());
        assert!(Instant::now() >= deadline);
        assert!(Instant::now() - deadline < Duration::from_millis(2));
        assert!(send(&mut remote, &ACK).await.is_err());
    }
}

#[tokio::test(start_paused = true)]
async fn wrong_peer_unrelated_frame_or_wrong_ack_does_not_confirm() {
    let (a, b) = (identity(), identity());
    for frame in [
        serde_json::to_vec(&Confirm::for_peer(fingerprint(&b))).unwrap(),
        br#"{"jsonrpc":"2.0","id":-1,"method":"status.get","params":{}}"#.to_vec(),
        vec![b' '; 513],
        serde_json::to_vec(&Confirm::for_peer(fingerprint(&a))).unwrap(),
    ] {
        let (left, right) = contact(a.clone(), b.clone()).await.unwrap();
        let x = left.prompt;
        let mut remote = right.stream;
        remote.write_all(&frame).await.unwrap();
        remote
            .write_all(b"\n{\"jsonrpc\":\"2.0\",\"id\":99,\"result\":true}\n")
            .await
            .unwrap();
        remote.flush().await.unwrap();
        let deadline = left.expires;
        assert!(left.confirm(x, Some(fingerprint(&b))).await.is_none());
        assert!(Instant::now() < deadline);
    }
}

#[tokio::test(start_paused = true)]
async fn cancellation_mismatch_and_expiry_never_release_the_stream() {
    let (a, b) = (identity(), identity());
    let (left, right) = contact(a.clone(), b.clone()).await.unwrap();
    let (x, y) = (left.prompt, right.prompt);
    let (l, r) = tokio::join!(
        left.confirm(x, Some(fingerprint(&b))),
        right.confirm(y, Some(fingerprint(&identity())))
    );
    assert!(l.is_none() && r.is_none());
    let (left, _other) = contact(a, b.clone()).await.unwrap();
    let x = left.prompt;
    advance(CONFIRM_FOR).await;
    assert!(left.confirm(x, Some(fingerprint(&b))).await.is_none());
}
