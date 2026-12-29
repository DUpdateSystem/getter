//! Host-only TLS key proof. No product listener, persistent trust or Getter dispatcher.
#![cfg(not(target_os = "android"))]

use aws_lc_rs::signature::{ParsedPublicKey, PqdsaKeyPair, ML_DSA_65, ML_DSA_65_SIGNING};
use peer_session_check::Pool;
use sha2::{Digest, Sha256};
use std::{io, sync::Arc, time::Duration};
use tokio::{
    io::{duplex, DuplexStream},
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

type Stream = TlsStream<DuplexStream>;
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
    stream: Stream,
    prompt: Prompt,
    expires: Instant,
}
impl Pending {
    fn new(stream: Stream) -> Self {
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
            stream,
            prompt: Prompt { peer, channel },
            expires: Instant::now() + CONFIRM_FOR,
        }
    }
    fn confirm(self, shown: Prompt, checked: Option<Fingerprint>) -> Option<Stream> {
        (shown == self.prompt && checked == Some(shown.peer) && Instant::now() < self.expires)
            .then_some(self.stream)
    }
}

async fn contact(
    client: Arc<CertifiedKey>,
    server: Arc<CertifiedKey>,
) -> io::Result<(Pending, Pending)> {
    let mut provider = default_provider();
    provider.kx_groups = vec![kx_group::X25519MLKEM768];
    let provider = Arc::new(provider);
    let mut dial = ClientConfig::builder_with_provider(provider.clone())
        .with_protocol_versions(&[&TLS13])
        .unwrap()
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(KeyProof))
        .with_client_cert_resolver(Arc::new(AlwaysResolvesClientRawPublicKeys::new(client)));
    dial.resumption = Resumption::disabled();
    dial.enable_sni = false;
    let mut accept = ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&TLS13])
        .unwrap()
        .with_client_cert_verifier(Arc::new(KeyProof))
        .with_cert_resolver(Arc::new(AlwaysResolvesServerRawPublicKeys::new(server)));
    accept.send_tls13_tickets = 0;
    let (a, b) = duplex(4096);
    let dial = TlsConnector::from(Arc::new(dial));
    let accept = TlsAcceptor::from(Arc::new(accept));
    let deadline = Instant::now() + Duration::from_secs(15);
    let (a, b) = timeout_at(deadline, async {
        tokio::try_join!(
            dial.connect("peer.invalid".try_into().unwrap(), a),
            accept.accept(b)
        )
    })
    .await
    .map_err(|_| io::ErrorKind::TimedOut)??;
    if Instant::now() >= deadline {
        return Err(io::ErrorKind::TimedOut.into());
    }
    Ok((Pending::new(a.into()), Pending::new(b.into())))
}

#[tokio::test(start_paused = true)]
async fn both_sides_check_the_other_key_before_a_same_stream_heartbeat() {
    let (a, b) = (identity(), identity());
    let (left, right) = contact(a.clone(), b.clone()).await.unwrap();
    let (x, y) = (left.prompt, right.prompt);
    assert!(x.channel == y.channel);
    let client = left.confirm(x, Some(fingerprint(&b))).unwrap();
    let server = right.confirm(y, Some(fingerprint(&a))).unwrap();
    let pool = Pool::default();
    let no_read = |_, _| async { panic!("pairing or heartbeat read the inventory") };
    let client = pool.open(client, no_read).unwrap();
    let server = pool.open(server, no_read).unwrap();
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
    assert!(new.confirm(stale, Some(fingerprint(&b))).is_none());
}

#[tokio::test(start_paused = true)]
async fn cancellation_mismatch_and_expiry_never_release_the_stream() {
    let (a, b) = (identity(), identity());
    let (left, right) = contact(a.clone(), b.clone()).await.unwrap();
    let (x, y) = (left.prompt, right.prompt);
    assert!(left.confirm(x, None).is_none());
    assert!(right.confirm(y, Some(fingerprint(&identity()))).is_none());
    let (left, _other) = contact(a, b.clone()).await.unwrap();
    let x = left.prompt;
    advance(CONFIRM_FOR).await;
    assert!(left.confirm(x, Some(fingerprint(&b))).is_none());
}
