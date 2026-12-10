# Proxy components for bridged sources

Status: design only. Nothing in this document is implemented.

The service definition below is a **strawman for the owner to finalize**. Field names, RPC names, and error codes are proposals. Do not treat them as a frozen API.

Getter's Rust kernel never touches the platform. PackageManager, root, LSPosed manager state, and Play auth all run on the host side of the bridge (Kotlin `platform_adapter` / proxy on Android). Getter only consumes typed service results through one abstract RPC layer. That layer owns both transport and codec. Providers see typed service methods and do not know whether the call was in-process JNI, grpc-binder, tonic over a Unix socket, or a later codec such as JSON-RPC.

Current transports, selected by the abstraction:

1. **In-process JNI or FFI.** Every current Android bridged source uses this. The Kotlin proxy executes the platform call, including root. Getter does not link tonic.
2. **grpc-binder**, only if a future Android proxy must be another process. The Kotlin/Java side hosts the server in a bound `Service`. Getter reaches it through JNI. Not UDS, and not tonic, on Android.
3. **gRPC over a Unix domain socket**, optional cargo feature, default off. Out-of-process proxies on PC/Linux only. Android in-process builds do not link it.

## What is bridged

| Source | Legacy hub UUID | Why it cannot be a pure getter HTTP client | Android transport | PC transport |
| --- | --- | --- | --- | --- |
| Installed-app inventory | none (PackageManager, not a hub) | Needs `PackageManager` and the package-visibility grant | In-process JNI | Not required without a phone. A later PC app chains to the phone over getter's existing RPC |
| Magisk / Zygisk module list | none (local inventory). The 8 UpgradeAll-rules module apps update through the GitHub hub `fd9b2602-62c5-4d55-bd1e-0d6537714ca0`, which getter already implements | Listing installed modules reads `/data/adb/modules/*/module.prop` and needs root. The Kotlin proxy does that read (libsu or the app root shell) and returns typed module records. Getter does not open those files and does not hold root | In-process JNI to the Kotlin proxy. No root daemon, and no root inside the Rust kernel | Not required without a phone. Same phone-to-PC RPC chain if a PC app is added later |
| LSPosed / Xposed *module state* (enabled, scope). The public module *catalog* is a network provider, not this row | catalog hub `401e6259-2eab-46f0-8e8a-d2bfafedf5bf` is not this bridge | Manager state is a device API, not `modules.json` | In-process JNI | Not required without a phone. Same phone-to-PC RPC chain if a PC app is added later |
| Google Play | `65c2f60c-7d08-48b8-b4ba-ac6ee924f6fa` | Releases and downloads need an email plus an AAS token and a device identity (`AuthHelper` / device check-in in the legacy Kotlin hub). A public store HEAD is not enough to download | In-process JNI, after a Play sign-in that is separate from the one-click grant. The token stays in the app process | Not required without a phone. Same phone-to-PC RPC chain if a PC app is added later |

No source, including ones that ship with the app, is exempt from a permission grant. The app offers a one-click grant for every provider the user is about to use. The proxy answers `PERMISSION_REQUIRED` until that grant exists for the provider id. Google Play also requires its own sign-in. The grant does not replace that login.

## Process model

**Android, current sources.** Installed apps, Magisk listing, LSPosed state, and Google Play are in-process calls from getter to the Kotlin proxy. They share a process, and the transport is JNI. The Kotlin side performs every platform operation. Magisk listing is a root read inside that Kotlin proxy (libsu or the app root shell), which returns typed module records. Getter does not read `/data/adb/modules`, does not link libsu, and does not run as root. There is no root daemon and no socket.

**Android, separate process, only if a future proxy cannot share the app process.** Use grpc-binder (gRPC over Android Binder). The Kotlin/Java side hosts the server in a bound `Service`. Getter reaches that service through JNI. Do not use a Unix socket or tonic on Android.

**PC.** No bridged source has to work on a PC that has no phone. Out-of-process proxies on PC/Linux, if they are added, use the optional tonic / gRPC-over-UDS feature. If a PC app later needs Play, PackageManager, Magisk, or LSPosed state, the PC runs UpgradeAll as well and the two instances are chained over getter's existing RPC (phone to PC). Those platform APIs are not reimplemented on the PC.

The app starts first. The proxy does not start getter. A proxy that is not registered, or that does not advertise the provider, is an error, not a silent skip.

## Abstract RPC layer

Getter gets one RPC abstraction. It unifies grpc-binder (reached through JNI), tonic (gRPC over UDS), in-process JNI/FFI, and any later RPC such as JSON-RPC. The abstraction owns transport and codec:

- gRPC semantics: unary and streaming calls, metadata, deadlines, cancellation, status codes.
- Encoding: protobuf by default, from the same `.proto` service schema.
- A later codec may encode that same schema another way (for example JSON-RPC with JSON) without providers changing.

Providers and other `ProxyClient` users only see typed service methods (`installed_apps`, `magisk_modules`, `google_play_release`, and so on). They do not name tonic, JNI, Binder, or protobuf.

### Crate placement

Put the abstraction in `crates/getter-rpc`. That crate already exists and is only a skeleton (`pub use getter_core`). It is the rewrite's RPC home, and it is not `getter-core`, so the kernel stays free of JNI and tonic.

The root crate's `rpc` module is a placeholder TCP listener for the Android `api_proxy` dependency. It is not a second product stack. When this abstraction exists, that placeholder and any JSON-RPC server should sit on it: JSON-RPC becomes a `Codec` plus a `Transport`, not a parallel client. Do not add a new `getter-rpc-abstraction` crate unless `getter-rpc` has to stay a pure server facade; the owner can split it later. Until then, one crate.

`getter-providers` depends on the typed client from `getter-rpc`, not on tonic and not on JNI.

```text
getter-providers
    -> typed GetterProxyClient (generated or hand-written methods)
         -> getter-rpc
              Codec: Protobuf (default) | Json (optional, later)
              Transport:
                InProcessJni / InProcessFfi     Android now; FFI if a PC library shares the process
                BinderViaJni                    grpc-binder, only if Android must leave the process
                TonicUds                        optional, default off; PC/Linux only
```

### Strawman traits (owner finalizes this)

```rust
// OWNER TO FINALIZE. Sketch only.

trait Transport {
    fn call(&self, frame: RpcFrame) -> Result<RpcFrame, RpcError>;
}

struct RpcFrame {
    method: String,
    metadata: Vec<(String, Vec<u8>)>,
    deadline: Option<Duration>,
    request_id: String,
    body: Vec<u8>,
}

trait Codec {
    fn encode(&self, method: &str, message: &dyn Message) -> Result<Vec<u8>, RpcError>;
    fn decode(&self, method: &str, bytes: &[u8]) -> Result<Box<dyn Message>, RpcError>;
}

// Typed surface. Providers stop here.
trait GetterProxyClient {
    fn installed_apps(&self, req: InstalledAppsRequest) -> Result<InstalledAppsResponse, RpcError>;
    fn magisk_modules(&self, req: MagiskModulesRequest) -> Result<MagiskModulesResponse, RpcError>;
    fn google_play_release(&self, req: GooglePlayReleaseRequest) -> Result<GooglePlayReleaseResponse, RpcError>;
}
```

`.proto` types are the message types behind `InstalledAppsRequest` and the rest. A prost-generated struct implements the small `Message` trait (or the codec is generic over prost messages). The traits do not mention `tonic::Request` or `tonic::Status`. A tonic transport, if the feature is on, converts `RpcFrame` to a tonic request at the edge and maps tonic status back to `RpcError`. An in-process JNI transport encodes with the protobuf codec and calls `GetterProxy.call(method, bytes)`.

JSON-RPC, later, is another `Codec` that writes the same fields as JSON, plus a transport that speaks JSON-RPC framing. The service schema stays the `.proto`. Providers keep calling `magisk_modules`.

### Feature flags

- Default Android build: no `tonic`, no `jsonrpc`. Only the in-process JNI transport and the protobuf codec.
- `tonic`: optional, default off. PC/Linux gRPC over UDS.
- `jsonrpc`: optional, default off. Alternate codec and framing for the same schema. Not required for the current bridges.

### grpc-binder through JNI

grpc-binder is not linked into the Rust kernel. The Kotlin/Java proxy hosts a grpc-binder server in a bound `Service` when, and only when, the proxy cannot share the app process. Getter's `BinderViaJni` transport asks that service, through JNI, to perform the call and return response bytes. Deadlines and cancellation are the abstraction's: Rust drops the call and invokes `cancel(request_id)` on the same JNI object. The binder identity check stays on the Android side.

### In-process JNI / FFI

Registration (strawman): `api_proxy` keeps a global `JavaVM` and a global ref to a `GetterProxy` object. FFI is the same shape with a function pointer and a `void*`.

```java
interface GetterProxy {
    byte[] call(String method, byte[] request);
    void cancel(String requestId);
}
```

Threading:

- Do not call JNI from an arbitrary tokio worker without attaching. `JNIEnv` is thread-local. Attach with `JavaVM::AttachCurrentThread` for the duration of the call and detach afterwards. Never cache a `JNIEnv`.
- The JNI call blocks while the Kotlin proxy does the platform work (PackageManager, root, Play auth). Wait for it on `spawn_blocking`, not on the async runtime thread. Getter still does not perform that work.
- The Kotlin method may block. That is acceptable inside `spawn_blocking`. Do not pretend the JNI call is async unless the owner later adds a completion callback.

Cancellation and timeouts:

- Unary calls get a timeout (strawman: 30s, overridable per method). On timeout, Rust returns `DEADLINE_EXCEEDED` and calls `cancel(request_id)`.
- Dropping the Rust future does not stop a running JNI call. Kotlin checks a cancelled-request set between blocking steps. After `cancel`, it should return promptly.
- Play and root calls must not be cancelled by killing the process as the only option.

Errors from Kotlin become the `ProxyStatus` in the response, not a panic across JNI.

### gRPC over a Unix domain socket

Verified against current libraries (December 2026):

**Rust client and server.** tonic 0.14.9 documents `tonic::transport::server::UdsConnectInfo` with `peer_cred: Option<tokio::net::unix::UCred>` (uid, gid, pid from `SO_PEERCRED`). The server is `UnixListener::bind` plus `tokio_stream::wrappers::UnixListenerStream` passed to `Server::serve_with_incoming` (tonic UDS example). The client connects with `unix:///path` (`ExampleServiceClient::connect`), which tonic 0.14 supports (unix transport work landed for the 0.14.6 line; see tonic PR 2594). Abstract-namespace sockets are a Linux path whose first byte is `NUL`; tokio can connect to that `OsStr`. This is how an Android app-process getter can dial a socket that has no filesystem node.

**JVM client on Android.** `io.grpc.android.UdsChannelBuilder.forPath(path, Namespace)` (grpc-java, `android` artifact) builds an OkHttp channel whose `SocketFactory` connects an `android.net.LocalSocket`. `Namespace.ABSTRACT` and `Namespace.FILESYSTEM` both exist. The class is `@ExperimentalApi("A stopgap. Not intended to be stabilized")`. Its own comment says TLS is unsupported because Conscrypt assumes a platform TCP socket. This API is a **client**. It does not bind a server.

**JVM client on desktop.** grpc-netty resolves `unix:` / `unix:///` targets through `io.grpc.netty.UdsNameResolver` to a Netty `DomainSocketAddress`. That is also a client resolver.

**Who can host the server.** Getter is the client, so an out-of-process proxy hosts the server.

- PC/Linux: tonic, behind the optional cargo feature, default off. The helper listens on a filesystem Unix socket. Android in-process builds do not link this feature.
- Android, if a proxy ever has to be a separate process: grpc-binder, not UDS and not tonic. The Kotlin/Java side hosts the gRPC server in a bound `Service`. Getter in the app process reaches that service through JNI. grpc-java `UdsChannelBuilder` stays a client-only API and is not the Android plan.

**Peer uid.** On every accepted UDS connection the tonic server reads `UdsConnectInfo.peer_cred` and rejects the connection unless `uid` is the helper's user. Filesystem sockets are created mode `0600`. In-process JNI is the same uid by construction; the permission grant is still required. grpc-binder is limited to the binding app's identity by Android's Binder checks.

**Size.** The in-process Android path adds no gRPC jars and does not link tonic. The UDS feature is off unless a PC/Linux out-of-process proxy is built. Linking tonic is a native-code cost (tonic, prost, and tokio I/O, on the order of a megabyte, to be measured when that feature is turned on). grpc-binder is an Android dependency only if a separate-process proxy is actually built.

**Codegen.**

- Rust messages: `prost` 0.14. The in-process Android build stops there.
- Rust UDS, optional cargo feature, default off: `tonic` 0.14.9 and `tonic-prost-build` 0.14. PC/Linux out-of-process proxies only.
- Kotlin, message types for the in-process proxy: `protobuf-kotlin-lite` (or `protobuf-javalite`). No gRPC stub while the JNI method is `call(method, bytes)`.
- Kotlin grpc-binder stubs, only if an Android proxy is a separate process: `io.grpc:grpc-binder` with `grpc-protobuf-lite`. Not used by the current in-process sources.

**Versioning.** Package `getter.proxy.v1`. `Handshake` returns the schema version and the provider ids the proxy actually serves. Add fields and RPCs. Do not renumber or reuse fields. Unknown fields are ignored. A proxy that speaks a different major version fails handshake.

## Auth and secrets

- The grant store lives in the app, not in getter's `cache.db`. A grant is a provider id plus the time it was given.
- One-click grant: the UI lists every provider the selected apps need, including built-ins, and writes those grants together. There is no exemption list.
- Google Play has its own sign-in flow. The one-click permission grant does not replace that login. Both are required before a Play call succeeds. Email and the AAS token stay in app-private storage and are used only inside the app process. Getter's Play requests ask for a package name. The proxy returns version name, version code, changelog, and, if the owner allows it, download URLs. Those URLs are not the AAS token. Whether download URLs may leave the proxy is still open.
- Logs and migration reports must not contain auth maps. Legacy Room import already refuses to copy hub `auth`.

## Timeouts, cancellation, errors

Every call is unary. The in-process transport applies a timeout and then `cancel`. The gRPC transport uses the gRPC deadline; cancelling the client future cancels the RPC.

Strawman status codes: `OK`, `PERMISSION_REQUIRED`, `NOT_FOUND`, `UNAUTHENTICATED`, `UNAVAILABLE`, `DEADLINE_EXCEEDED`, `CANCELLED`, `FAILED`. `PERMISSION_REQUIRED` is what the app turns into the grant sheet. `UNAVAILABLE` means the proxy is not registered or the socket is down.

## Strawman `.proto` (owner finalizes this)

```protobuf
syntax = "proto3";

package getter.proxy.v1;

// OWNER TO FINALIZE. Names and fields are a proposal.

service GetterProxy {
  rpc Handshake(HandshakeRequest) returns (HandshakeResponse);
  rpc Call(ProxyRequest) returns (ProxyResponse);
  rpc Cancel(CancelRequest) returns (CancelResponse);
}

message HandshakeRequest {
  uint32 client_schema = 1;
}

message HandshakeResponse {
  uint32 server_schema = 1;
  repeated ProviderCapability providers = 2;
}

message ProviderCapability {
  string provider_id = 1;
  repeated string methods = 2;
}

message ProxyRequest {
  string request_id = 1;
  string provider_id = 2;
  string method = 3;
  bytes payload = 4;
}

message ProxyResponse {
  ProxyStatus status = 1;
  string message = 2;
  bytes payload = 3;
}

enum ProxyStatus {
  PROXY_STATUS_UNSPECIFIED = 0;
  OK = 1;
  PERMISSION_REQUIRED = 2;
  NOT_FOUND = 3;
  UNAUTHENTICATED = 4;
  UNAVAILABLE = 5;
  DEADLINE_EXCEEDED = 6;
  CANCELLED = 7;
  FAILED = 8;
}

message CancelRequest {
  string request_id = 1;
}

message CancelResponse {}

message InstalledAppsRequest {
  bool ignore_system = 1;
}

message InstalledAppsResponse {
  repeated InstalledApp apps = 1;
}

message InstalledApp {
  string package_name = 1;
  string label = 2;
  int64 version_code = 3;
  string version_name = 4;
}

message MagiskModulesRequest {}

message MagiskModulesResponse {
  repeated MagiskModule modules = 1;
}

message MagiskModule {
  string id = 1;
  string name = 2;
  string version = 3;
  int64 version_code = 4;
}

message LsposedStateRequest {
  string package_name = 1;
}

message LsposedStateResponse {
  bool installed = 1;
  bool enabled = 2;
}

message GooglePlayReleaseRequest {
  string package_name = 1;
}

message GooglePlayReleaseResponse {
  string version_name = 1;
  int64 version_code = 2;
  string changelog = 3;
  repeated GooglePlayArtifact artifacts = 4;
}

message GooglePlayArtifact {
  string name = 1;
  string url = 2;
}
```

## Considered and not chosen

Custom length-prefix framing as a one-off socket protocol was not chosen. JSON-RPC is not a separate stack either: if it is needed, it is a codec and transport behind the same abstraction. Out-of-process PC calls use gRPC over UDS. In-process Android calls use JNI. Both go through the abstraction, and both carry the same service schema.

## Decisions

These are settled. They are not open questions.

- Getter's Rust kernel never touches the platform. PackageManager, root, LSPosed state, and Play auth run on the host side of the bridge. Getter only consumes typed results through the abstract RPC layer.
- Android: installed apps, Magisk listing, LSPosed state, and Google Play are in-process JNI calls onto the Kotlin proxy.
- Magisk module listing is executed by that Kotlin proxy with root (libsu or the app root shell). There is no root daemon, and getter does not read `/data/adb/modules` itself.
- The RPC abstraction owns transport and codec (gRPC semantics plus protobuf), and must allow a later codec such as JSON-RPC over the same service schema. `tonic` and `jsonrpc` are optional cargo features, default off. Android in-process builds link neither.
- Google Play requires its own sign-in in addition to the one-click permission grant. The grant does not replace login.
- If an Android proxy ever needs a separate process, use grpc-binder (gRPC over Android Binder). The Kotlin/Java side hosts the server in a bound `Service`. Getter reaches it through JNI. Do not use UDS or tonic on Android.
- tonic / gRPC-over-UDS is an optional cargo feature, default off. Android in-process builds do not link it. It is for out-of-process proxies on PC/Linux.
- No bridged source has to work on a PC without a phone. If that is needed later, the PC runs UpgradeAll as well and the two instances are chained over getter's existing RPC (phone to PC). Play and PackageManager are not reimplemented on the PC.

## Still open

The `.proto` and the trait sketch stay strawmen for the owner to finalize: method names, the exact trait split, and whether Play download URLs may leave the proxy. Everything else in **Decisions** is closed.
