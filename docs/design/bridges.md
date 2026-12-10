# Proxy components for bridged sources

Status: design only. Nothing in this document is implemented.

The service definition below is a **strawman for the owner to finalize**. Field names, RPC names, and error codes are proposals. Do not treat them as a frozen API.

Getter stays the client. A proxy component is the thing that can touch platform APIs or an implementation written in another language. One `.proto` is the schema for every bridged call. Two transports carry those same bytes:

1. **In-process JNI or FFI**, when getter and the proxy share a process. This is the default. It is faster and it does not pull a gRPC stack into the APK.
2. **gRPC over a Unix domain socket**, only when they do not share a process: a separate Android process, a PC helper, or a runtime that cannot be loaded into getter's process.

A proxy-backed provider inside `getter-providers` calls a `ProxyClient` trait. It does not know which transport sits underneath.

## What is bridged

| Source | Legacy hub UUID | Why it cannot be a pure getter HTTP client | Android transport | PC transport |
| --- | --- | --- | --- | --- |
| Installed-app inventory | none (PackageManager, not a hub) | Needs `PackageManager` and the package-visibility grant | In-process JNI | Unsupported on a PC. Only if a paired phone proxy is connected, then gRPC over UDS to that phone helper |
| Magisk / Zygisk module list | none (local inventory). The 8 UpgradeAll-rules module apps update through the GitHub hub `fd9b2602-62c5-4d55-bd1e-0d6537714ca0`, which getter already implements | Listing installed modules reads `/data/adb/modules/*/module.prop` and needs root | In-process JNI when the app process itself has root (libsu). gRPC over UDS only if root lives in a separate daemon | Unsupported locally |
| LSPosed / Xposed *module state* (enabled, scope). The public module *catalog* is a network provider, not this row | catalog hub `401e6259-2eab-46f0-8e8a-d2bfafedf5bf` is not this bridge | Manager state is a device API, not `modules.json` | In-process JNI when the app can read the manager. gRPC over UDS if the manager is another app | Unsupported |
| Google Play | `65c2f60c-7d08-48b8-b4ba-ac6ee924f6fa` | Releases and downloads need an email plus an AAS token and a device identity (`AuthHelper` / device check-in in the legacy Kotlin hub). A public store HEAD is not enough to download | In-process JNI. The token must not cross a socket | gRPC over UDS to a local helper that already holds the token. Getter receives version metadata and download URLs, not the token |

No source, including ones that ship with the app, is exempt from a permission grant. The app offers a one-click grant for every provider the user is about to use. The proxy answers `PERMISSION_REQUIRED` until that grant exists for the provider id.

## Process model

**Android, normal case (recommended for every row above).** The Flutter/Kotlin app and getter's Rust (`api_proxy` / JNI) are the same process. At startup the app registers a proxy object with `api_proxy` before any provider call. Getter invokes it in-process. Nobody listens on a socket.

**Android, separate `:proxy` process.** The app starts that process and waits until it is listening. Getter, still in the app process, dials it. Use this only when the platform code cannot run in the app process.

**PC.** If the proxy is a native library loaded into getter, use FFI and the same byte API as JNI. If it is another process or a JVM, use gRPC over a filesystem Unix socket. Getter may spawn the helper, or the user may start it. The socket path arrives in `GETTER_PROXY_SOCKET` (strawman).

The app starts first. The proxy does not start getter. A proxy that is not registered, or that does not advertise the provider, is an error, not a silent skip.

## One schema, two transports

The `.proto` is the only message contract. Both transports move the same protobuf bytes.

In-process does **not** speak gRPC. Rust encodes with prost and calls the registered object. gRPC is only the out-of-process framing.

```text
getter-providers
    -> ProxyClient::call(method, request_bytes) -> response_bytes
         |-- InProcessTransport   JNI (Android) or FFI (PC), same process
         |-- UdsGrpcTransport     tonic client, unix socket, other process
```

`getter-providers` depends on the trait, not on tonic and not on JNI.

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
- Platform calls block (PackageManager, root, Play auth). Run them on `spawn_blocking`, not on the async runtime thread.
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

**Who can host the server.** Getter is the client, so the proxy hosts the server.

- Desktop Linux: a tonic server in the helper, or a grpc-java Netty server using a Unix `ServerDomainSocketChannel`. Both are real gRPC over a filesystem socket. Prefer tonic if the helper is Rust, grpc-java if the helper is already a JVM.
- Android: grpc-java does not ship a `LocalServerSocket` server. A Kotlin-only proxy cannot `UdsChannelBuilder` its way into being the server. The workable layout is: the `:proxy` process links a small tonic server (Rust) bound to an abstract-namespace socket, and the Kotlin platform code in that same process registers an in-process callback with that server. The app-process getter dials the abstract socket with tonic. grpc-binder (`io.grpc:grpc-binder`) is the Android-supported alternative for out-of-process IPC and speaks gRPC over Binder, not UDS. It is a fallback if a Rust server in the proxy process is rejected, not the primary design.

**Peer uid.** On every accepted UDS connection the server reads `UdsConnectInfo.peer_cred` (Rust) or `LocalSocket.getPeerCredentials()` (if a JVM server is used) and rejects the connection unless `uid` is the app uid. Filesystem sockets are also created mode `0600`. Abstract-namespace sockets are not listed in the filesystem, but the name can be guessed, so the uid check is mandatory there too. In-process JNI is the same uid by construction; still require the permission grant.

**Size.** The in-process path adds no gRPC jars and no tonic. Linking tonic into the Android `.so` only for the UDS client is a real cost (tonic, prost, tokio I/O: on the order of a megabyte of native code, to be measured when it is actually linked). Do not link it until a source is configured for out-of-process. grpc-okhttp plus grpc-protobuf-lite on a Kotlin client is roughly a megabyte of dex and is unnecessary while getter is the Rust client.

**Codegen.**

- Rust: `prost` 0.14 and `tonic` 0.14.9, generated by `tonic-prost-build` 0.14 from `build.rs`.
- Kotlin, message types only, for an in-process proxy: `protobuf-kotlin-lite` (or `protobuf-javalite`). No gRPC stub required if the JNI method is `call(method, bytes)`.
- Kotlin gRPC stubs, only if a JVM process is the UDS client or server: `io.grpc:grpc-kotlin-stub` and `io.grpc:grpc-protobuf-lite`, plus `grpc-okhttp` on Android or `grpc-netty` on desktop.

**Versioning.** Package `getter.proxy.v1`. `Handshake` returns the schema version and the provider ids the proxy actually serves. Add fields and RPCs. Do not renumber or reuse fields. Unknown fields are ignored. A proxy that speaks a different major version fails handshake.

## Auth and secrets

- The grant store lives in the app, not in getter's `cache.db`. A grant is a provider id plus the time it was given.
- One-click grant: the UI lists every provider the selected apps need, including built-ins, and writes those grants together. There is no exemption list.
- Google Play email and AAS token stay in app-private storage. Getter's Play requests ask for a package name. The proxy uses the token and returns version name, version code, changelog, and download URLs. Download URLs may be short-lived; they are not the AAS token.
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

Custom length-prefix framing, and getter's existing JSON-RPC messages over a Unix socket, were considered as the out-of-process transport. They are not the design. Out-of-process calls are gRPC over UDS so the schema, deadlines, and cancellation are the normal gRPC ones. In-process calls skip gRPC entirely and pass the same protobuf bytes through JNI or FFI.

## Open questions for the owner

1. Finalize the `.proto` above: names, which methods exist, and whether Play download URLs are allowed to leave the proxy.
2. Android out-of-process server: a tonic server inside the `:proxy` process (recommended here), a hand-written `LocalServerSocket` adapter into grpc-java, or grpc-binder instead of UDS?
3. Should the Android `.so` link tonic only behind a cargo feature, so the normal in-process build stays smaller?
4. Is the one-click grant stored per provider id, and is it enough for Play, or does Play also need a separate "sign in" step that the grant cannot replace?
5. Magisk: is in-process root (libsu in the app) acceptable, or must module listing always go to a root daemon over UDS?
6. PC: is there any bridged source that must work without a phone, or are PackageManager, Magisk, LSPosed, and Play all device-only?
