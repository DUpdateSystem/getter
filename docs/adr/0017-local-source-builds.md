# ADR-0017: Explicit local source builds

## Decision

Building produces artifacts. It does not install them. Discovery, normal downloads and binary installation never execute build phases. A normal version script returns a JSON-like `build` declaration. The referenced Lua file under `files/` returns functions in a separate VM. This avoids interpreting `build.lua` as another version script. Only a confirmed build supplies command execution to those functions.

The user selects the build environment on the executing node, not on the destination device. `ctx.build.os` and `.arch` describe the Getter binary running there. `ctx.host.os` and `.arch` describe the requested output platform, defaulting to the builder. Values follow Rust OS and architecture names on the builder; an explicit host uses the two supplied strings. Selecting a host **does not** configure a cross compiler, VM or emulator.

## Try a build

This worker currently requires Unix task control. Linux and macOS release bundles include the procward binary and license; Windows builds do not expose the action. Use `getter-cli` and `procward` 0.6.1 (sibling executable preferred, otherwise on PATH). Native commands run as the current user. Treat the repository, source, dependencies, overrides and runner as executable code. Procward manages process lifetime; it does not isolate the filesystem or network. Do not use an untrusted native recipe.

For a registered `local` repository, create `generic/hello/metadata.jsonc` with `{"type":"generic","generic":{"id":"hello"}}`. Put `hello.c` in `generic/hello/files/src/`. In `generic/hello/1.lua`:

```lua
#!/bin/upa-lua v1
local env = { BUILD_EXECUTOR = 'native' }
if ctx.build.os == 'freebsd' and ctx.host.os == 'linux' then
    env.BUILD_RUNNER = 'files/linux-vm'
end
return package_version {
    build = {
        source = { directory = 'src' },
        script = 'build.lua',
        environment = env,
    },
}
```

In `generic/hello/files/build.lua`:

```lua
return {
    src_compile = function(ctx)
        ctx.log('Building ' .. ctx.package_id .. ' ' .. ctx.version)
        ctx.run('cc', 'hello.c', '-o', ctx.D .. '/hello')
    end,
    src_install = function(ctx)
        ctx.artifact { id = 'hello', path = ctx.D .. '/hello' }
    end,
}
```

```sh
getter-cli --data-dir "$dir" app build generic/hello --pretend
getter-cli --data-dir "$dir" app build generic/hello --confirm
```

Omitting `--confirm` previews the plan without running build commands or downloading source. `--host linux-x86_64` selects a different host. The result contains `artifacts` with name, absolute path, actual SHA-256 and `built` status. Getter copies outputs from the temporary workspace to a new `var/cache/builds/result-*` directory. A local digest identifies the file; it is not upstream signature verification.

For an archive use `source = { name = 'hello.tar.gz', url = 'https://example.org/hello.tar.gz', subdir = 'hello-1' }`. Put its SHA-256 and filename in the package Manifest. Getter uses the existing artifact downloader and verifies even a cached file before extraction. `subdir` is optional. ZIP, tar and gzip tar inputs accept regular files and directories, not links or special files. Limits are 100,000 paths and 1 GiB expanded, including tar metadata and padding.

The first implementation requires one unambiguous version script. `9999.lua` is a live resolver, not an upstream version number. Only a single already resolved, concrete `updates` version can be used for a live build. The preview does not refresh online providers. No policy for choosing a release versus HEAD, mixing scripts or using USE flags is implied.

## Environment and phases

Recipe defaults in `build.environment` yield to the [existing Lua config stack](../design/config.md), including process overrides. These are advanced scalar settings, not new simple-form controls. Example `etc/portage/package.env`:

```text
generic/hello compiler
```

`etc/portage/env/compiler.lua`:

```lua
if ctx.build.os == 'macos' and ctx.host.os == 'linux' then
    BUILD_EXECUTOR = 'native'
    BUILD_RUNNER = 'scripts/linux-vm'
else
    BUILD_EXECUTOR = 'container'
    CONTAINER_RUNTIME = 'podman'
    CONTAINER_IMAGE = 'localhost/hello-builder:1'
    CONTAINER_INIT = 'scripts/init.sh'
end
```

- `BUILD_RUNNER` is a native executable wrapper. Getter passes the program and each argument separately, with the source directory as cwd. The wrapper must expose the workspace at the same paths and propagate exit status. An empty string clears a recommended runner.
- `CONTAINER_RUNTIME` accepts Podman (default) or Docker. The preview inspects the local image, records its immutable ID and never pulls a tag. The worker verifies that ID again and runs with `--pull=never`. Podman uses local mode; Docker requires a local Unix socket. Use an existing image with `/bin/sh`. A user-specified `CONTAINER_IMAGE` replaces any recommended `CONTAINER_FILE`; building images from Containerfiles is not automatic. `CONTAINER_INIT` runs once via `/bin/sh` in the same container before `pkg_setup`. `""` disables it. Filesystem changes persist for that job; shell exports do not. Native mode ignores container options. No fallback from container to native.
- Package-supplied scripts are relative to `files/`; user-supplied paths are relative to `etc/portage/`. Set `MAKEOPTS` to provide `ctx.jobs`. `BUILD_NODE` is local-only; selecting a remote node is an error. Pairing is not a build grant.
- After source staging, the worker calls optional `env_init`, `pkg_setup`, `src_unpack`, `src_prepare`, `src_configure`, `src_compile`, `src_test`, `src_install` functions in order. `src_unpack` can prepare additional inputs after automatic extraction. Commands run in `ctx.S` (`ctx.B` defaults to `S`). `ctx.WORKDIR`, `ctx.D`, `ctx.T`, `ctx.FILESDIR` are workspace paths. `ctx.setenv(key, value)` changes subsequent command environments. `ctx.run(program, ...)` uses literal argv and raises on failure. `ctx.die(message)` aborts. Register at least one unique output with `ctx.artifact`; relative paths resolve against `S`.
- Late `bashrc.lua` and per-package hooks may define `pre_env_init`, `post_env_init`, `pre_build_src_compile`, `post_build_src_compile`, and corresponding `pre_build_`/`post_build_` wrappers for the other package/source phases. The build namespace keeps legacy definition hooks from running on upstream files.
- `build.patches` lists repository patches relative to `files/`, applied before the recipe's `src_prepare`. `ctx.apply_patch(name)` applies another package-local patch. Getter then applies user patches before the post hook. Existing `etc/portage/patches/<id>/*.patch` modify the definition copy. Only `.../<id>/source/` and `.../<id>-<version>/source/` modify upstream source. Merge `.patch`/`.diff` by basename, version-specific wins, empty files mask, then apply strict `-p1` diffs in byte order. A mismatch aborts before compilation.

`app install <id> --source --confirm` additionally requires a tracked package, its independent install grant and a structured `build.install = installer.command { ... }`. Use `installer.artifact('hello')` to reference the output. Only the existing command installer runs. APK signing, Android handoff of locally built APKs and peer transfer are not part of this local operation.

## Offline target review (Rust host only)

On Linux with `lua`, `local_settings::grants::delivery::apk::review` binds an **existing** `needs_confirmation` delivery to an APK byte stream supplied by a trusted local host. This is a Rust handoff API, not a new wire method. It neither creates an admission nor accepts a sender's task ID, path, confirmation or signature verdict. The target resolves the enabled package and Android identity from its local configuration. It stages up to 1 GiB in a private directory and checks the digest in the authenticated request. The target does not need a download URL or a fabricated upstream Manifest for a locally built APK. An `install` or `upgrade` request needs a matching scope, package ID, concrete target version, SHA-256, and no extra options. A control grant is not an install grant.

The caller supplies an independent platform inspector for the staged APK. The inspector must verify the APK signature and target signer policy, including update continuity, and report the actual Android package name, version and SHA-256 from the same stable snapshot. Absence of those facts is a refusal. The review may show the request ID, origin, target package, version and digest. Confirmation repeats the checks against the target-owned file, local package identity and refreshed permissions. A single immediate transaction checks the current unexpired admission, its original reviewed receiving generation and its exact payload before moving the request from `needs_confirmation` to `running`. A local rejection records `failed` with `user.rejected`. Late delivery callbacks cannot reopen a decided review. The handoff is not installation success. The host must retain `ApprovedApk` until it has consumed the file. Dropping an unconfirmed review or the approved handle cleans up its private copy. An installer must still verify what it consumes and report the platform outcome separately.

The Android peer bridge, byte transport, signer/identity adapter and execution callbacks are not connected by this API. No peer gains access to build or install commands. Existing download confirmation and Manifest requirements still apply.

## Desktop bridge

Only local IPC exposes `build.preview {package_id, host?}` and `build.start {package_id, host?, fingerprint}`. A preview returns the executing and output platforms, version, settings, ordered patches and a fingerprint of the plan and inputs. `start` acknowledges admission (`accepted: true`), not success. The worker reconstructs the preview and rejects a changed fingerprint before running commands. The daemon admits one build at a time. It holds a private procward task-control channel, validates startup, result, cleanup scope and EOF, and requests cancellation on daemon shutdown. macOS process cleanup is best effort. The container's primary exits when the attached worker input closes. It relays bounded, redacted output and the terminal outcome to `runtime.logs` with `target=getter::build` and `fields.package_id`. The optional `package_id` query filter is exact and applied before pagination. This is a bounded in-memory history, not a durable build queue. Closing a page does not cancel the job.
