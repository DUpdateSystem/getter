use std::collections::BTreeMap;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

pub(super) struct Executor {
    container: Option<Container>,
}

struct Container {
    runtime: String,
    id: String,
    attached: Option<Child>,
    marker: Option<PathBuf>,
}

const INIT: &str = "/getter-init.sh";
const LEASE: &str = "GETTER_BUILD_LEASE";

/// Held by the daemon, outside the worker's process tree. An interrupted
/// `create` may have registered a container without ever attaching stdin.
pub struct ContainerLease(tempfile::TempDir);

impl ContainerLease {
    pub fn attach(command: &mut Command) -> std::io::Result<Self> {
        let dir = super::private_dir("getter-build-").tempdir()?;
        command.env(LEASE, dir.path());
        Ok(Self(dir))
    }

    pub fn cleanup(&self) -> Result<(), String> {
        for runtime in ["podman", "docker"] {
            let path = self.0.path();
            if path.join(runtime).exists() {
                let mut rm = local_runtime(runtime)?;
                rm.args(["rm", "-f", "-v"]).arg(path.file_name().unwrap());
                bounded(&mut rm)?;
            }
        }
        Ok(())
    }
}

/// Only for short runtime management operations with a small stdout response.
fn bounded(cmd: &mut Command) -> Result<String, String> {
    use std::io::Seek;
    let mut capture = tempfile::tempfile().map_err(|e| e.to_string())?;
    let stdout = capture.try_clone().map_err(|e| e.to_string())?;
    let mut child = cmd
        .stdin(Stdio::null())
        .stdout(stdout)
        .stderr(Stdio::inherit())
        .spawn()
        .map_err(|e| e.to_string())?;
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        match child.try_wait() {
            Ok(Some(status)) if status.success() => {
                let mut output = String::new();
                capture.rewind().map_err(|e| e.to_string())?;
                capture
                    .take(256)
                    .read_to_string(&mut output)
                    .map_err(|e| e.to_string())?;
                return Ok(output);
            }
            Ok(Some(status)) => return Err(format!("container command failed: {status}")),
            Ok(None) if Instant::now() < deadline => std::thread::sleep(Duration::from_millis(20)),
            _ => {
                let _ = child.kill();
                let _ = child.wait();
                return Err("container management command timed out".into());
            }
        }
    }
}

fn local_runtime(runtime: &str) -> Result<Command, String> {
    if !cfg!(unix) {
        return Err("local container builds require Unix".into());
    }
    let mut cmd = Command::new(runtime);
    match runtime {
        "podman" => {
            cmd.arg("--remote=false");
        }
        "docker" => {
            if std::env::var_os("DOCKER_CONTEXT").is_some_and(|v| !v.is_empty() && v != "default") {
                return Err("container builds do not support Docker contexts".into());
            }
            let host = match std::env::var("DOCKER_HOST") {
                Err(std::env::VarError::NotPresent) => "unix:///var/run/docker.sock".into(),
                Ok(host) if host.starts_with("unix:///") => host,
                _ => return Err("Docker requires a local Unix socket".into()),
            };
            cmd.arg(format!("--host={host}"));
        }
        _ => return Err("expected podman or docker for container builds".into()),
    }
    for key in [
        "CONTAINER_HOST",
        "CONTAINER_CONNECTION",
        "CONTAINER_SSHKEY",
        "DOCKER_HOST",
        "DOCKER_CONTEXT",
        "DOCKER_TLS",
        "DOCKER_TLS_VERIFY",
        "DOCKER_CERT_PATH",
    ] {
        cmd.env_remove(key);
    }
    Ok(cmd)
}

fn valid_id(id: &str) -> bool {
    id.len() == 64 && id.bytes().all(|b| b.is_ascii_hexdigit())
}

fn valid_image_id(id: &str) -> bool {
    valid_id(id.strip_prefix("sha256:").unwrap_or(id))
}

pub(super) fn image_id(runtime: &str, image: &str) -> Result<String, String> {
    if !image.starts_with(|c: char| c.is_ascii_alphanumeric())
        || !image
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._-/:@".contains(&b))
        || image.contains(":/")
    {
        return Err("invalid container image".into());
    }
    let output = bounded(
        local_runtime(runtime)?.args(["image", "inspect", "--format", "{{.Id}}", "--", image]),
    )?;
    let id = output.trim();
    if !valid_image_id(id) {
        return Err(format!("{runtime} could not resolve a local image ID"));
    }
    Ok(id.into())
}

impl Executor {
    pub(super) fn start(
        work: &Path,
        runtime: Option<&str>,
        image: Option<&str>,
        init: Option<&Path>,
    ) -> Result<Self, String> {
        let runtime = match runtime {
            None if image.is_none() && init.is_none() => return Ok(Self { container: None }),
            Some(runtime @ ("podman" | "docker")) => runtime,
            _ => return Err("expected podman or docker for container builds".into()),
        };
        let image = image
            .filter(|s| valid_image_id(s))
            .ok_or("expected immutable local image ID")?;
        let work = mount_path(work)?;
        let mut create = local_runtime(runtime)?;
        create
            .args(["create", "--pull=never", "--rm", "-i"])
            .arg("-v")
            .arg(format!("{work}:{work}:rw,Z"));
        if let Some(path) = init {
            if !path.symlink_metadata().is_ok_and(|m| m.is_file()) {
                return Err("container init must be a regular file".into());
            }
            create
                .arg("-v")
                .arg(format!("{}:{INIT}:ro,Z", mount_path(path)?));
        }
        // Both clients can inject proxy credentials even without explicit --env flags.
        if runtime == "podman" {
            create.arg("--http-proxy=false");
        } else {
            for key in [
                "HTTP_PROXY",
                "HTTPS_PROXY",
                "FTP_PROXY",
                "NO_PROXY",
                "ALL_PROXY",
            ] {
                create.arg("-e").arg(format!("{key}="));
                create
                    .arg("-e")
                    .arg(format!("{}=", key.to_ascii_lowercase()));
            }
        }
        let marker = if let Some(dir) = std::env::var_os(LEASE) {
            let dir = PathBuf::from(dir);
            let name = dir
                .file_name()
                .and_then(|n| n.to_str())
                .filter(|name| name.starts_with("getter-build-"))
                .ok_or("invalid lease")?;
            let path = dir.join(runtime);
            std::fs::File::create_new(&path).map_err(|e| e.to_string())?;
            create.args(["--name", name]);
            Some(path)
        } else {
            None
        };
        let output = create
            .args([
                "-w",
                work,
                "--entrypoint",
                "/bin/sh",
                "--",
                image,
                "-c",
                "echo ready; read -r line; exit 0",
            ])
            .stderr(Stdio::inherit())
            .output()
            .map_err(|e| format!("{runtime} create: {e}"))?;
        let id = String::from_utf8_lossy(&output.stdout);
        let id = id.trim();
        if !output.status.success() || !valid_id(id) {
            return Err(format!(
                "{runtime} create failed to return a container ID ({})",
                output.status
            ));
        }
        // Own the ID before starting: failed starts and failed init need cleanup too.
        let mut executor = Self {
            container: Some(Container {
                runtime: runtime.into(),
                id: id.into(),
                attached: None,
                marker,
            }),
        };
        // The shell exits on EOF if the worker dies without running Drop.
        let mut attached = local_runtime(runtime)?
            .args(["start", "-a", "-i", id])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .map_err(|e| format!("{runtime} start: {e}"))?;
        let mut stdout = attached.stdout.take().expect("piped container stdout");
        executor.container.as_mut().unwrap().attached = Some(attached);
        let mut ready = [0; 6];
        stdout
            .read_exact(&mut ready)
            .map_err(|e| format!("{runtime} start: {e}"))?;
        if &ready != b"ready\n" {
            return Err("unexpected container startup response".into());
        }
        Ok(executor)
    }

    pub(super) fn initialize(&self, work: &Path) -> Result<(), String> {
        let code = self.run(work, &["/bin/sh".into(), INIT.into()], &BTreeMap::new())?;
        if code != 0 {
            return Err(format!("container init exited with status {code}"));
        }
        Ok(())
    }

    pub(super) fn run(
        &self,
        cwd: &Path,
        argv: &[String],
        env: &BTreeMap<String, String>,
    ) -> Result<i32, String> {
        let (program, args) = argv.split_first().ok_or("empty build command")?;
        if env.keys().any(|key| key.is_empty() || key.contains('=')) {
            return Err("invalid build environment key".into());
        }
        let mut cmd = if let Some(container) = &self.container {
            let mut cmd = local_runtime(&container.runtime)?;
            cmd.args(["exec", "-w"]).arg(cwd);
            for (key, value) in env {
                cmd.arg("-e").arg(format!("{key}={value}"));
            }
            cmd.args(["--", &container.id, program]);
            cmd
        } else {
            let mut cmd = Command::new(program);
            cmd.current_dir(cwd).envs(env);
            cmd
        };
        status(cmd.args(args))
    }

    pub(super) fn finish(mut self) -> Result<(), String> {
        self.cleanup()
    }

    fn cleanup(&mut self) -> Result<(), String> {
        if let Some(mut container) = self.container.take() {
            let mut rm = local_runtime(&container.runtime)?;
            rm.args(["rm", "-f", "-v"]);
            if container.runtime == "podman" {
                rm.args(["--time", "0"]);
            }
            let removed = checked(rm.arg(&container.id), "container removal");
            if let Some(mut attached) = container.attached.take() {
                attached
                    .wait()
                    .map_err(|e| format!("container wait: {e}"))?;
            }
            removed?;
            if let Some(marker) = container.marker {
                std::fs::remove_file(marker).map_err(|e| e.to_string())?;
            }
        }
        Ok(())
    }
}

impl Drop for Executor {
    fn drop(&mut self) {
        if let Err(error) = self.cleanup() {
            eprintln!("{error}");
        }
    }
}

fn mount_path(path: &Path) -> Result<&str, String> {
    path.to_str()
        .filter(|s| path.is_absolute() && !s.contains(':'))
        .ok_or_else(|| "invalid container bind path".into())
}

fn status(cmd: &mut Command) -> Result<i32, String> {
    cmd.stdin(Stdio::null())
        .stdout(std::io::stderr())
        .status()
        .map(|status| status.code().unwrap_or(-1))
        .map_err(|e| format!("failed to run {:?}: {e}", cmd.get_program()))
}

fn checked(cmd: &mut Command, stage: &str) -> Result<(), String> {
    match status(cmd)? {
        0 => Ok(()),
        code => Err(format!("{stage} exited with status {code}")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(unix)]
    #[test]
    fn lease_directory_is_owner_only() {
        use std::os::unix::fs::PermissionsExt;
        let lease = ContainerLease::attach(&mut Command::new("unused")).unwrap();
        assert_eq!(
            lease.0.path().metadata().unwrap().permissions().mode() & 0o777,
            0o700
        );
    }

    #[test]
    fn invalid_container_options_never_select_native() {
        let work = Path::new("/tmp");
        for (runtime, image) in [
            (None, Some("alpine")),
            (Some("sh"), Some("alpine")),
            (Some("docker"), None),
            (Some("podman"), Some("--privileged")),
            (Some("docker"), Some(" ")),
        ] {
            assert!(Executor::start(work, runtime, image, None).is_err());
        }
        assert!(mount_path(Path::new("/tmp/a:/host")).is_err());
    }

    #[test]
    fn only_immutable_local_ids_can_start_containers() {
        let id = "ab".repeat(32);
        assert!(valid_image_id(&id));
        assert!(valid_image_id(&format!("sha256:{id}")));
        for invalid in ["alpine", "sha256:abc", "--privileged", &"z".repeat(64)] {
            assert!(!valid_image_id(invalid));
        }
        for invalid in ["--help", "docker-archive:/tmp/example", "a b", ""] {
            assert!(image_id("podman", invalid).is_err());
        }
        assert!(Executor::start(Path::new("/tmp"), Some("podman"), Some("alpine"), None).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn podman_is_pinned_local() {
        let cmd = local_runtime("podman").unwrap();
        assert_eq!(cmd.get_args().next().unwrap(), "--remote=false");
        for key in ["CONTAINER_HOST", "CONTAINER_CONNECTION", "DOCKER_HOST"] {
            assert!(cmd.get_envs().any(|(k, v)| k == key && v.is_none()));
        }
    }

    #[cfg(unix)]
    #[test]
    #[ignore = "requires rootless Podman and a local docker.io/library/alpine:3.21 image"]
    fn supervisor_removes_an_interrupted_create_before_worker_attach() {
        let mut worker = Command::new("unused");
        let lease = ContainerLease::attach(&mut worker).unwrap();
        let name = lease.0.path().file_name().unwrap();
        std::fs::File::create_new(lease.0.path().join("podman")).unwrap();
        bounded(
            local_runtime("podman")
                .unwrap()
                .args(["create", "--pull=never", "--name"])
                .arg(name)
                .args(["docker.io/library/alpine:3.21", "true"]),
        )
        .unwrap();
        lease.cleanup().unwrap();
        assert_eq!(
            local_runtime("podman")
                .unwrap()
                .args(["container", "exists"])
                .arg(name)
                .status()
                .unwrap()
                .code(),
            Some(1)
        );
    }

    #[cfg(unix)]
    #[test]
    #[ignore = "requires rootless Podman and a local docker.io/library/alpine:3.21 image"]
    fn alpine_init_persists_until_finish() {
        use std::fs;
        let root = tempfile::tempdir().unwrap();
        let root = root.path().canonicalize().unwrap();
        let image = image_id("podman", "docker.io/library/alpine:3.21").unwrap();
        let work = root.join("work");
        let init = root.join("init.sh");
        fs::create_dir(&work).unwrap();
        fs::write(&init, "echo once >> /count\n").unwrap();
        let executor = Executor::start(&work, Some("podman"), Some(&image), Some(&init)).unwrap();
        executor.initialize(&work).unwrap();
        let argv = [
            "/bin/sh",
            "-ec",
            "test \"$(cat /count)\" = once; pwd > result",
        ]
        .map(String::from);
        for _ in 0..2 {
            assert_eq!(executor.run(&work, &argv, &BTreeMap::new()).unwrap(), 0);
        }
        executor.finish().unwrap();
        assert_eq!(
            fs::read_to_string(work.join("result")).unwrap().trim_end(),
            work.to_str().unwrap()
        );
    }

    #[cfg(unix)]
    #[test]
    fn native_runs_literal_arguments_with_build_environment() {
        let root = Path::new("/");
        let executor = Executor::start(root, None, None, None).unwrap();
        let args = [
            "/bin/sh",
            "-c",
            "[ \"$PWD\" = / ] && [ \"$1\" = \"$VALUE\" ] && exit 23",
            "sh",
            "$HOME x",
        ]
        .map(String::from);
        let env = BTreeMap::from([("VALUE".into(), "$HOME x".into())]);
        assert_eq!(executor.run(root, &args, &env).unwrap(), 23);
        assert!(executor.run(root, &[], &env).is_err());
        executor.finish().unwrap();
    }
}
