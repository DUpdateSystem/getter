//! `getter remote ...` CLI commands for SSH remote update checks.

use getter_operations::remote_ssh::{self, RemoteCheckRequest, RemoteError, RemoteHost, SshTarget};
use serde_json::{json, Value};
use std::path::{Path, PathBuf};

fn usage(message: impl Into<String>) -> RemoteError {
    RemoteError::new("invalid_request", message)
}

fn take_value(args: &[String], index: &mut usize, flag: &str) -> Result<String, RemoteError> {
    let value = args
        .get(*index + 1)
        .ok_or_else(|| usage(format!("{flag} requires a value")))?;
    *index += 2;
    Ok(value.clone())
}

/// Runs `remote hosts list|add|remove` and `remote ssh check`.
pub fn run_remote_command(data_dir: &Path, args: &[String]) -> Result<Value, RemoteError> {
    match args {
        [group, command] if group == "hosts" && command == "list" => {
            let hosts = remote_ssh::list_remote_hosts(data_dir)?;
            Ok(json!({ "hosts": hosts }))
        }
        [group, command, rest @ ..] if group == "hosts" && command == "remove" => {
            let id = match rest {
                [flag, id] if flag == "--id" => id.clone(),
                [id] => id.clone(),
                _ => return Err(usage("usage: remote hosts remove --id <id>")),
            };
            let removed = remote_ssh::delete_remote_host(data_dir, &id)?;
            Ok(json!({ "removed": removed }))
        }
        [group, command, rest @ ..] if group == "hosts" && command == "add" => {
            let mut host = RemoteHost {
                id: String::new(),
                label: String::new(),
                host: String::new(),
                port: None,
                user: None,
                credential_id: None,
                remote_cache_dir: None,
                remote_data_dir: None,
                shell_command: None,
            };
            let mut i = 0;
            while i < rest.len() {
                let flag = rest[i].as_str();
                match flag {
                    "--id" => host.id = take_value(rest, &mut i, flag)?,
                    "--label" => host.label = take_value(rest, &mut i, flag)?,
                    "--host" => host.host = take_value(rest, &mut i, flag)?,
                    "--user" => host.user = Some(take_value(rest, &mut i, flag)?),
                    "--credential" => host.credential_id = Some(take_value(rest, &mut i, flag)?),
                    "--shell-command" => {
                        host.shell_command =
                            Some(remote_ssh::split_command_line(&take_value(rest, &mut i, flag)?)?)
                    }
                    "--remote-cache" => host.remote_cache_dir = Some(take_value(rest, &mut i, flag)?),
                    "--remote-data-dir" => {
                        host.remote_data_dir = Some(take_value(rest, &mut i, flag)?)
                    }
                    "--port" => {
                        let raw = take_value(rest, &mut i, flag)?;
                        host.port = Some(
                            raw.parse()
                                .map_err(|_| usage(format!("invalid port: {raw}")))?,
                        );
                    }
                    other => return Err(usage(format!("unknown option: {other}"))),
                }
            }
            let saved = remote_ssh::upsert_remote_host(data_dir, host)?;
            Ok(json!({ "host": saved }))
        }
        [group, command, rest @ ..]
            if (group == "ssh" || group == "run" || group == "exec")
                && (group != "ssh"
                    || matches!(
                        command.as_str(),
                        "check" | "run" | "exec" | "deps" | "depclean" | "download" | "install" | "upgrade"
                    )) =>
        {
            // `remote run ...` / `remote exec ...`: the operation word is part of `rest`.
            let (operation, rest): (&str, &[String]) = if group == "ssh" {
                (command.as_str(), rest)
            } else {
                ("run", &args[1..])
            };
            let mut request = RemoteCheckRequest::default();
            let mut host = None;
            let mut port = None;
            let mut user = None;
            let mut shell_args: Vec<String> = Vec::new();
            let mut positional: Vec<String> = Vec::new();
            let mut i = 0;
            while i < rest.len() {
                let flag = rest[i].as_str();
                match flag {
                    "--" => {
                        request.args = rest[i + 1..].to_vec();
                        break;
                    }
                    "--host" => host = Some(take_value(rest, &mut i, flag)?),
                    "--saved" => request.saved_host_id = Some(take_value(rest, &mut i, flag)?),
                    "--user" => user = Some(take_value(rest, &mut i, flag)?),
                    "--credential" => {
                        request.credential_id = Some(take_value(rest, &mut i, flag)?)
                    }
                    "--identity" => {
                        request.identity_file = Some(PathBuf::from(take_value(rest, &mut i, flag)?))
                    }
                    "--remote-cache" => {
                        request.remote_cache_dir = Some(take_value(rest, &mut i, flag)?)
                    }
                    "--remote-data-dir" => {
                        request.remote_data_dir = Some(take_value(rest, &mut i, flag)?)
                    }
                    "--binary-dir" => {
                        request.binary_dir = Some(PathBuf::from(take_value(rest, &mut i, flag)?))
                    }
                    "--local-binary" => {
                        request.local_binary = Some(PathBuf::from(take_value(rest, &mut i, flag)?))
                    }
                    "--shell-command" => request.shell_command = Some(
                        remote_ssh::split_command_line(&take_value(rest, &mut i, flag)?)?,
                    ),
                    "--shell-arg" => {
                        shell_args.push(take_value(rest, &mut i, flag)?);
                    }
                    "--ephemeral" => {
                        request.ephemeral = true;
                        i += 1;
                    }
                    "--port" => {
                        let raw = take_value(rest, &mut i, flag)?;
                        port = Some(
                            raw.parse()
                                .map_err(|_| usage(format!("invalid port: {raw}")))?,
                        );
                    }
                    other if other.starts_with('-') => {
                        return Err(usage(format!("unknown option: {other}")))
                    }
                    other => {
                        positional.push(other.to_owned());
                        i += 1;
                    }
                }
            }
            if !shell_args.is_empty() {
                request.shell_command = Some(shell_args);
            }
            if request.args.is_empty() {
                request.args = match operation {
                    "deps" => {
                        let mut v = vec!["deps".to_owned()];
                        v.extend(positional);
                        v
                    }
                    "depclean" => {
                        let mut v = vec!["depclean".to_owned()];
                        v.extend(positional);
                        v
                    }
                    "download" | "install" | "upgrade" => {
                        let pkg = positional.first().ok_or_else(|| {
                            usage(format!("remote ssh {operation} requires a package id"))
                        })?;
                        let verb = if operation == "download" { "download" } else { "install" };
                        vec!["app".to_owned(), verb.to_owned(), pkg.clone()]
                    }
                    "check" if !positional.is_empty() => {
                        vec!["app".to_owned(), "check".to_owned(), positional[0].clone()]
                    }
                    _ => positional,
                };
            }
            if let Some(host) = host {
                request.ssh = Some(SshTarget { host, port, user });
            }
            let result = remote_ssh::run_remote_check(data_dir, request)?;
            serde_json::to_value(result).map_err(|e| RemoteError::new("remote_execution_failed", e.to_string()))
        }
        _ => Err(usage(
            "usage: remote hosts list|add|remove | remote ssh check|run|deps|depclean|download|install|upgrade [--host <host>|--saved <id>] [--port <port>] [--user <user>] [--credential <id>] [--identity <file>] [--remote-cache <path>] [--remote-data-dir <path>] [--binary-dir <dir>] [--ephemeral] [--shell-command <cmd>] [--shell-arg <arg>]... [-- <getter args>...]",
        )),
    }
}
