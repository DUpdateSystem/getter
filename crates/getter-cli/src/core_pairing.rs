//! Interactive add keeps one client connection open. The daemon never reads the terminal.
use super::{
    command_output, local_setting_error, parse_args, read_decision, run_with_command_sink,
    success_envelope, CliCommand, CliError, CliInvocation, CliOutput, LocalSetting, PromptOutput,
};
use getter_operations::local_settings::pairing::{Decision, Failure, Prompt, Target};
use getter_rpc::local_ipc;
use serde_json::{json, Value};
use std::{io::Write, time::Duration};
use tokio::{
    io::{AsyncBufRead, AsyncRead, AsyncReadExt, AsyncWrite},
    runtime::Runtime,
    time::{timeout_at, Instant},
};

/// Use an already running core for interactive add. Invoke outside Tokio with cancellable input.
/// Never retry a pairing locally after an ambiguous reply. Other commands use normal dispatch.
pub fn run_with_core_input<I, S>(
    args: I,
    sink: &mut dyn Write,
    input: &mut (dyn AsyncBufRead + Unpin),
    runtime: &Runtime,
) -> CliOutput
where
    I: IntoIterator<Item = S>,
    S: Into<String>,
{
    let args: Vec<String> = args.into_iter().map(Into::into).collect();
    try_add(&args, sink, input, runtime).unwrap_or_else(|| run_with_command_sink(args, sink))
}

pub(super) fn try_add(
    args: &[String],
    sink: &mut (impl PromptOutput + ?Sized),
    input: &mut (dyn AsyncBufRead + Unpin),
    runtime: &Runtime,
) -> Option<CliOutput> {
    let Ok(CliInvocation {
        data_dir,
        command:
            CliCommand::LocalSetting(LocalSetting::PeerSave {
                key: None,
                name,
                address,
                permissions,
                force: false,
            }),
    }) = parse_args(args.iter().cloned())
    else {
        return None;
    };
    let result = runtime.block_on(async {
        let target =
            Target::new(name, &address, permissions.clone()).map_err(local_setting_error)?;
        let add = json!({"action":"peer_save", "name":target.name,
            "address":target.address, "permissions":permissions});
        let start = Instant::now();
        let (mut ipc, reply) = timeout_at(start + Duration::from_secs(60), async {
            let mut ipc = local_ipc::connect(&data_dir)
                .await
                .map_err(|e| CliError::Runtime(format!("getter daemon unavailable: {e}")))?;
            let reply = request(&mut ipc, 1, add).await?;
            Ok::<_, CliError>((ipc, reply))
        })
        .await
        .map_err(|_| unconfirmed())??;
        if reply == json!({"paired":true}) {
            return Ok(reply);
        }
        let (prompt, deadline) = review(reply, &target.address, start)?;
        let answer = tokio::select! {
            biased;
            // This IPC session has no outstanding request while the operator checks the keys.
            _ = ipc.read_u8() => return Err(unconfirmed()),
            answer = read_decision(prompt, deadline, input, sink) => answer.map_err(|_| unconfirmed())?,
        };
        submit(&mut ipc, answer, deadline).await
    });
    Some(command_output(
        result
            .map(|data| success_envelope("peer add", data))
            .map_err(|error| ("peer add".into(), error)),
    ))
}

async fn submit(
    ipc: &mut (impl AsyncRead + AsyncWrite + Unpin),
    answer: Decision,
    deadline: Instant,
) -> Result<Value, CliError> {
    let mut decide = json!({"action":"peer_decide", "pairing_id":answer.pairing_id});
    if let Some(key) = &answer.peer_fingerprint {
        decide["peer_fingerprint"] = json!(key);
        decide["permissions"] = json!(answer.permissions);
    }
    if Instant::now() >= deadline {
        return Err(unconfirmed());
    }
    // The core checks admission time. An accepted write may finish after input expires.
    let result = tokio::time::timeout(Duration::from_secs(60), request(ipc, 2, decide))
        .await
        .map_err(|_| unconfirmed())??;
    if answer.peer_fingerprint.is_none() || result != json!({"paired":true}) {
        return Err(unconfirmed());
    }
    Ok(result)
}

fn review(mut reply: Value, address: &str, start: Instant) -> Result<(Prompt, Instant), CliError> {
    let value = reply
        .get_mut("pairing")
        .filter(|v| v.is_object())
        .ok_or_else(unconfirmed)?
        .take();
    let prompt: Prompt = serde_json::from_value(value).map_err(|_| unconfirmed())?;
    if prompt.address != address || reply.get("paired").is_some() {
        return Err(unconfirmed());
    }
    // Charge the IPC round trip to the budget rather than extending the core's deadline.
    let remaining = reply["remaining_ms"].as_u64().ok_or_else(unconfirmed)?;
    let deadline = start + Duration::from_millis(remaining.min(60_000));
    Ok((prompt, deadline))
}

fn unconfirmed() -> CliError {
    local_setting_error(Failure::Unconfirmed.into())
}

async fn request(
    ipc: &mut (impl AsyncRead + AsyncWrite + Unpin),
    id: u8,
    params: Value,
) -> Result<Value, CliError> {
    let settings = json!({"jsonrpc":"2.0", "id":id, "method":"local.settings", "params":params});
    let request = json!({"jsonrpc":"2.0", "id":id, "method":"core.bridge", "params":{
        "method":"jsonRpc", "args":{"request":settings.to_string()}
    }});
    let line = local_ipc::request_on(ipc, &request.to_string())
        .await
        .map_err(|_| unconfirmed())?;
    let parse = |text: &str| -> Result<Value, CliError> {
        let reply: Value = serde_json::from_str(text).map_err(|_| unconfirmed())?;
        if reply["jsonrpc"] != "2.0"
            || reply["id"] != id
            || reply.get("error").is_some() == reply.get("result").is_some()
        {
            return Err(unconfirmed());
        }
        Ok(reply)
    };
    let outer = parse(&line)?;
    let mut reply = parse(outer["result"].as_str().ok_or_else(unconfirmed)?)?;
    if let Some(error) = reply.get("error") {
        let message = error["message"].as_str().ok_or_else(unconfirmed)?;
        let code = error["code"].as_i64().ok_or_else(unconfirmed)?;
        if code == -32602 {
            return Err(CliError::Usage(message.to_owned()));
        }
        let kind = error["data"]["code"].as_str();
        if code == -32603 && kind.is_none() {
            return Err(CliError::Storage(message.to_owned()));
        }
        for failure in [
            Failure::IdentityBusy,
            Failure::Unavailable(String::new()),
            Failure::Unreachable,
            Failure::IdentityMismatch,
            Failure::BindingMismatch,
            Failure::Cancelled,
            Failure::Unconfirmed,
        ] {
            let (name, number) = failure.codes();
            if i64::from(number) == code && kind.is_none_or(|kind| kind == name) {
                return Err(CliError::AppOperation {
                    code: name,
                    message: "Getter could not complete pairing",
                    detail: message.to_owned(),
                });
            }
        }
        return Err(unconfirmed());
    }
    Ok(reply["result"].take())
}

#[cfg(test)]
mod tests {
    use super::*;
    use getter_operations::local_settings;
    use tokio::io::{duplex, AsyncBufReadExt, AsyncWriteExt, BufReader};

    #[tokio::test(start_paused = true)]
    async fn an_accepted_decision_can_finish_writing_after_the_input_deadline() {
        let (mut ipc, core) = duplex(4096);
        let mut core = BufReader::new(core);
        let deadline = Instant::now() + Duration::from_millis(100);
        let decision = Decision {
            pairing_id: "id".into(),
            peer_fingerprint: Some("02".repeat(32)),
            permissions: Some(vec![]),
        };
        let (result, ()) = tokio::join!(submit(&mut ipc, decision, deadline), async {
            let mut line = String::new();
            core.read_line(&mut line).await.unwrap();
            assert!(line.contains("peer_decide"));
            assert!(Instant::now() < deadline);
            tokio::time::sleep(Duration::from_millis(200)).await;
            let inner = json!({"jsonrpc":"2.0","id":2,"result":{"paired":true}});
            let reply = json!({"jsonrpc":"2.0","id":2,"result":inner.to_string()});
            core.write_all(format!("{reply}\n").as_bytes())
                .await
                .unwrap();
        });
        assert_eq!(result.unwrap(), json!({"paired":true}));
    }

    #[tokio::test]
    async fn a_busy_identity_and_a_storage_error_keep_distinct_cli_codes() {
        let dir = tempfile::tempdir().unwrap();
        let params = json!({"action":"peer_save", "address":"desk:7420"});
        let settings = json!({"jsonrpc":"2.0", "id":1, "method":"local.settings", "params":params});
        for error in [
            local_settings::Error::Storage("busy".into()),
            Failure::IdentityBusy.into(),
        ] {
            let expected = local_setting_error(error.clone());
            let inner =
                local_settings::handle_json_rpc_with_pairing(dir.path(), &settings, |_| Err(error));
            let reply = json!({"jsonrpc":"2.0","id":1,"result":inner});
            let (mut ipc, mut core) = duplex(4096);
            core.write_all(format!("{reply}\n").as_bytes())
                .await
                .unwrap();
            assert_eq!(
                request(&mut ipc, 1, params.clone()).await.unwrap_err(),
                expected
            );
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_late_prompt_cannot_restart_the_input_budget() {
        let start = Instant::now();
        let prompt = json!({"pairing_id":"id", "address":"desk:7420", "peer_id":"peer",
            "local_fingerprint":"01".repeat(32), "peer_fingerprint":"02".repeat(32),
            "permissions":[], "available":[]});
        let reply = json!({"pairing":prompt,"remaining_ms":500});
        for invalid in [
            Value::Null,
            json!([]),
            json!({"pairing":prompt}),
            json!({"pairing":prompt, "remaining_ms":500, "paired":true}),
        ] {
            assert!(review(invalid, "desk:7420", start).is_err());
        }
        assert!(review(reply.clone(), "other:7420", start).is_err());
        tokio::time::advance(Duration::from_millis(500)).await;
        let (prompt, deadline) = review(reply, "desk:7420", start).unwrap();
        let mut terminal = Vec::new();
        let mut input = "\n\n".as_bytes();
        assert!(matches!(
            read_decision(prompt, deadline, &mut input, &mut terminal).await,
            Err(Failure::Unconfirmed)
        ));
        assert!(terminal.is_empty());
        assert_eq!(input, b"\n\n");
    }
}
