use std::collections::HashMap;

use anyhow::Context;
use futures::{SinkExt, StreamExt};
use semver::Version;
use serde_json::{Map, Number, Value};
use spop::{
    actions::VarScope,
    frame::{FramePayload, FrameType, Message},
    frames::{Ack, AgentDisconnect, AgentHello, FrameCapabilities, HaproxyHello},
    types::TypedData,
    SpopCodec,
};
use tokio::net::{TcpListener, TcpStream};
use tokio_util::codec::Framed;

use crate::config::Config;
use crate::http_sender::{record_with_ts, BatchHttpSender};

const CORE_ARGS: &[&str] = &["path", "method", "ver", "query", "status", "req_hdrs", "res_cl", "req_fp"];

pub async fn run(cfg: Config) -> anyhow::Result<()> {
    let sender = cfg.http.endpoint.as_ref().map(|_| BatchHttpSender::new(cfg.http.clone()));
    if let Some(s) = &sender {
        s.start().await;
    }

    let bind_addr = format!("{}:{}", cfg.host, cfg.port);
    let listener = TcpListener::bind(&bind_addr)
        .await
        .with_context(|| format!("failed to bind to {}", bind_addr))?;
    log::info!("HAProxy SPO Agent listening at {}", bind_addr);

    loop {
        tokio::select! {
            res = listener.accept() => {
                let (stream, addr) = res?;
                log::debug!("New SPOE connection from {}", addr);
                let sender_clone = sender.clone();
                tokio::spawn(async move {
                    if let Err(e) = handle_connection(stream, sender_clone).await {
                        log::error!("SPOE connection error: {}", e);
                    }
                });
            }
            _ = tokio::signal::ctrl_c() => {
                log::info!("Shutdown signal received");
                break;
            }
        }
    }

    if let Some(s) = sender {
        s.stop().await;
    }
    Ok(())
}

async fn handle_connection(stream: TcpStream, sender: Option<BatchHttpSender>) -> anyhow::Result<()> {
    let mut socket = Framed::new(stream, SpopCodec);

    while let Some(result) = socket.next().await {
        let frame = match result {
            Ok(f) => f,
            Err(e) => {
                log::error!("Frame read error: {}", e);
                break;
            }
        };

        match frame.frame_type() {
            FrameType::HaproxyHello => {
                let hello = HaproxyHello::try_from(frame.payload())
                    .map_err(|e| anyhow::anyhow!("Failed to parse HaproxyHello: {:?}", e))?;
                let max_frame_size = hello.max_frame_size;
                let is_healthcheck = hello.healthcheck.unwrap_or(false);

                let agent_hello = AgentHello {
                    version: Version::parse("2.0.0")?,
                    max_frame_size,
                    capabilities: vec![FrameCapabilities::Pipelining],
                };
                socket.send(Box::new(agent_hello)).await?;

                if is_healthcheck {
                    log::debug!("Handled healthcheck");
                    return Ok(());
                }
            }

            FrameType::HaproxyDisconnect => {
                let agent_disconnect = AgentDisconnect {
                    status_code: 0,
                    message: "Goodbye".to_string(),
                };
                socket.send(Box::new(agent_disconnect)).await?;
                socket.close().await?;
                return Ok(());
            }

            FrameType::Notify => {
                if let FramePayload::ListOfMessages(messages) = frame.payload() {
                    let stream_id = frame.metadata().stream_id;
                    let frame_id = frame.metadata().frame_id;

                    let mut ack = Ack::new(stream_id, frame_id);
                    for message in messages {
                        if let Some((scope, name, value)) = handle_message(message, sender.as_ref()) {
                            ack = ack.set_var(scope, &name, value);
                        }
                    }
                    socket.send(Box::new(ack)).await?;
                }
            }

            other => {
                log::warn!("Unsupported frame type: {:?}", other);
            }
        }
    }

    Ok(())
}

fn handle_message(
    message: &Message,
    sender: Option<&BatchHttpSender>,
) -> Option<(VarScope, String, TypedData)> {
    if message.name != "req-fp" {
        return None;
    }
    let args = &message.args;

    let req_fp = match args.get("req_fp") {
        Some(td) => {
            let s = typed_data_to_string(td);
            if !s.is_empty() {
                s
            } else {
                compute_fingerprint(args)
            }
        }
        None => compute_fingerprint(args),
    };

    if let Some(sender) = sender {
        let mut fields = Map::new();
        for (k, v) in args {
            if CORE_ARGS.contains(&k.as_str()) {
                continue;
            }
            fields.insert(k.clone(), typed_data_to_json(v));
        }
        let record = record_with_ts(&req_fp, Value::Object(fields));
        sender.enqueue(record);
    }

    Some((VarScope::Transaction, "req_fp".to_string(), TypedData::String(req_fp)))
}

fn compute_fingerprint(args: &HashMap<String, TypedData>) -> String {
    let path = get_str(args, "path", "/");
    let method = get_str(args, "method", "GET");
    let ver = get_str(args, "ver", "1.1");
    let query = get_str(args, "query", "");
    let status = get_str(args, "status", "0");
    let req_hdrs = get_str(args, "req_hdrs", "");
    let res_cl = get_opt_str(args, "res_cl");
    crate::fingerprint::build_fingerprint(
        &path,
        &method,
        &ver,
        &query,
        &status,
        &req_hdrs,
        res_cl.as_deref(),
    )
}

fn get_str(args: &HashMap<String, TypedData>, key: &str, default: &str) -> String {
    args.get(key)
        .map(typed_data_to_string)
        .unwrap_or_else(|| default.to_string())
}

fn get_opt_str(args: &HashMap<String, TypedData>, key: &str) -> Option<String> {
    args.get(key)
        .map(typed_data_to_string)
        .filter(|s| !s.is_empty())
}

fn typed_data_to_string(td: &TypedData) -> String {
    match td {
        TypedData::Null => String::new(),
        TypedData::Bool(b) => b.to_string(),
        TypedData::Int32(i) => i.to_string(),
        TypedData::UInt32(u) => u.to_string(),
        TypedData::Int64(i) => i.to_string(),
        TypedData::UInt64(u) => u.to_string(),
        TypedData::IPv4(addr) => addr.to_string(),
        TypedData::IPv6(addr) => addr.to_string(),
        TypedData::String(s) => s.clone(),
        TypedData::Binary(b) => String::from_utf8_lossy(b).into_owned(),
    }
}

fn typed_data_to_json(td: &TypedData) -> Value {
    match td {
        TypedData::Null => Value::Null,
        TypedData::Bool(b) => Value::Bool(*b),
        TypedData::Int32(i) => Value::Number(Number::from(*i)),
        TypedData::UInt32(u) => Value::Number(Number::from(*u)),
        TypedData::Int64(i) => Value::Number(Number::from(*i)),
        TypedData::UInt64(u) => Value::Number(Number::from(*u)),
        TypedData::IPv4(addr) => Value::String(addr.to_string()),
        TypedData::IPv6(addr) => Value::String(addr.to_string()),
        TypedData::String(s) => Value::String(s.clone()),
        TypedData::Binary(b) => Value::String(String::from_utf8_lossy(b).into_owned()),
    }
}
