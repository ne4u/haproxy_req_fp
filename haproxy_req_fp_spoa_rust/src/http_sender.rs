use std::io::Write;
use std::sync::Arc;
use std::time::Duration;

use chrono::Utc;
use crossbeam::queue::ArrayQueue;
use flate2::write::GzEncoder;
use flate2::Compression;
use reqwest::header::{HeaderMap, HeaderName, HeaderValue, CONTENT_TYPE};
use reqwest::Client;
use serde_json::Value;
use tokio::sync::{watch, Mutex, Notify};
use tokio::task::JoinHandle;

use crate::config::HttpConfig;

pub struct BatchHttpSender {
    shared: Arc<Shared>,
}

struct Shared {
    queue: ArrayQueue<Value>,
    notify: Notify,
    stop_tx: watch::Sender<bool>,
    config: HttpConfig,
    client: Client,
    task: Mutex<Option<JoinHandle<()>>>,
}

impl Clone for BatchHttpSender {
    fn clone(&self) -> Self {
        Self {
            shared: self.shared.clone(),
        }
    }
}

impl BatchHttpSender {
    pub fn new(config: HttpConfig) -> Self {
        let capacity = (config.batch_size.max(1) * 10).max(1000);
        let (stop_tx, _stop_rx) = watch::channel(false);
        let client = Client::builder()
            .timeout(Duration::from_secs_f64(config.timeout))
            .danger_accept_invalid_certs(config.insecure)
            .build()
            .expect("reqwest Client build");

        Self {
            shared: Arc::new(Shared {
                queue: ArrayQueue::new(capacity),
                notify: Notify::new(),
                stop_tx,
                config,
                client,
                task: Mutex::new(None),
            }),
        }
    }

    pub async fn start(&self) {
        let shared = self.shared.clone();
        let handle = tokio::spawn(async move {
            worker(shared).await;
        });
        *self.shared.task.lock().await = Some(handle);
    }

    pub async fn stop(&self) {
        let _ = self.shared.stop_tx.send(true);
        self.shared.notify.notify_waiters();
        if let Some(handle) = self.shared.task.lock().await.take() {
            let _ = handle.await;
        }
    }

    pub fn enqueue(&self, record: Value) {
        let q = &self.shared.queue;
        if q.is_full() {
            // Drop the oldest record to keep memory bounded.
            let _ = q.pop();
        }
        if q.push(record).is_ok() && q.len() >= self.shared.config.batch_size {
            self.shared.notify.notify_one();
        }
    }
}

async fn worker(shared: Arc<Shared>) {
    let mut stop_rx = shared.stop_tx.subscribe();
    let batch_size = shared.config.batch_size.max(1);
    let max_age = Duration::from_secs_f64(shared.config.max_age_ms.max(1.0) / 1000.0);
    let mut deadline = tokio::time::Instant::now() + max_age;

    loop {
        if *stop_rx.borrow() {
            flush(&shared).await;
            break;
        }

        let now = tokio::time::Instant::now();
        if now >= deadline || shared.queue.len() >= batch_size {
            flush(&shared).await;
            deadline = tokio::time::Instant::now() + max_age;
            continue;
        }

        let wait = deadline - now;
        tokio::select! {
            _ = tokio::time::sleep(wait) => {
                flush(&shared).await;
                deadline = tokio::time::Instant::now() + max_age;
            }
            _ = shared.notify.notified() => {
                if shared.queue.len() >= batch_size {
                    flush(&shared).await;
                    deadline = tokio::time::Instant::now() + max_age;
                }
            }
            Ok(()) = stop_rx.changed() => {
                flush(&shared).await;
                break;
            }
        }
    }
}

async fn flush(shared: &Arc<Shared>) {
    let endpoint = match &shared.config.endpoint {
        Some(e) => e.clone(),
        None => return,
    };

    let mut batch = Vec::with_capacity(shared.config.batch_size);
    while let Some(record) = shared.queue.pop() {
        batch.push(record);
        if batch.len() >= shared.config.batch_size {
            break;
        }
    }
    if batch.is_empty() {
        return;
    }

    let payload = match serde_json::to_vec(&batch) {
        Ok(v) => v,
        Err(e) => {
            log::error!("Failed to serialize batch: {}", e);
            return;
        }
    };

    let mut encoder = GzEncoder::new(Vec::new(), Compression::fast());
    if let Err(e) = encoder.write_all(&payload) {
        log::error!("Failed to compress batch: {}", e);
        return;
    }
    let compressed = match encoder.finish() {
        Ok(v) => v,
        Err(e) => {
            log::error!("Failed to finish gzip: {}", e);
            return;
        }
    };

    let mut headers = HeaderMap::new();
    headers.insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
    headers.insert("Content-Encoding", HeaderValue::from_static("gzip"));
    for (name, value) in &shared.config.headers {
        if let Ok(hname) = HeaderName::from_bytes(name.as_bytes()) {
            if let Ok(hval) = HeaderValue::from_str(value) {
                headers.insert(hname, hval);
            }
        }
    }

    match shared
        .client
        .post(&endpoint)
        .headers(headers)
        .body(compressed)
        .send()
        .await
    {
        Ok(resp) => {
            if resp.status().is_success() {
                log::debug!("Sent {} records to {}", batch.len(), endpoint);
            } else {
                log::warn!("HTTP endpoint {} returned {}", endpoint, resp.status());
            }
        }
        Err(e) => {
            log::error!("Failed to send batch to {}: {}", endpoint, e);
        }
    }
}

pub fn record_with_ts(req_fp: &str, fields: Value) -> Value {
    let mut record = serde_json::Map::new();
    record.insert("ts".to_string(), Value::String(Utc::now().to_rfc3339()));
    record.insert("req_fp".to_string(), Value::String(req_fp.to_string()));
    if let Value::Object(map) = fields {
        for (k, v) in map {
            record.insert(k, v);
        }
    }
    Value::Object(record)
}
