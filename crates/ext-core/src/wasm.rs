//! The vault worker's glue (`extension/src/vault-worker.ts`): load the
//! files IndexedDB holds, start the device, write each batch of changes back
//! in one transaction, and answer requests as JSON text.

use std::rc::Rc;
use std::sync::Arc;

use deadbolt_net::NodeConfig;
use js_sys::{Array, Function, Promise, Uint8Array};
use wasm_bindgen::prelude::*;
use wasm_bindgen_futures::{JsFuture, future_to_promise, spawn_local};

use crate::device::{Page, page_error};
use crate::files::{Files, Op};
use crate::{Device, Event, KdfParams};

/// Gathers the stored chunks before the device starts.
#[wasm_bindgen]
#[derive(Default)]
pub struct Loader {
    chunks: Vec<(String, u64, Vec<u8>)>,
}

#[wasm_bindgen]
impl Loader {
    #[wasm_bindgen(constructor)]
    pub fn new() -> Self {
        Self::default()
    }

    /// One stored chunk: `bytes` of `path` from offset `at`.
    pub fn add(&mut self, path: String, at: f64, bytes: Vec<u8>) {
        self.chunks.push((path, at as u64, bytes));
    }

    /// Starts the device. `persist(ops)` writes a batch in one IndexedDB
    /// transaction and resolves once it's committed; each op is
    /// `["put", path, at, bytes]`, `["drop", path, at]` or `["remove", path]`.
    /// `on_event(name)` hears `locked`, `unlocked`, `items` and `devices`.
    /// `fast` is for e2e builds only: a cheap KDF.
    pub fn start(self, persist: Function, on_event: Function, version: String, fast: bool) -> Core {
        let files = Files::load(self.chunks);
        spawn_local(flush(files.clone(), persist));
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<Event>();
        spawn_local(async move {
            while let Some(event) = rx.recv().await {
                let name = match event {
                    Event::Locked => "locked",
                    Event::Unlocked => "unlocked",
                    Event::Items => "items",
                    Event::Devices => "devices",
                };
                #[expect(
                    clippy::let_underscore_must_use,
                    reason = "an event the page can't take is only a missed refresh"
                )]
                let _ = on_event.call1(&JsValue::NULL, &JsValue::from_str(name));
            }
        });
        let events = Arc::new(move |event| {
            #[expect(
                clippy::let_underscore_must_use,
                reason = "the forwarder lives as long as the worker"
            )]
            let _ = tx.send(event);
        });
        let params = if fast {
            KdfParams::FAST
        } else {
            KdfParams::DEFAULT
        };
        let device = Device::new(files, events, params, Arc::new(NodeConfig::new), version);
        Core {
            device: Rc::new(device),
        }
    }
}

/// Writes each batch of changes to IndexedDB, in order, and marks it durable.
async fn flush(files: Files, persist: Function) {
    loop {
        files.dirty().await;
        let (ops, written) = files.take();
        if ops.is_empty() {
            continue;
        }
        let batch: Array = ops.iter().map(op_value).collect();
        let committed = match persist.call1(&JsValue::NULL, &batch) {
            Ok(promise) => JsFuture::from(Promise::from(promise)).await.is_ok(),
            Err(_) => false,
        };
        if committed {
            files.flushed(written);
        } else {
            // Nothing is acknowledged until it lands: try the batch again.
            files.requeue(ops);
            n0_future::time::sleep(std::time::Duration::from_secs(1)).await;
        }
    }
}

fn op_value(op: &Op) -> JsValue {
    let row = Array::new();
    match op {
        Op::Put { path, at, bytes } => {
            row.push(&"put".into());
            row.push(&path.into());
            row.push(&JsValue::from_f64(*at as f64));
            row.push(&Uint8Array::from(bytes.as_slice()));
        }
        Op::Drop { path, at } => {
            row.push(&"drop".into());
            row.push(&path.into());
            row.push(&JsValue::from_f64(*at as f64));
        }
        Op::Remove { path } => {
            row.push(&"remove".into());
            row.push(&path.into());
        }
    }
    row.into()
}

/// The running device.
#[wasm_bindgen]
pub struct Core {
    device: Rc<Device>,
}

#[wasm_bindgen]
impl Core {
    /// A request from one of the extension's own pages, as JSON. Resolves to
    /// `{"ok": value}` or `{"error": {"code", "message"}}`.
    pub fn page(&self, json: String) -> Promise {
        let device = self.device.clone();
        future_to_promise(async move {
            let reply = match serde_json::from_str::<Page>(&json) {
                Ok(request) => match device.page(request).await {
                    Ok(value) => serde_json::json!({ "ok": value }),
                    Err(error) => serde_json::json!({ "error": page_error(&error) }),
                },
                Err(error) => serde_json::json!({
                    "error": { "code": "bad_request", "message": format!("invalid request (column {})", error.column()) }
                }),
            };
            Ok(JsValue::from_str(&reply.to_string()))
        })
    }

    /// A request for a page (`deadbolt_proto::browser::Request`), as JSON.
    /// Resolves to its `Body`, an `error` included.
    pub fn browser(&self, json: String) -> Promise {
        let device = self.device.clone();
        future_to_promise(async move {
            let body = match serde_json::from_str(&json) {
                Ok(request) => device.browser(request).await,
                Err(error) => crate::browser::Refusal::bad(format!(
                    "invalid request (column {})",
                    error.column()
                ))
                .body(),
            };
            let text =
                serde_json::to_string(&body).map_err(|e| JsValue::from_str(&e.to_string()))?;
            Ok(JsValue::from_str(&text))
        })
    }

    /// Locks now (an idle timer, the system locking).
    pub fn lock(&self) {
        self.device.lock();
    }
}
