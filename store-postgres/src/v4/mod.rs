// SPDX-License-Identifier: Apache-2.0
//! Normal primitive PostgreSQL door. Legacy decoding remains separate.
use crate::{ConnectionSettings, Session};
use busbar_contract::abi::sdk::store::v4::backend::{
    Backend as NativeBackend, CommitSlot, Committed,
};
use busbar_contract::abi::sdk::store::wire::{drive_kept, Body};
use busbar_contract::abi::sdk::store::{Op, Step};
use busbar_contract::persistence::*;
use busbar_contract::redacted::Secret;
use std::sync::{Arc, OnceLock};
mod lifecycle;
// busbar:request-path
#[cfg_attr(
    not(test),
    deny(
        clippy::disallowed_macros,
        clippy::disallowed_methods,
        clippy::disallowed_types,
        clippy::redundant_clone,
        clippy::format_push_string,
        clippy::needless_collect,
        clippy::or_fun_call,
        clippy::needless_pass_by_value,
        clippy::allow_attributes,
        clippy::allow_attributes_without_reason
    )
)]
mod native;
/// The native DDL and marker, as the open writes them: the 1.5.5 data step (`crate::migrate`) creates
/// the store through it, never a copy.
pub(crate) use native::create as create_native;
use std::sync::atomic::{AtomicBool, Ordering};
busbar_contract::own_seal!(Own);
struct Backend {
    store: ConnectionSettings,
    info: Arc<OnceLock<BackendInfo>>,
    own: Own,
    lifecycle: Arc<lifecycle::NativeLifecycle>,
    opened: Arc<AtomicBool>,
}
macro_rules! connection {
    ($self:ident, $op:ident, $error:expr, |$session:ident| $body:expr) => {{
        let shared = $self.store.shared();
        let pool = shared.pool.clone();
        drive_kept($op, &pool, move |wire| -> Body<_> {
            Box::pin(async move {
                let mut $session = Session::open(wire, shared).await.map_err(|_| $error)?;
                let answer = $body;
                $session.close().await;
                answer
            })
        })
    }};
}
impl NativeBackend for Backend {
    type Owner = Own;
    fn owner(&self) -> &Own {
        &self.own
    }
    // Explicit ABI allocation admission: spans already carry u32 value dimensions.
    // No lower aggregate batch limit is imposed by this adapter.
    fn input_budget(&self) -> usize {
        isize::MAX as usize
    }
    fn validate(settings: &[u8]) -> Result<(), String> {
        crate::settings::parse(settings, &[]).map(drop)
    }
    fn open(
        settings: &[u8],
        secrets: &[&[u8]],
        _: Option<
            busbar_contract::abi::sdk::conn::Host<busbar_contract::plugin::markers::StoreKind>,
        >,
    ) -> Result<Self, String> {
        Ok(Self {
            store: crate::settings::parse(settings, secrets)?,
            info: Arc::new(OnceLock::new()),
            own: Own::here(),
            lifecycle: Arc::new(lifecycle::NativeLifecycle::new()),
            opened: Arc::new(AtomicBool::new(false)),
        })
    }
    fn connect(&self, op: &mut Op<'_>) -> Step<Result<(), String>> {
        let info = self.info.clone();
        let opened = self.opened.clone();
        // The recoverable gate asks the host inside this open (MIGRATE-ON-BOOT §5).
        let host = op.host().copied();
        connection!(
            self,
            op,
            "postgres v4 connection unavailable".to_string(),
            |s| {
                if native::receipt_era(&mut s).await {
                    return Err(refusal(native::Open::ReceiptEra));
                }
                // The store's own 1.5.5 data step: a current store returns at once; a 1.5.5 or
                // empty one is migrated or created, bound to its schema, before the admission.
                Box::pin(crate::migrate::data(&mut s, host)).await?;
                match native::open(&mut s).await {
                    Err(error) => Err(refusal(error)),
                    Ok(value) => {
                        if let Some(old) = info.get() {
                            if *old != value {
                                return Err("postgres v4 identity changed".into());
                            }
                        } else {
                            let _ = info.set(value);
                        }
                        opened.store(true, Ordering::Release);
                        Ok(())
                    }
                }
            }
        )
    }
    fn connect_prepared(
        &self,
        op: &mut Op<'_>,
        binding: &busbar_contract::persistence::lifecycle::OpenBinding,
    ) -> Step<Result<(), String>> {
        let binding = binding.clone();
        // Snapshot/control and the ordinary reopen must observe one native instance.
        // The retained owner is shared without copying a socket or executor.
        let lifecycle = self.lifecycle.clone();
        let info = self.info.clone();
        let opened = self.opened.clone();
        connection!(
            self,
            op,
            "postgres v4 connection unavailable".to_string(),
            |s| {
                if native::receipt_era(&mut s).await {
                    return Err(refusal(native::Open::ReceiptEra));
                }
                lifecycle
                    .verify_open(&mut s)
                    .await
                    .map_err(|_| "postgres v4 prepared instance changed".to_string())?;
                let allow = lifecycle::admit(&mut s, Some(&binding))
                    .await
                    .map_err(|_| "postgres v4 prepared binding refused".to_string())?;
                let value = native::connect(&mut s, allow).await.map_err(refusal)?;
                if info.get().is_some_and(|old| *old != value) {
                    return Err("postgres v4 identity changed".into());
                }
                let _ = info.set(value);
                opened.store(true, Ordering::Release);
                Ok(())
            }
        )
    }
    fn bootstrap(
        &self,
        op: &mut Op<'_>,
        request: &busbar_contract::persistence::lifecycle::Request<Own>,
    ) -> Step<
        Result<
            busbar_contract::persistence::lifecycle::Response<Own>,
            busbar_contract::persistence::lifecycle::Error,
        >,
    > {
        self.lifecycle
            .bootstrap(op, self.store.shared(), self.info.clone(), request)
    }
    fn info(&self) -> BackendInfo {
        *self.info.get().expect("connected v4 backend")
    }
    fn read(&self, op: &mut Op<'_>, request: &Read) -> Step<Result<ReadResult<Own>, Failure>> {
        let request = Read {
            dataset: request.dataset,
            addresses: request.addresses.clone(),
            time: request.time,
        };
        let info = self.info();
        if !self.opened.load(Ordering::Acquire) {
            return self
                .lifecycle
                .target(op, self.store.shared(), move |s, info| {
                    Box::pin(async move { native::read(s, info, request).await })
                });
        }
        connection!(self, op, Failure::Unavailable, |s| native::read(
            &mut s, info, request
        )
        .await)
    }
    fn scan(&self, op: &mut Op<'_>, request: &Scan) -> Step<Result<Page<Own>, Failure>> {
        let request = Scan {
            dataset: request.dataset,
            namespace: request.namespace,
            prefix: request.prefix.clone(),
            after: request.after.clone(),
            generation: request.generation,
            allow_change: request.allow_change,
            max_items: request.max_items,
            max_bytes: request.max_bytes,
        };
        let info = self.info();
        if !self.opened.load(Ordering::Acquire) {
            return self
                .lifecycle
                .target(op, self.store.shared(), move |s, info| {
                    Box::pin(async move { native::scan(s, info, request).await })
                });
        }
        connection!(self, op, Failure::Unavailable, |s| native::scan(
            &mut s, info, request
        )
        .await)
    }
    fn commit(
        &self,
        op: &mut Op<'_>,
        request: &PreparedCandidate<Own>,
        slot: CommitSlot,
    ) -> Step<Result<Committed<Own>, Failure>> {
        let request = request.clone();
        let info = self.info();
        // A native error before COMMIT rolled the whole transaction back: a definitive refusal.
        let refused = |error: Failure| {
            if error == Failure::Unavailable {
                Failure::Refused
            } else {
                error
            }
        };
        if !self.opened.load(Ordering::Acquire) {
            return self
                .lifecycle
                .target(op, self.store.shared(), move |s, info| {
                    Box::pin(async move {
                        native::commit(s, info, request, slot)
                            .await
                            .map_err(refused)
                    })
                });
        }
        connection!(self, op, Failure::Unknown, |s| native::commit(
            &mut s, info, request, slot
        )
        .await
        .map_err(refused))
    }
    fn clock(
        &self,
        op: &mut Op<'_>,
        dataset: DatasetId,
    ) -> Step<Result<ClockObservation, Failure>> {
        let info = self.info();
        if !self.opened.load(Ordering::Acquire) {
            return self
                .lifecycle
                .target(op, self.store.shared(), move |s, info| {
                    Box::pin(async move { native::clock(s, info, dataset).await })
                });
        }
        connection!(self, op, Failure::Unavailable, |s| native::clock(
            &mut s, info, dataset
        )
        .await)
    }
}
busbar_contract::statement_extensions!(EXTENSIONS: [
    (busbar_contract::abi::mechanism::extensions::EXT_REFERENCE_FIELDS, br#"["url"]"#),
]);
busbar_contract::store_v4_door!(Backend, crate::NAME, env!("CARGO_PKG_VERSION"), 64, needs: crate::settings::NEEDS,
    extensions: EXTENSIONS,
    settings_schema: busbar_contract::abi::mechanism::call::Blob::json(include_bytes!("../settings.schema.json")),
    migrate: busbar_contract::abi::sdk::migrate::Migrator<crate::migrate::Settings>,
    former_names: &["busbar-store-postgres-plugin"]);
/// The open refusal the loader's store refusal diagnostic carries.
fn refusal(error: native::Open) -> String {
    match error {
        native::Open::ReceiptEra => {
            busbar_contract::abi::sdk::store::v4::slot::RECEIPT_ERA_REFUSAL.into()
        }
        native::Open::Failed(_) => "postgres v4 admission refused".into(),
    }
}
fn held(bytes: Vec<u8>) -> Secret<Vec<u8>, Own> {
    Secret::held(bytes)
}

#[cfg(test)]
mod native_tests;

#[cfg(test)]
#[path = "../tests/kept_product.rs"]
mod kept_product;
#[cfg(test)]
#[path = "../tests/tls.rs"]
mod transport_tests;
