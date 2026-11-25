// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! M17's crash case (`conformance::interrupted_commit_is_all_or_nothing`, designer M17-ATOMIC-FACT binding 1)
//! through this store's native subject: the admitted store over its own provisioned empty database (`crash` in
//! BUSBAR_TEST_POSTGRES_CASES_FILE), opened through core's real store adapter, with the commit path's own cut
//! armed for the next commit. `FB_ATOMIC_COMMIT` is stated only because this case is green.
//!
//! A cut stops `native::commit` inside its one READ COMMITTED transaction after that many of its native writes (the
//! pipelined statements of `write_effects`: each mutation, each generation advance, the slot row; then COMMIT
//! itself), and the transaction is never committed: the session rolls it back, as the server does for a lost
//! connection. A cut after COMMIT loses only the answer.

use super::native_host::native_with;
use busbar_plugin_test::store::conformance::{self as sdk, Subject};
use busbar_plugin_test::store::{PersistenceBackend, StoreCase, StoreHandle};

/// The opened store as the crash case's subject.
struct Native(StoreHandle);

impl Subject for Native {
    fn backend(&self) -> &dyn PersistenceBackend {
        &*self.0.backend
    }
    fn slot_rows(&self, _writer: [u8; 16]) -> usize {
        unreachable!("the crash case counts no slot rows")
    }
    fn counts_slot_rows(&self) -> bool {
        false
    }
    fn jump_clock(&self, _seconds: u64) -> bool {
        false
    }
    /// Arms the commit path's own cut for this dataset's next commit; the same instance then serves the database
    /// the cut left, through a fresh session, as a restarted process would.
    fn interrupt_next_commit(&self, writes: usize) -> bool {
        crate::native::cut::arm(self.0.backend.info().dataset.0, writes);
        true
    }
}

/// The case's commit puts every `c/` key and the marker in one namespace: its native writes are those puts, the
/// namespace's generation advance, the slot row and COMMIT. Every cut from 0 to all of them is tried (the last
/// loses only the answer), then the commit that runs whole: one more than the cut points.
#[test]
fn a_commit_cut_after_any_native_write_leaves_all_of_it_or_none() {
    let Some((host, configs)) = native_with(&crate::PLUGIN) else {
        return;
    };
    let opened = host.open(&StoreCase::new("native-crash", configs["crash"].clone()));
    assert!(
        opened.is_ok(),
        "the store opens (a store that does not state FB_ATOMIC_COMMIT is refused, BUSBAR-3180): {:?}",
        opened.as_ref().err()
    );
    let subject = Native(opened.expect("asserted above"));
    let cuts = host.block_on(sdk::interrupted_commit_is_all_or_nothing(&subject));
    let writes = (sdk::ATOMIC_KEYS + 1) + 1 + 1 + 1;
    assert_eq!(
        cuts,
        writes + 2,
        "the crash case cut the commit after each of its {writes} native writes, then let it finish"
    );
}
