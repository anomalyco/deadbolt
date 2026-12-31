//! Read-only internals for the legacy fixture generator
//! (`deadbolt-legacy/pkg/db_legacy/fixtures/gen`): the folded registers with
//! their concurrent writes, the epochs this device holds keys for, and the
//! resolver's tips. Nothing here writes.

use std::collections::BTreeSet;

use crate::v2::{EpochId, FoldedState};

#[doc(hidden)]
impl super::Vault {
    pub fn fixture_folded(&self) -> &FoldedState {
        &self.state
    }

    pub fn fixture_held_epochs(&self) -> BTreeSet<EpochId> {
        self.keyring.epoch_ids()
    }

    pub fn fixture_known_epochs(&self) -> Vec<EpochId> {
        self.graph().epochs().map(|e| e.id).collect()
    }

    pub fn fixture_authorized_tips(&self) -> Vec<EpochId> {
        self.graph().authorized_tips()
    }

    pub fn fixture_clean_tips(&self) -> Vec<EpochId> {
        self.graph().clean_tips(&self.resolved)
    }
}