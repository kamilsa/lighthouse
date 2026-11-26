use crate::chain_config::PqProverConfig;
use pq_prover::{ProverBackend, ReferenceBackend};
use prover_scheduler::ProverScheduler;
use std::sync::Arc;
use types::EthSpec;

pub(crate) mod attestation_preparation;
pub(crate) mod duties;
pub(crate) mod measurement;
pub(crate) mod prover_scheduler;
pub(crate) mod signature_pool;

/// Logs an event in the dissemination of a PQ aggregate, under the target
/// `beacon_chain::pq_aggregate_event`. Its first segment has to be a workspace crate, as the
/// logging layer drops the events of other targets.
///
/// The events of every node of a network can be joined on `slot` and `aggregator_index`, which
/// identify an aggregate whatever transport it was disseminated with, to compare transports:
///
/// - `published`: a local aggregator's aggregate was handed to the network.
/// - `first_piece`: the first piece of an aggregate arrived that could be used (Waggle only).
/// - `received`: the aggregate is complete: its gossipsub message arrived, or its last chunk did.
/// - `verified`: the aggregate was checked, with `outcome`.
///
/// `unix_us` is the wall clock time of the event in microseconds.
pub fn log_pq_aggregate_event(
    event: &'static str,
    slot: types::Slot,
    aggregator_index: u64,
    committee_index: Option<u64>,
    peer: Option<&str>,
    bytes: Option<usize>,
    outcome: Option<&str>,
) {
    let unix_us = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|duration| duration.as_micros() as u64)
        .unwrap_or_default();
    tracing::info!(
        target: "beacon_chain::pq_aggregate_event",
        event,
        slot = slot.as_u64(),
        aggregator_index,
        committee_index,
        peer,
        bytes,
        outcome,
        unix_us,
        "PQ aggregate event"
    );
}

pub(crate) struct Provers<E: EthSpec> {
    pub(crate) aggregate: Arc<dyn ProverBackend>,
    pub(crate) block: Arc<dyn ProverBackend>,
    pub(crate) scheduler: Arc<ProverScheduler<E>>,
    local_duties: duties::LocalDuties,
}

impl<E: EthSpec> Provers<E> {
    pub(crate) fn connect(config: &PqProverConfig) -> Result<Self, String> {
        match config {
            PqProverConfig::Reference => Ok(Self {
                aggregate: Arc::new(ReferenceBackend),
                block: Arc::new(ReferenceBackend),
                scheduler: Arc::default(),
                local_duties: duties::LocalDuties::default(),
            }),
            #[cfg(unix)]
            PqProverConfig::Sidecar(path) => {
                use pq_prover::{SidecarBackend, SidecarConfig};
                use std::time::Duration;

                let mut config = SidecarConfig::new(path);
                config.prove_timeout = None;
                config.verify_timeout = Some(Duration::from_secs(2));
                let aggregate = SidecarBackend::connect(config.clone())
                    .map_err(|error| format!("Unable to connect to PQ prover: {error:?}"))?;
                // Block verification has a separate connection from gossip, whose queue
                // may be busy with a burst of aggregates at the end of the slot.
                let block = SidecarBackend::new(config);
                Ok(Self {
                    aggregate: Arc::new(aggregate),
                    block: Arc::new(block),
                    scheduler: Arc::default(),
                    local_duties: duties::LocalDuties::default(),
                })
            }
            #[cfg(not(unix))]
            PqProverConfig::Sidecar(_) => Err("PQ sidecar requires Unix sockets".into()),
        }
    }
}
