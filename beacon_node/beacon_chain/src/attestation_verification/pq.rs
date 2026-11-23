use super::{
    Error, IndexedAggregatedAttestation, IndexedUnaggregatedAttestation,
    VerifiedAggregatedAttestation, VerifiedUnaggregatedAttestation, verify_committee_index,
    verify_propagation_slot_range,
};
use crate::{
    BeaconChain, BeaconChainError, BeaconChainTypes, metrics, observed_aggregates::ObserveOutcome,
};
use pq_prover::{Proof, Statement};
use state_processing::{per_block_processing::errors::AttestationInvalid, pq};
use std::collections::HashSet;
use tree_hash::TreeHash;
use types::{
    AggregateId, AttestationProof, AttestationRef, Domain, EthSpec, ForkName, Hash256,
    IndexedAttestation, IndexedAttestationPq, SignedAggregateAndProof, SignedAggregateHeader,
    SignedRoot, SingleAttestation, SingleAttestationPq, Slot, SubnetId, compute_proof_chunks_root,
};

impl<'a, T: BeaconChainTypes> VerifiedUnaggregatedAttestation<'a, T> {
    pub(super) fn verify_pq(
        single_attestation: &'a SingleAttestation,
        attestation: &SingleAttestationPq,
        subnet_id: Option<SubnetId>,
        chain: &BeaconChain<T>,
    ) -> Result<Self, Error> {
        if chain
            .spec
            .fork_name_at_slot::<T::EthSpec>(attestation.data.slot)
            != ForkName::Pq
        {
            return Err(Error::InvalidSignature);
        }
        IndexedUnaggregatedAttestation::verify_early_checks(single_attestation, chain)?;
        let index =
            IndexedUnaggregatedAttestation::verify_middle_checks(single_attestation, chain)?;
        let head = chain.head_snapshot();
        let state = &head.beacon_state;
        let validator = state
            .validators()
            .get(index as usize)
            .ok_or(Error::ValidatorIndexTooHigh(index as usize))?;
        let domain = chain.spec.get_domain(
            attestation.data.target.epoch,
            Domain::BeaconAttester,
            &state.fork(),
            state.genesis_validators_root(),
        );
        let leaf = pq::attestation_leaf_index(attestation.data.target.epoch)
            .map_err(BeaconChainError::from)?;
        {
            let _timer = metrics::start_timer(&metrics::PQ_XMSS_VERIFY_SECONDS);
            if !pq::verify_signature(
                &validator.pubkey,
                leaf,
                attestation.data.signing_root(domain),
                &attestation.signature,
            ) {
                return Err(Error::InvalidSignature);
            }
        }
        let (aggregate, subnet_id) =
            Self::verify_late_checks(single_attestation, index, subnet_id, chain)?;
        if let AttestationRef::Pq(aggregate) = aggregate.to_ref() {
            chain.insert_pq_signature(attestation, &aggregate.aggregation_bits);
        }
        Ok(Self {
            attestation: aggregate,
            single_attestation,
            indexed_attestation: IndexedAttestation::Pq(IndexedAttestationPq {
                attesting_indices: vec![index].try_into()?,
                data: attestation.data.clone(),
                // Fork choice consumes the authenticated indices only.
                proof: Default::default(),
            }),
            subnet_id,
        })
    }
}

/// The header of a PQ aggregate that passed the checks a node makes when it receives it: the
/// aggregate it describes is well-formed, and one of the aggregators of its committee signed it.
///
/// The header commits to the chunks of the proof of the aggregate with `proof_chunks_root`, so
/// they can be verified and forwarded before the proof is complete. The proof itself is only
/// verified once every chunk is held, see `BeaconChain::verify_pq_aggregate`.
#[derive(Debug, Clone)]
pub struct HeaderVerifiedAggregate<E: EthSpec> {
    signed_aggregate: SignedAggregateAndProof<E>,
    header_root: Hash256,
    proof_chunks_root: Hash256,
    /// The attesters, in the order of their committee.
    attesting_indices: Vec<u64>,
    statement: Statement,
}

impl<E: EthSpec> HeaderVerifiedAggregate<E> {
    /// Returns `signed_header` as if it had passed `BeaconChain::verify_pq_aggregate_header`,
    /// with the attesters `attesting_indices`, in the order of their committee, whose signatures
    /// `statement` is about.
    ///
    /// Only for tests of what handles verified headers.
    pub fn new_unchecked(
        signed_header: SignedAggregateHeader<E>,
        attesting_indices: Vec<u64>,
        statement: Statement,
    ) -> Self {
        Self {
            header_root: signed_header.message.tree_hash_root(),
            proof_chunks_root: signed_header.message.proof_chunks_root,
            signed_aggregate: SignedAggregateAndProof::Pq(signed_header),
            attesting_indices,
            statement,
        }
    }

    /// The signed header, as the PQ variant of `SignedAggregateAndProof`.
    pub fn signed_aggregate(&self) -> &SignedAggregateAndProof<E> {
        &self.signed_aggregate
    }

    /// The signed header. Always `Some`: a verified header is the PQ variant.
    pub fn signed_header(&self) -> Option<&SignedAggregateHeader<E>> {
        match &self.signed_aggregate {
            SignedAggregateAndProof::Pq(signed_header) => Some(signed_header),
            _ => None,
        }
    }

    /// The statement that the proof of the aggregate is to prove: the attesters signed the
    /// attestation data.
    pub fn statement(&self) -> &Statement {
        &self.statement
    }

    pub fn attestation(&self) -> AttestationRef<'_, E> {
        self.signed_aggregate.message().aggregate()
    }

    /// The `hash_tree_root` of the `AggregateHeader`.
    pub fn header_root(&self) -> Hash256 {
        self.header_root
    }

    pub fn proof_chunks_root(&self) -> Hash256 {
        self.proof_chunks_root
    }

    /// The ID of the aggregate on the network.
    pub fn id(&self) -> AggregateId {
        AggregateId {
            slot: self.attestation().data().slot,
            aggregator_index: self.signed_aggregate.message().aggregator_index(),
            header_root: self.header_root,
        }
    }
}

impl<T: BeaconChainTypes> BeaconChain<T> {
    /// Checks the header of a PQ aggregate, as a node does when it receives the header with the
    /// first chunk of the proof of the aggregate.
    ///
    /// These are the checks of the `beacon_aggregate_and_proof` gossip validation that neither
    /// need the proof nor depend on what else the node has seen: the aggregate is well-formed,
    /// and the signature is by one of the aggregators of its committee. The other checks are
    /// made by `Self::verify_pq_aggregate`, once the proof is complete.
    pub fn verify_pq_aggregate_header(
        &self,
        signed_header: &SignedAggregateHeader<T::EthSpec>,
    ) -> Result<HeaderVerifiedAggregate<T::EthSpec>, Error> {
        let attestation = &signed_header.message.aggregate;
        let data = &attestation.data;
        if self.spec.fork_name_at_slot::<T::EthSpec>(data.slot) != ForkName::Pq {
            return Err(Error::InvalidSignature);
        }
        verify_committee_index(AttestationRef::Pq(attestation), ForkName::Pq)?;
        // Callers check the slot against the tracking window of the aggregate, which is
        // stricter. This bounds how far the state below may have to be advanced.
        verify_propagation_slot_range::<_, T::EthSpec>(&self.slot_clock, data, &self.spec)?;
        if data.slot.epoch(T::EthSpec::slots_per_epoch()) != data.target.epoch {
            return Err(Error::InvalidTargetEpoch {
                slot: data.slot,
                epoch: data.target.epoch,
            });
        }
        if attestation.aggregation_bits.is_zero() {
            return Err(Error::EmptyAggregationBitfield);
        }
        let index = attestation
            .committee_index()
            .ok_or(Error::NotExactlyOneCommitteeBitSet(0))?;
        let aggregator_index = signed_header.message.aggregator_index;
        let mut state = self.head_beacon_state_cloned();
        if data.target.epoch
            > state
                .current_epoch()
                .saturating_add(self.spec.min_seed_lookahead.as_u64())
        {
            state = self.state_at_slot(
                data.target.epoch.start_slot(T::EthSpec::slots_per_epoch()),
                crate::StateSkipConfig::WithoutStateRoots,
            )?;
        }
        state
            .build_all_committee_caches(&self.spec)
            .map_err(BeaconChainError::from)?;
        let committee = state.get_beacon_committee(data.slot, index).map_err(|_| {
            Error::NoCommitteeForSlotAndIndex {
                slot: data.slot,
                index,
            }
        })?;
        if committee.committee.len() != attestation.aggregation_bits.len() {
            return Err(Error::Invalid(
                state_processing::per_block_processing::errors::BlockOperationError::Invalid(
                    AttestationInvalid::BadAggregationBitfieldLength {
                        committee_len: committee.committee.len(),
                        bitfield_len: attestation.aggregation_bits.len(),
                    },
                ),
            ));
        }
        if !pq::is_aggregator(&state, data.slot, index, aggregator_index)
            .map_err(BeaconChainError::from)?
        {
            return Err(Error::AggregatorNotInCommittee { aggregator_index });
        }
        let validator = state
            .validators()
            .get(aggregator_index as usize)
            .ok_or(Error::AggregatorPubkeyUnknown(aggregator_index))?;
        let domain = self.spec.get_domain(
            data.target.epoch,
            Domain::AggregateAndProof,
            &state.fork(),
            state.genesis_validators_root(),
        );
        let leaf = pq::slot_leaf_index(data.slot, pq::LEAF_OFFSET_AGGREGATE_AND_PROOF)
            .map_err(BeaconChainError::from)?;
        let header_root = signed_header.message.tree_hash_root();
        {
            let _timer = metrics::start_timer(&metrics::PQ_XMSS_VERIFY_SECONDS);
            // The signing root of the `AggregateHeader`: its root under the domain.
            if !pq::verify_signature(
                &validator.pubkey,
                leaf,
                header_root.signing_root(domain),
                &signed_header.signature,
            ) {
                return Err(Error::InvalidSignature);
            }
        }
        let attesting_indices = committee
            .committee
            .iter()
            .zip(attestation.aggregation_bits.iter())
            .filter_map(|(index, bit)| bit.then_some(*index as u64))
            .collect::<Vec<_>>();
        let statement = pq::attestation_statement(&state, data, &attesting_indices, &self.spec)
            .map_err(BeaconChainError::from)?;
        Ok(HeaderVerifiedAggregate {
            signed_aggregate: SignedAggregateAndProof::Pq(signed_header.clone()),
            header_root,
            proof_chunks_root: signed_header.message.proof_chunks_root,
            attesting_indices,
            statement,
        })
    }

    /// Checks a PQ aggregate whose header passed `Self::verify_pq_aggregate_header`, once its
    /// proof is complete, returning `Ok(_)` if it is to be processed like an aggregate that
    /// passed the `beacon_aggregate_and_proof` gossip validation.
    ///
    /// These are the checks of that validation that the header was not checked for: that the
    /// node has seen neither an aggregate covering this one nor another one of its aggregator,
    /// that it knows the block voted for, and that the proof is the one the header commits to
    /// and proves the signatures of the attesters.
    pub fn verify_pq_aggregate<'a>(
        &self,
        header: &'a HeaderVerifiedAggregate<T::EthSpec>,
        proof: &AttestationProof<T::EthSpec>,
    ) -> Result<VerifiedAggregatedAttestation<'a, T>, Error> {
        metrics::inc_counter(&metrics::AGGREGATED_ATTESTATION_PROCESSING_REQUESTS);
        let _timer =
            metrics::start_timer(&metrics::AGGREGATED_ATTESTATION_GOSSIP_VERIFICATION_TIMES);
        VerifiedAggregatedAttestation::verify_pq(header, proof, self).inspect(|verified| {
            self.register_aggregated_attestation_event(verified);
            metrics::inc_counter(&metrics::AGGREGATED_ATTESTATION_PROCESSING_SUCCESSES);
        })
    }

    /// Returns the validators that are in the aggregation committee of one of the committees of
    /// `slot`, according to the head state.
    ///
    /// Only they can have signed the header of an aggregate of `slot`, so messages about
    /// aggregates of others are dropped before a header is held. Errors if the aggregation
    /// committees of `slot` are not in the window of the head state, which covers its previous
    /// epoch through its lookahead.
    pub fn pq_aggregators_at_slot(&self, slot: Slot) -> Result<HashSet<u64>, BeaconChainError> {
        pq::aggregators_at_slot(&self.head_snapshot().beacon_state, slot).map_err(Into::into)
    }
}

impl<'a, T: BeaconChainTypes> VerifiedAggregatedAttestation<'a, T> {
    fn verify_pq(
        header: &'a HeaderVerifiedAggregate<T::EthSpec>,
        proof: &AttestationProof<T::EthSpec>,
        chain: &BeaconChain<T>,
    ) -> Result<Self, Error> {
        let signed_aggregate = &header.signed_aggregate;
        let AttestationRef::Pq(attestation) = header.attestation() else {
            return Err(Error::InvalidSignature);
        };
        let data = &attestation.data;
        let aggregator_index = signed_aggregate.message().aggregator_index();

        // The proof is the one the aggregator signed for. This also rejects a proof that was
        // not split into chunks as specified, so a proof has one valid set of chunks.
        if compute_proof_chunks_root::<T::EthSpec>(proof).ok() != Some(header.proof_chunks_root) {
            return Err(Error::InvalidProofChunksRoot);
        }
        let key = IndexedAggregatedAttestation::verify_early_checks(signed_aggregate, chain)?;
        let backend = &chain
            .pq_provers
            .as_ref()
            .ok_or(BeaconChainError::MissingPqProver)?
            .aggregate;
        {
            let _timer = metrics::start_timer(&metrics::PQ_AGGREGATE_VERIFY_SECONDS);
            if !backend
                .verify(
                    std::slice::from_ref(&header.statement),
                    &Proof::from_bytes(proof.to_vec()),
                )
                .map_err(BeaconChainError::PqProverError)?
            {
                return Err(Error::InvalidSignature);
            }
        }
        // Register the aggregator before touching the aggregate cache. In
        // particular a concurrent duplicate must not add an otherwise unseen
        // aggregate to the cache and prevent another validator publishing it.
        if chain
            .observed_aggregators
            .write()
            .observe_validator(data.target.epoch, aggregator_index as usize)
            .map_err(BeaconChainError::from)?
        {
            return Err(Error::AggregatorAlreadyKnown(aggregator_index));
        }
        if let ObserveOutcome::Subset = chain
            .observed_attestations
            .write()
            .observe_item(AttestationRef::Pq(attestation), Some(key))
            .map_err(BeaconChainError::from)?
        {
            return Err(Error::AttestationSupersetKnown(key));
        }
        let mut indices = header.attesting_indices.clone();
        indices.sort_unstable();
        Ok(Self {
            pq_statement: Some(header.statement.clone()),
            signed_aggregate,
            indexed_attestation: IndexedAttestation::Pq(IndexedAttestationPq {
                attesting_indices: indices.try_into()?,
                data: data.clone(),
                proof: proof.clone(),
            }),
        })
    }
}
