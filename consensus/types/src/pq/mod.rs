//! Leaf types and new containers of the PQ fork (consensus-specs `specs/_features/pq`).
//!
//! The fork-versioned containers that the PQ spec modifies live next to their pre-PQ variants
//! (e.g. `AttestationPq` in `attestation`). This module holds the types that are new in PQ.

mod aggregation_committee;
mod preregistration;
mod proof;
mod proof_chunk;
mod voluntary_exit_request;

pub use aggregation_committee::{
    AggregationCommittee, AggregationCommitteeWindow, AggregationCommittees,
};
pub use preregistration::{
    BuilderPreregistration, BuilderPreregistrationRequest, ValidatorPreregistration,
    ValidatorPreregistrationRequest,
};
pub use proof::{AttestationProof, CommitteeBitsPq, VrfProof, VrfProofLength};
pub use proof_chunk::{
    AggregateId, AggregatePiece, MAX_PROOF_CHUNK_SIZE, MaxProofChunkSize,
    PROOF_CHUNK_INCLUSION_PROOF_DEPTH, ProofChunk, ProofChunkBitmap, ProofChunkBytes,
    ProofChunkError, ProofChunkInclusionProofDepth, ProofChunkIndex, ProofChunkMetadata,
    TOTAL_PROOF_CHUNKS, TotalProofChunks, compute_proof_chunks, compute_proof_chunks_root,
    proof_from_chunks,
};
pub use voluntary_exit_request::VoluntaryExitRequest;
pub use xmss::{XmssPublicKey, XmssSignature};
