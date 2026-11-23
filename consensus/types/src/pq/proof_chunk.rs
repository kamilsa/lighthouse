//! Chunked dissemination of the `AttestationProof` of PQ aggregates (leanVM proof broadcast).
//!
//! The serialized `AttestationProof` is split into `TOTAL_PROOF_CHUNKS` chunks. The aggregator
//! signs an `AggregateHeader` committing to them with `proof_chunks_root`, so each chunk can be
//! verified on its own with an inclusion proof.

use ethereum_hashing::hash_fixed;
use merkle_proof::{MerkleTree, MerkleTreeError, verify_merkle_proof};
use ssz::{BYTES_PER_LENGTH_OFFSET, BitVector, Decode};
use ssz_derive::{Decode, Encode};
use ssz_types::{FixedVector, VariableList};

use crate::{
    attestation::SignedAggregateHeader,
    core::{EthSpec, Hash256, Slot},
    pq::AttestationProof,
};

/// `TOTAL_PROOF_CHUNKS`, `PROOF_CHUNK_INCLUSION_PROOF_DEPTH` and `MAX_PROOF_CHUNK_SIZE` are
/// constants (not preset values), so they are not part of `EthSpec`. `MAX_PROOF_CHUNK_SIZE` is
/// `MAX_STARK_PROOF_SIZE // TOTAL_PROOF_CHUNKS`, which a test checks for every preset.
pub type TotalProofChunks = typenum::U64;
pub type ProofChunkInclusionProofDepth = typenum::U6;
pub type MaxProofChunkSize = typenum::U16384;

pub const TOTAL_PROOF_CHUNKS: usize = 64;
pub const PROOF_CHUNK_INCLUSION_PROOF_DEPTH: usize = 6;
pub const MAX_PROOF_CHUNK_SIZE: usize = 16384;

/// Index of a chunk, `0` through `TOTAL_PROOF_CHUNKS - 1`.
pub type ProofChunkIndex = u8;

/// Contiguous slice of a serialized `AttestationProof` (the spec's `Chunk`).
pub type ProofChunkBytes = VariableList<u8, MaxProofChunkSize>;

/// One bit per chunk of a proof.
pub type ProofChunkBitmap = BitVector<TotalProofChunks>;

#[derive(Debug, Clone, PartialEq)]
pub enum ProofChunkError {
    /// The proof doesn't fit into `TOTAL_PROOF_CHUNKS` chunks of at most `MAX_PROOF_CHUNK_SIZE`
    /// bytes.
    ProofTooLarge {
        proof_size: usize,
    },
    SszTypes(ssz_types::Error),
    MerkleTree(MerkleTreeError),
    /// The chunks are not the ones a proof is split into: there are too few or too many of them,
    /// or their lengths differ from the ones `compute_proof_chunks` produces.
    NonCanonicalChunks,
}

/// A chunk of an `AttestationProof`, with its index and its inclusion proof against the
/// `proof_chunks_root` of the `AggregateHeader`.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Encode, Decode)]
pub struct ProofChunk {
    pub index: ProofChunkIndex,
    pub chunk: ProofChunkBytes,
    pub chunk_inclusion_proof: FixedVector<Hash256, ProofChunkInclusionProofDepth>,
}

impl ProofChunk {
    /// Builds the `ProofChunk`s disseminating `proof`, one per chunk index, along with the
    /// `proof_chunks_root` their inclusion proofs verify against.
    pub fn build_proof_chunks<E: EthSpec>(
        proof: &AttestationProof<E>,
    ) -> Result<(Vec<Self>, Hash256), ProofChunkError> {
        let chunks = compute_proof_chunks::<E>(proof)?;
        let tree = chunks_tree(&chunks);

        let chunks = chunks
            .into_iter()
            .enumerate()
            .map(|(index, chunk)| {
                let (_, proof) = tree
                    .generate_proof(index, PROOF_CHUNK_INCLUSION_PROOF_DEPTH)
                    .map_err(ProofChunkError::MerkleTree)?;
                Ok(Self {
                    index: index as ProofChunkIndex,
                    chunk,
                    chunk_inclusion_proof: FixedVector::new(proof)
                        .map_err(ProofChunkError::SszTypes)?,
                })
            })
            .collect::<Result<Vec<Self>, ProofChunkError>>()?;
        Ok((chunks, tree.hash()))
    }

    /// Spec function `verify_proof_chunk_inclusion_proof`.
    ///
    /// Only the low `PROOF_CHUNK_INCLUSION_PROOF_DEPTH` bits of `index` are checked, so the
    /// caller must ensure `index < TOTAL_PROOF_CHUNKS`.
    pub fn verify_inclusion_proof(&self, proof_chunks_root: Hash256) -> bool {
        verify_merkle_proof(
            Hash256::from(hash_fixed(&self.chunk)),
            &self.chunk_inclusion_proof,
            PROOF_CHUNK_INCLUSION_PROOF_DEPTH,
            self.index as usize,
            proof_chunks_root,
        )
    }

    /// Returns the length of the SSZ encoding of a `ProofChunk` with a chunk of
    /// `MAX_PROOF_CHUNK_SIZE` bytes, the longest possible.
    pub fn max_ssz_len() -> usize {
        // The fixed length of the chunk is the length of its offset.
        <ProofChunkIndex as Decode>::ssz_fixed_len()
            .saturating_add(<ProofChunkBytes as Decode>::ssz_fixed_len())
            .saturating_add(
                <FixedVector<Hash256, ProofChunkInclusionProofDepth> as Decode>::ssz_fixed_len(),
            )
            .saturating_add(MAX_PROOF_CHUNK_SIZE)
    }
}

/// What a node tells a peer about the chunks of an aggregate: `have` marks the chunks it holds,
/// all of which it validated, and `request` the chunks it asks the peer to send.
#[derive(Debug, Clone, PartialEq, Eq, Encode, Decode)]
pub struct ProofChunkMetadata {
    pub have: ProofChunkBitmap,
    pub request: ProofChunkBitmap,
}

/// Identifies an aggregate on the network: the slot of its attestation data, its aggregator, and
/// the `hash_tree_root` of its `AggregateHeader`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Encode, Decode)]
pub struct AggregateId {
    pub slot: Slot,
    pub aggregator_index: u64,
    pub header_root: Hash256,
}

/// One chunk of the proof of an aggregate. `signed_header` is either empty or holds the header of
/// the aggregate, which a peer needs to verify the chunk.
#[derive(Debug, Clone, PartialEq, Encode, Decode)]
pub struct AggregatePiece<E: EthSpec> {
    pub signed_header: VariableList<SignedAggregateHeader<E>, typenum::U1>,
    pub chunk: ProofChunk,
}

impl<E: EthSpec> AggregatePiece<E> {
    /// Returns the length of the SSZ encoding of the largest valid `AggregatePiece`, which holds
    /// a header of `MAX_SIGNED_AGGREGATE_HEADER_SIZE` bytes and a chunk of `MAX_PROOF_CHUNK_SIZE`
    /// bytes (the spec's `max_piece_length`).
    pub fn max_ssz_len() -> usize {
        // The offsets of `signed_header` and `chunk`, and the offset of the header in its list.
        BYTES_PER_LENGTH_OFFSET
            .saturating_mul(3)
            .saturating_add(E::max_signed_aggregate_header_size())
            .saturating_add(ProofChunk::max_ssz_len())
    }
}

/// Spec function `compute_proof_chunks`: splits the serialized `proof` into `TOTAL_PROOF_CHUNKS`
/// chunks of `ceil(len(proof) / TOTAL_PROOF_CHUNKS)` bytes.
///
/// No padding is added: the last non-empty chunk can be shorter, and trailing chunks can be
/// empty.
pub fn compute_proof_chunks<E: EthSpec>(
    proof: &AttestationProof<E>,
) -> Result<Vec<ProofChunkBytes>, ProofChunkError> {
    // An `AttestationProof` is a `ByteList`, which serializes to its bytes.
    split_into_chunks(proof)
}

/// Spec function `compute_proof_chunks_root`: the `hash_tree_root` of the
/// `Vector[Bytes32, TOTAL_PROOF_CHUNKS]` of the SHA-256 hashes of the chunks of `proof`.
pub fn compute_proof_chunks_root<E: EthSpec>(
    proof: &AttestationProof<E>,
) -> Result<Hash256, ProofChunkError> {
    Ok(chunks_tree(&compute_proof_chunks::<E>(proof)?).hash())
}

/// Reassembles a proof from all of its chunks, in order.
///
/// Succeeds only if `chunks` are split like `compute_proof_chunks` splits the proof. So if every
/// chunk has a valid inclusion proof against a root, that root is the
/// `compute_proof_chunks_root` of the proof, and needs not be computed to know so.
///
/// Valid inclusion proofs alone don't tell: an aggregator can commit to another split of the
/// proof, which must not be accepted, so that a proof has one valid set of chunks.
pub fn proof_from_chunks<'a, E: EthSpec>(
    chunks: impl IntoIterator<Item = &'a ProofChunkBytes>,
) -> Result<AttestationProof<E>, ProofChunkError> {
    let chunks = chunks.into_iter().collect::<Vec<_>>();
    if chunks.len() != TOTAL_PROOF_CHUNKS {
        return Err(ProofChunkError::NonCanonicalChunks);
    }
    let data_len = chunks
        .iter()
        .fold(0usize, |len, chunk| len.saturating_add(chunk.len()));

    // The lengths `split_into_chunks` gives the chunks of `data_len` bytes.
    let chunk_size = data_len.div_ceil(TOTAL_PROOF_CHUNKS);
    let mut data = Vec::with_capacity(data_len);
    for chunk in chunks {
        let expected_len = chunk_size.min(data_len.saturating_sub(data.len()));
        if chunk.len() != expected_len {
            return Err(ProofChunkError::NonCanonicalChunks);
        }
        data.extend_from_slice(chunk);
    }

    AttestationProof::<E>::new(data).map_err(ProofChunkError::SszTypes)
}

fn split_into_chunks(data: &[u8]) -> Result<Vec<ProofChunkBytes>, ProofChunkError> {
    let chunk_size = data.len().div_ceil(TOTAL_PROOF_CHUNKS);
    if chunk_size > MAX_PROOF_CHUNK_SIZE {
        return Err(ProofChunkError::ProofTooLarge {
            proof_size: data.len(),
        });
    }

    (0..TOTAL_PROOF_CHUNKS)
        .map(|index| {
            let start = index.saturating_mul(chunk_size).min(data.len());
            let end = start.saturating_add(chunk_size).min(data.len());
            ProofChunkBytes::new(data.get(start..end).unwrap_or_default().to_vec())
        })
        .collect::<Result<Vec<_>, _>>()
        .map_err(ProofChunkError::SszTypes)
}

/// Returns the Merkle tree whose leaves are the SHA-256 hashes of `chunks`.
///
/// There are exactly `2 ** PROOF_CHUNK_INCLUSION_PROOF_DEPTH` leaves, so its root is the
/// `hash_tree_root` of the leaves as a `Vector[Bytes32, TOTAL_PROOF_CHUNKS]`.
fn chunks_tree(chunks: &[ProofChunkBytes]) -> MerkleTree {
    let leaves = chunks
        .iter()
        .map(|chunk| Hash256::from(hash_fixed(chunk)))
        .collect::<Vec<_>>();
    MerkleTree::create(&leaves, PROOF_CHUNK_INCLUSION_PROOF_DEPTH)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        AggregateHeader, AttestationData, AttestationPq, CommitteeBitsPq, GnosisEthSpec,
        MainnetEthSpec, MinimalEthSpec, XmssSignature,
    };
    use ssz::{Encode, ProgressiveBitList};
    use tree_hash::TreeHash;
    use typenum::Unsigned;

    type E = MainnetEthSpec;

    /// A proof of `len` bytes that vary, so that no two chunks are equal.
    fn proof(len: usize) -> AttestationProof<E> {
        AttestationProof::<E>::new((0..len).map(|i| (i % 251) as u8).collect()).unwrap()
    }

    fn signed_header<S: EthSpec>(committee_size: usize) -> SignedAggregateHeader<S> {
        SignedAggregateHeader {
            message: AggregateHeader {
                aggregator_index: 7,
                aggregate: AttestationPq {
                    aggregation_bits: ProgressiveBitList::with_capacity(committee_size),
                    data: AttestationData::default(),
                    committee_bits: CommitteeBitsPq::<S>::default(),
                },
                proof_chunks_root: Hash256::repeat_byte(3),
            },
            signature: XmssSignature::empty(),
        }
    }

    #[test]
    fn constants_are_consistent() {
        assert_eq!(TotalProofChunks::to_usize(), TOTAL_PROOF_CHUNKS);
        assert_eq!(
            ProofChunkInclusionProofDepth::to_usize(),
            PROOF_CHUNK_INCLUSION_PROOF_DEPTH
        );
        assert_eq!(MaxProofChunkSize::to_usize(), MAX_PROOF_CHUNK_SIZE);
        assert_eq!(1 << PROOF_CHUNK_INCLUSION_PROOF_DEPTH, TOTAL_PROOF_CHUNKS);
        for max_stark_proof_size in [
            MainnetEthSpec::max_stark_proof_size(),
            MinimalEthSpec::max_stark_proof_size(),
            GnosisEthSpec::max_stark_proof_size(),
        ] {
            assert_eq!(
                max_stark_proof_size / TOTAL_PROOF_CHUNKS,
                MAX_PROOF_CHUNK_SIZE
            );
        }
    }

    #[test]
    fn chunks_concatenate_to_the_proof() {
        for len in [0, 1, 63, 64, 65, 200_000, E::max_stark_proof_size()] {
            let proof = proof(len);
            let chunks = compute_proof_chunks::<E>(&proof).unwrap();
            let chunk_size = len.div_ceil(TOTAL_PROOF_CHUNKS);

            assert_eq!(chunks.len(), TOTAL_PROOF_CHUNKS);
            assert!(chunks.iter().all(|chunk| chunk.len() <= chunk_size));
            assert_eq!(
                chunks
                    .iter()
                    .flat_map(|chunk| chunk.iter().copied())
                    .collect::<Vec<_>>(),
                proof.to_vec()
            );
            assert_eq!(proof_from_chunks::<E>(chunks.iter()).unwrap(), proof);
        }
    }

    #[test]
    fn chunks_of_the_example_proof_are_3125_bytes() {
        let chunks = compute_proof_chunks::<E>(&proof(200_000)).unwrap();
        assert!(chunks.iter().all(|chunk| chunk.len() == 3_125));
    }

    #[test]
    fn chunks_are_unpadded() {
        let total = TOTAL_PROOF_CHUNKS;
        // (data length, chunk size, number of non-empty chunks)
        for (data_len, chunk_size, non_empty) in [
            (0, 0, 0),
            (1, 1, 1),
            (total - 1, 1, total - 1),
            (total, 1, total),
            // Two-byte chunks leave the trailing chunks empty.
            (total + 1, 2, total / 2 + 1),
            (10 * total + 3, 11, (10 * total + 3).div_ceil(11)),
        ] {
            let data = (0..data_len).map(|i| i as u8).collect::<Vec<_>>();
            let chunks = split_into_chunks(&data).unwrap();

            assert_eq!(chunks.len(), total);
            for (index, chunk) in chunks.iter().enumerate() {
                let start = (index * chunk_size).min(data_len);
                let end = (start + chunk_size).min(data_len);
                assert_eq!(chunk.to_vec(), data[start..end], "data length {data_len}");
                assert_eq!(
                    !chunk.is_empty(),
                    index < non_empty,
                    "data length {data_len}"
                );
            }
        }
    }

    #[test]
    fn only_canonical_chunks_reassemble() {
        let proof = proof(10_000);
        let chunks = compute_proof_chunks::<E>(&proof).unwrap();
        assert_eq!(proof_from_chunks::<E>(&chunks), Ok(proof));

        // The same bytes, split differently: the first chunk gives its last byte to the second.
        let mut moved_byte = chunks.clone();
        let mut first = moved_byte[0].to_vec();
        let mut second = vec![first.pop().unwrap()];
        second.extend_from_slice(&moved_byte[1]);
        moved_byte[0] = ProofChunkBytes::new(first).unwrap();
        moved_byte[1] = ProofChunkBytes::new(second).unwrap();
        assert_eq!(
            proof_from_chunks::<E>(&moved_byte),
            Err(ProofChunkError::NonCanonicalChunks)
        );

        // Not all of the chunks.
        assert_eq!(
            proof_from_chunks::<E>(&chunks[..chunks.len() - 1]),
            Err(ProofChunkError::NonCanonicalChunks)
        );
    }

    #[test]
    fn oversized_data_is_rejected() {
        let data = vec![0; MAX_PROOF_CHUNK_SIZE * TOTAL_PROOF_CHUNKS + 1];
        assert_eq!(
            split_into_chunks(&data),
            Err(ProofChunkError::ProofTooLarge {
                proof_size: data.len()
            })
        );
    }

    #[test]
    fn root_is_hash_tree_root_of_chunk_hashes() {
        let proof = proof(10_000);
        let leaves = FixedVector::<Hash256, TotalProofChunks>::new(
            compute_proof_chunks::<E>(&proof)
                .unwrap()
                .iter()
                .map(|chunk| Hash256::from(hash_fixed(chunk)))
                .collect(),
        )
        .unwrap();
        assert_eq!(
            compute_proof_chunks_root::<E>(&proof).unwrap(),
            leaves.tree_hash_root()
        );
    }

    #[test]
    fn root_commits_to_every_byte() {
        let proof = proof(10_000);
        let root = compute_proof_chunks_root::<E>(&proof).unwrap();
        for changed_byte in [0, 5_000, 9_999] {
            let mut bytes = proof.to_vec();
            bytes[changed_byte] ^= 1;
            let changed = AttestationProof::<E>::new(bytes).unwrap();
            assert_ne!(compute_proof_chunks_root::<E>(&changed).unwrap(), root);
        }
    }

    #[test]
    fn built_chunks_have_valid_inclusion_proofs() {
        let proof = proof(10_000);
        let (proof_chunks, root) = ProofChunk::build_proof_chunks::<E>(&proof).unwrap();
        let chunks = compute_proof_chunks::<E>(&proof).unwrap();

        assert_eq!(root, compute_proof_chunks_root::<E>(&proof).unwrap());
        assert_eq!(proof_chunks.len(), TOTAL_PROOF_CHUNKS);
        for (index, proof_chunk) in proof_chunks.iter().enumerate() {
            assert_eq!(proof_chunk.index, index as ProofChunkIndex);
            assert_eq!(proof_chunk.chunk, chunks[index]);
            assert!(proof_chunk.verify_inclusion_proof(root));
        }
    }

    #[test]
    fn tampered_chunks_fail_inclusion_proof() {
        let (proof_chunks, root) = ProofChunk::build_proof_chunks::<E>(&proof(10_000)).unwrap();

        let mut wrong_chunk = proof_chunks[5].clone();
        wrong_chunk.chunk = proof_chunks[6].chunk.clone();
        assert!(!wrong_chunk.verify_inclusion_proof(root));

        let mut wrong_index = proof_chunks[5].clone();
        wrong_index.index = 6;
        assert!(!wrong_index.verify_inclusion_proof(root));

        assert!(!proof_chunks[5].verify_inclusion_proof(Hash256::repeat_byte(9)));
    }

    #[test]
    fn max_ssz_len_is_length_of_largest_proof_chunk() {
        let proof_chunk = ProofChunk {
            index: 0,
            chunk: ProofChunkBytes::new(vec![0; MAX_PROOF_CHUNK_SIZE]).unwrap(),
            chunk_inclusion_proof: FixedVector::default(),
        };
        assert_eq!(proof_chunk.as_ssz_bytes().len(), ProofChunk::max_ssz_len());
    }

    #[test]
    fn aggregate_id_is_48_bytes() {
        let id = AggregateId {
            slot: Slot::new(5),
            aggregator_index: 9,
            header_root: Hash256::repeat_byte(1),
        };
        let bytes = id.as_ssz_bytes();
        assert_eq!(bytes.len(), 48);
        assert_eq!(AggregateId::from_ssz_bytes(&bytes).unwrap(), id);
    }

    #[test]
    fn metadata_is_16_bytes() {
        let metadata = ProofChunkMetadata {
            have: ProofChunkBitmap::new(),
            request: ProofChunkBitmap::new(),
        };
        assert_eq!(metadata.as_ssz_bytes().len(), 16);
    }

    /// The sizes the EIP states for mainnet.
    #[test]
    fn header_sizes_match_the_eip() {
        // A committee of 2,048 validators.
        assert_eq!(signed_header::<E>(2_048).as_ssz_bytes().len(), 2_843);

        assert_eq!(E::max_signed_aggregate_header_size(), 6_683);
        let largest = signed_header::<E>(
            <E as EthSpec>::MaxValidatorsPerCommittee::to_usize() * E::max_committees_per_slot_pq(),
        );
        assert_eq!(
            largest.as_ssz_bytes().len(),
            E::max_signed_aggregate_header_size()
        );
    }

    #[test]
    fn max_ssz_len_is_length_of_largest_piece() {
        assert_eq!(AggregatePiece::<E>::max_ssz_len(), 23_276);
        for with_header in [true, false] {
            let committee_size = <E as EthSpec>::MaxValidatorsPerCommittee::to_usize()
                * E::max_committees_per_slot_pq();
            let piece = AggregatePiece::<E> {
                signed_header: VariableList::new(
                    with_header
                        .then(|| signed_header::<E>(committee_size))
                        .into_iter()
                        .collect(),
                )
                .unwrap(),
                chunk: ProofChunk {
                    index: 63,
                    chunk: ProofChunkBytes::new(vec![0xff; MAX_PROOF_CHUNK_SIZE]).unwrap(),
                    chunk_inclusion_proof: FixedVector::default(),
                },
            };
            let bytes = piece.as_ssz_bytes();
            if with_header {
                assert_eq!(bytes.len(), AggregatePiece::<E>::max_ssz_len());
            }
            assert_eq!(AggregatePiece::<E>::from_ssz_bytes(&bytes).unwrap(), piece);
        }
    }

    /// The header is the `AggregateAndProof` of the PQ fork with the root in place of the proof,
    /// so its root depends on the root.
    #[test]
    fn header_root_commits_to_the_proof_chunks_root() {
        let header = signed_header::<E>(16).message;
        let mut other = header.clone();
        other.proof_chunks_root = Hash256::repeat_byte(4);
        assert_ne!(header.tree_hash_root(), other.tree_hash_root());
    }
}
