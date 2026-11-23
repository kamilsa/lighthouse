//! The channels to the aggregate dissemination services, and the lifecycle of the services.
//!
//! There is one `AggregateDisseminationService` per aggregate topic, i.e. per fork digest. The
//! channel to each of them is created at startup, for the current and every scheduled fork
//! digest, so the senders never change and are shared without a lock. Aggregates are thereby
//! published to the service of their topic directly, and the beacon processor reports what it
//! checked to it, without going through the network service.
//!
//! The network service only does what requires the swarm: it subscribes to the topics, and learns
//! which peers subscribed to them. It tells `AggregateDisseminationServices` about both, which
//! runs the service of a topic for as long as we are subscribed to it.

use super::aggregate::{
    AggregateDisseminationMessage, AggregateDisseminationService, AggregateOutcome, ForkDigest,
    HeaderRejection, NewAggregate,
};
use crate::NetworkBeaconProcessor;
use beacon_chain::BeaconChainTypes;
use beacon_chain::attestation_verification::HeaderVerifiedAggregate;
use lighthouse_network::PeerId;
use lighthouse_network::libp2p::swarm::ConnectionId;
use lighthouse_network::types::WaggleKind;
use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;
use tokio::sync::mpsc::{self, error::TrySendError};
use tokio::sync::oneshot;
use tracing::{debug, warn};
use types::{AggregateId, Epoch, EthSpec, ForkContext, Slot};
use waggle::handler::{PieceSender, TopicEvent};

/// The size of the message queue of each aggregate dissemination service: the aggregates to
/// publish, the results of the checks of the beacon processor, of which there are two per
/// aggregate, and the peers that subscribed to its topic.
const MESSAGE_QUEUE_SIZE: usize = 4_096;

type MessageSender<E> = mpsc::Sender<AggregateDisseminationMessage<E>>;
type MessageReceiver<E> = mpsc::Receiver<AggregateDisseminationMessage<E>>;
/// The fork digest of a topic, and the sender to its service.
type Topic<E> = (ForkDigest, MessageSender<E>);

/// Why a message did not reach an aggregate dissemination service.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AggregateDisseminationError {
    /// There is no topic for the fork digest: it is of a fork other than PQ, or of one that was
    /// already over when we started.
    NoTopic,
    /// The service of the topic ended, as we unsubscribed from the topic.
    Unsubscribed,
    /// The message queue of the service is full.
    QueueFull,
}

/// The senders to the aggregate dissemination services, of which there is one per topic, i.e. per
/// fork digest.
#[derive(Clone)]
pub struct AggregateDisseminationSenders<E: EthSpec> {
    /// The fork digest of each topic and the sender to its service, by the epoch the fork digest
    /// applies from. `None` for the fork digests that have no topic, so that their epochs are
    /// not routed to the topic of an earlier fork digest.
    topics: Arc<BTreeMap<Epoch, Option<Topic<E>>>>,
}

/// The receiving ends of `AggregateDisseminationSenders`, by the fork digest of their topic. Each
/// is handed to the service of its topic once we subscribe to it.
pub struct AggregateDisseminationReceivers<E: EthSpec> {
    receivers: HashMap<ForkDigest, MessageReceiver<E>>,
}

// Used by tests that are only built in release mode.
#[cfg(all(test, not(debug_assertions)))]
impl<E: EthSpec> AggregateDisseminationReceivers<E> {
    /// Returns the next message queued for the service of the topic of `fork_digest`, if any.
    pub(crate) fn next_message(
        &mut self,
        fork_digest: ForkDigest,
    ) -> Option<AggregateDisseminationMessage<E>> {
        self.receivers.get_mut(&fork_digest)?.try_recv().ok()
    }
}

impl<E: EthSpec> AggregateDisseminationSenders<E> {
    /// Creates the channels to the services of the aggregate topics of the current and the
    /// scheduled fork digests. These are all the topics we will ever subscribe to, as we never
    /// subscribe to the topics of forks that are over.
    pub fn new(fork_context: &ForkContext) -> (Self, AggregateDisseminationReceivers<E>) {
        let spec = &fork_context.spec;
        let current_fork_epoch = fork_context.current_fork_epoch();

        let mut topics = BTreeMap::new();
        let mut receivers = HashMap::new();
        for epoch in spec.all_digest_epochs() {
            if epoch < current_fork_epoch {
                continue;
            }
            if !WaggleKind::BeaconAggregateAndProof.exists_at(spec.fork_name_at_epoch(epoch)) {
                topics.insert(epoch, None);
                continue;
            }
            let fork_digest = fork_context.context_bytes(epoch);
            let (sender, receiver) = mpsc::channel(MESSAGE_QUEUE_SIZE);
            topics.insert(epoch, Some((fork_digest, sender)));
            receivers.insert(fork_digest, receiver);
        }

        (
            Self {
                topics: Arc::new(topics),
            },
            AggregateDisseminationReceivers { receivers },
        )
    }

    /// Returns senders without any topic, which drop every message.
    pub fn disabled() -> Self {
        Self {
            topics: Arc::new(BTreeMap::new()),
        }
    }

    /// Returns the sender to the service of the topic that the aggregates of `slot` are
    /// disseminated on, which is the one of the fork digest at the epoch of the slot.
    fn sender_at(&self, slot: Slot) -> Result<&MessageSender<E>, AggregateDisseminationError> {
        let epoch = slot.epoch(E::slots_per_epoch());
        // The topics of the fork digests before the first one are missing, so this finds no topic
        // for their epochs, rather than the one of another fork digest.
        self.topics
            .range(..=epoch)
            .next_back()
            .and_then(|(_, topic)| topic.as_ref())
            .map(|(_, sender)| sender)
            .ok_or(AggregateDisseminationError::NoTopic)
    }

    /// Hands `aggregate`, the complete aggregate of a local aggregator, to the service of the
    /// topic it is disseminated on.
    pub fn publish(&self, aggregate: NewAggregate<E>) -> Result<(), AggregateDisseminationError> {
        let sender = self.sender_at(aggregate.header.id().slot)?;
        try_send(
            sender,
            AggregateDisseminationMessage::NewAggregate(aggregate),
        )
    }

    /// Tells the service tracking the aggregate `id` what became of the header `peer_id` sent.
    pub(crate) fn header_verified(
        &self,
        id: AggregateId,
        peer_id: PeerId,
        result: Result<Arc<HeaderVerifiedAggregate<E>>, HeaderRejection>,
    ) -> Result<(), AggregateDisseminationError> {
        try_send(
            self.sender_at(id.slot)?,
            AggregateDisseminationMessage::HeaderVerified {
                id,
                peer_id,
                result,
            },
        )
    }

    /// Tells the service tracking the aggregate `id` what became of the complete aggregate.
    pub(crate) fn aggregate_verified(
        &self,
        id: AggregateId,
        outcome: AggregateOutcome,
    ) -> Result<(), AggregateDisseminationError> {
        try_send(
            self.sender_at(id.slot)?,
            AggregateDisseminationMessage::AggregateVerified { id, outcome },
        )
    }

    /// Sends `message` to the service of the topic of `fork_digest`.
    fn send(
        &self,
        fork_digest: ForkDigest,
        message: AggregateDisseminationMessage<E>,
    ) -> Result<(), AggregateDisseminationError> {
        let (_, sender) = self
            .topics
            .values()
            .flatten()
            .find(|(topic_fork_digest, _)| *topic_fork_digest == fork_digest)
            .ok_or(AggregateDisseminationError::NoTopic)?;
        try_send(sender, message)
    }
}

fn try_send<E: EthSpec>(
    sender: &MessageSender<E>,
    message: AggregateDisseminationMessage<E>,
) -> Result<(), AggregateDisseminationError> {
    sender.try_send(message).map_err(|error| match error {
        TrySendError::Closed(_) => AggregateDisseminationError::Unsubscribed,
        TrySendError::Full(_) => {
            warn!("Aggregate dissemination queue is full");
            AggregateDisseminationError::QueueFull
        }
    })
}

/// A topic we did not subscribe to yet, so its service is not running.
struct PendingTopic<E: EthSpec> {
    /// Handed to the service once it starts.
    message_recv: MessageReceiver<E>,
    /// The peers that subscribed to the topic already, which they may do before us ahead of a
    /// fork, each with the connection it subscribed on.
    ///
    /// Kept here rather than queued for the service, as nothing drains its queue yet: a peer
    /// could fill it by subscribing over and over, and we would miss the peers subscribing after.
    peers: HashMap<PeerId, (ConnectionId, PieceSender)>,
}

/// Runs the `AggregateDisseminationService` of each aggregate topic for as long as we are
/// subscribed to the topic.
///
/// Owned by the network service, which tells us when it subscribed to a topic, when a peer did,
/// and which topics to unsubscribe from.
pub struct AggregateDisseminationServices<T: BeaconChainTypes> {
    senders: AggregateDisseminationSenders<T::EthSpec>,
    /// The topics we did not subscribe to yet, by fork digest.
    pending: HashMap<ForkDigest, PendingTopic<T::EthSpec>>,
    /// The topics we are subscribed to, by fork digest. Dropping the sender of a topic ends its
    /// service, which unsubscribes from the topic.
    ///
    /// This is not a message to the service, as a full queue must not keep us subscribed.
    subscribed: HashMap<ForkDigest, oneshot::Sender<()>>,
    network_beacon_processor: Arc<NetworkBeaconProcessor<T>>,
}

impl<T: BeaconChainTypes> AggregateDisseminationServices<T> {
    pub fn new(
        senders: AggregateDisseminationSenders<T::EthSpec>,
        receivers: AggregateDisseminationReceivers<T::EthSpec>,
        network_beacon_processor: Arc<NetworkBeaconProcessor<T>>,
    ) -> Self {
        let pending = receivers
            .receivers
            .into_iter()
            .map(|(fork_digest, message_recv)| {
                let topic = PendingTopic {
                    message_recv,
                    peers: HashMap::new(),
                };
                (fork_digest, topic)
            })
            .collect();
        Self {
            senders,
            pending,
            subscribed: HashMap::new(),
            network_beacon_processor,
        }
    }

    /// Starts the service of the topic of `fork_digest`, which we subscribed to. The events of the
    /// topic arrive on `topic_events`, and dropping it unsubscribes.
    pub fn subscribed(
        &mut self,
        fork_digest: ForkDigest,
        topic_events: async_channel::Receiver<TopicEvent>,
    ) {
        let Some(topic) = self.pending.remove(&fork_digest) else {
            // We unsubscribe again by dropping `topic_events`.
            warn!(
                fork_digest = hex::encode(fork_digest),
                "No aggregate dissemination service to start for topic"
            );
            return;
        };
        let (unsubscribe_send, unsubscribe_recv) = oneshot::channel();
        AggregateDisseminationService::spawn(
            fork_digest,
            topic.message_recv,
            topic_events,
            unsubscribe_recv,
            topic.peers,
            self.network_beacon_processor.clone(),
        );
        self.subscribed.insert(fork_digest, unsubscribe_send);
    }

    /// Records that `peer_id` subscribed to the topic of `fork_digest` on the connection
    /// `connection_id`. Pieces queued on `sender` are sent to the peer.
    pub fn peer_subscribed(
        &mut self,
        fork_digest: ForkDigest,
        peer_id: PeerId,
        connection_id: ConnectionId,
        sender: PieceSender,
    ) {
        if let Some(topic) = self.pending.get_mut(&fork_digest) {
            // Forget the peers whose subscription ended since, so that we remember no more peers
            // than are connected.
            topic.peers.retain(|_, (_, sender)| !sender.is_closed());
            // Keep the subscription on the newest connection of the peer, like the service does.
            if topic
                .peers
                .get(&peer_id)
                .is_none_or(|(known, _)| *known <= connection_id)
            {
                topic.peers.insert(peer_id, (connection_id, sender));
            }
            return;
        }
        // Peers may subscribe to topics we have none for, or unsubscribed from. Dropping `sender`
        // ends their subscription.
        if let Err(error) = self.senders.send(
            fork_digest,
            AggregateDisseminationMessage::PeerSubscribed {
                peer_id,
                connection_id,
                sender,
            },
        ) {
            debug!(
                ?error,
                %peer_id,
                fork_digest = hex::encode(fork_digest),
                "Ignoring subscription to aggregate topic"
            );
        }
    }

    /// Unsubscribes from the topics whose fork digest is not in `fork_digests`, by ending their
    /// services.
    pub fn unsubscribe_except(&mut self, fork_digests: &[ForkDigest]) {
        self.subscribed
            .retain(|fork_digest, _| fork_digests.contains(fork_digest));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use types::{BlobParameters, BlobSchedule, ForkName, Hash256, MainnetEthSpec};

    type E = MainnetEthSpec;

    /// The epoch PQ starts at, and with it the first fork digest with an aggregate topic.
    const PQ_EPOCH: u64 = 10;
    /// The epoch the blob parameters change at, and with them the fork digest.
    const BPO_EPOCH: u64 = 20;

    /// Returns the fork context of a chain at `current_epoch`, with Gloas from genesis.
    fn fork_context(current_epoch: u64) -> ForkContext {
        let mut spec = ForkName::Gloas.make_genesis_spec(E::default_spec());
        spec.pq_fork_epoch = Some(Epoch::new(PQ_EPOCH));
        spec.blob_schedule = BlobSchedule::new(vec![BlobParameters {
            epoch: Epoch::new(BPO_EPOCH),
            max_blobs_per_block: 12,
        }]);
        ForkContext::new::<E>(slot(current_epoch), Hash256::repeat_byte(1), &spec)
    }

    fn slot(epoch: u64) -> Slot {
        Epoch::new(epoch).start_slot(E::slots_per_epoch())
    }

    /// Returns the ID of an aggregate of the first slot of `epoch`.
    fn id(epoch: u64) -> AggregateId {
        AggregateId {
            slot: slot(epoch),
            aggregator_index: 3,
            header_root: Hash256::repeat_byte(2),
        }
    }

    /// Reports the outcome of the checks of an aggregate of the first slot of `epoch`.
    fn report(
        senders: &AggregateDisseminationSenders<E>,
        epoch: u64,
    ) -> Result<(), AggregateDisseminationError> {
        senders.aggregate_verified(id(epoch), AggregateOutcome::Valid)
    }

    /// Returns the slots of the aggregates whose outcome is queued for the service of the topic
    /// of `fork_digest`.
    fn queued_outcomes(
        receivers: &mut AggregateDisseminationReceivers<E>,
        fork_digest: ForkDigest,
    ) -> Vec<Slot> {
        let receiver = receivers.receivers.get_mut(&fork_digest).unwrap();
        let mut slots = vec![];
        while let Ok(message) = receiver.try_recv() {
            match message {
                AggregateDisseminationMessage::AggregateVerified { id, .. } => slots.push(id.slot),
                _ => panic!("unexpected message"),
            }
        }
        slots
    }

    #[test]
    fn messages_are_routed_by_the_fork_digest_at_the_slot_of_the_aggregate() {
        let fork_context = fork_context(0);
        let pq_fork_digest = fork_context.context_bytes(Epoch::new(PQ_EPOCH));
        let bpo_fork_digest = fork_context.context_bytes(Epoch::new(BPO_EPOCH));
        assert_ne!(pq_fork_digest, bpo_fork_digest);
        let (senders, mut receivers) = AggregateDisseminationSenders::<E>::new(&fork_context);

        // Gloas has no aggregate topic.
        assert_eq!(receivers.receivers.len(), 2);
        assert_eq!(
            report(&senders, PQ_EPOCH - 1),
            Err(AggregateDisseminationError::NoTopic)
        );

        for epoch in [PQ_EPOCH, BPO_EPOCH - 1, BPO_EPOCH, BPO_EPOCH + 5] {
            assert_eq!(report(&senders, epoch), Ok(()));
        }
        assert_eq!(
            queued_outcomes(&mut receivers, pq_fork_digest),
            vec![slot(PQ_EPOCH), slot(BPO_EPOCH - 1)]
        );
        assert_eq!(
            queued_outcomes(&mut receivers, bpo_fork_digest),
            vec![slot(BPO_EPOCH), slot(BPO_EPOCH + 5)]
        );

        // The service of a topic drops its receiver when we unsubscribe from the topic.
        receivers.receivers.remove(&pq_fork_digest);
        assert_eq!(
            report(&senders, PQ_EPOCH),
            Err(AggregateDisseminationError::Unsubscribed)
        );
        assert_eq!(report(&senders, BPO_EPOCH), Ok(()));
    }

    #[test]
    fn fork_digests_that_are_over_have_no_topic() {
        let fork_context = fork_context(BPO_EPOCH + 5);
        let bpo_fork_digest = fork_context.context_bytes(Epoch::new(BPO_EPOCH));
        let (senders, mut receivers) = AggregateDisseminationSenders::<E>::new(&fork_context);

        assert_eq!(
            receivers.receivers.keys().collect::<Vec<_>>(),
            vec![&bpo_fork_digest]
        );
        // The aggregate is not routed to the topic of another fork digest.
        assert_eq!(
            report(&senders, BPO_EPOCH - 1),
            Err(AggregateDisseminationError::NoTopic)
        );
        assert_eq!(report(&senders, BPO_EPOCH + 5), Ok(()));
        assert_eq!(
            queued_outcomes(&mut receivers, bpo_fork_digest),
            vec![slot(BPO_EPOCH + 5)]
        );
    }

    /// Heze orders after PQ, but builds on Gloas, and has no aggregate topic. Its epochs are not
    /// routed to the topic of the PQ fork digest before it.
    #[test]
    fn forks_after_pq_without_a_topic_are_not_routed_to_the_pq_topic() {
        let mut spec = ForkName::Gloas.make_genesis_spec(E::default_spec());
        spec.pq_fork_epoch = Some(Epoch::new(PQ_EPOCH));
        spec.heze_fork_epoch = Some(Epoch::new(BPO_EPOCH));
        let fork_context = ForkContext::new::<E>(slot(0), Hash256::repeat_byte(1), &spec);
        // Only meaningful if the schedule is one the spec allows.
        if spec.fork_name_at_epoch(Epoch::new(BPO_EPOCH)) != ForkName::Heze {
            return;
        }
        let (senders, _receivers) = AggregateDisseminationSenders::<E>::new(&fork_context);

        assert_eq!(report(&senders, PQ_EPOCH), Ok(()));
        assert_eq!(
            report(&senders, BPO_EPOCH),
            Err(AggregateDisseminationError::NoTopic)
        );
    }

    #[test]
    fn disabled_senders_have_no_topic() {
        assert_eq!(
            report(&AggregateDisseminationSenders::<E>::disabled(), PQ_EPOCH),
            Err(AggregateDisseminationError::NoTopic)
        );
    }
}
