#![cfg(test)]
use crate::common::{self, Protocol, fork_context, spec_with_all_forks_enabled};
use lighthouse_network::NetworkEvent;
use lighthouse_network::service::max_waggle_message_size;
use lighthouse_network::types::{WaggleKind, WaggleTopic};
use std::sync::Arc;
use std::time::Duration;
use tokio::runtime::Runtime;
use types::{AggregatePiece, ForkName, Spec};
use waggle::handler::{ObjectPieces, TopicEvent};

type E = Spec;

/// Two nodes that subscribe to the aggregate topic of the PQ fork digest exchange pieces on it:
/// each is told of the subscription of the other, with the sender to queue pieces on, and
/// receives what the other queued as events of the topic.
#[test]
fn pieces_are_delivered_on_the_aggregate_topic() {
    let rt = Arc::new(Runtime::new().unwrap());
    let spec = Arc::new(spec_with_all_forks_enabled());

    rt.block_on(async {
        let (mut sender, mut receiver) = common::build_node_pair(
            Arc::downgrade(&rt),
            ForkName::Pq,
            spec.clone(),
            Protocol::Tcp,
            false,
            None,
        )
        .await;

        let fork_digest = fork_context(ForkName::Pq, &spec).current_fork_digest();
        let topic = WaggleTopic::new(WaggleKind::BeaconAggregateAndProof, fork_digest);
        let _sender_events = sender.subscribe_waggle(topic.clone()).unwrap();
        // A topic is subscribed to once.
        assert!(sender.subscribe_waggle(topic.clone()).is_none());
        let receiver_events = receiver.subscribe_waggle(topic.clone()).unwrap();

        // A message as large as one carrying the largest piece, which snappy does not compress.
        let largest_piece = AggregatePiece::<E>::max_ssz_len();
        assert!(max_waggle_message_size::<E>() > largest_piece);
        let message = ObjectPieces {
            object_id: vec![1; 48].into(),
            metadata: Some(vec![2; 16].into()),
            pieces: Some(
                (0..largest_piece)
                    .map(|i| (i % 251) as u8)
                    .collect::<Vec<_>>()
                    .into(),
            ),
        };

        let sender_future = async {
            // Dropping the sender of a subscription ends it, so keep it.
            let mut piece_senders = vec![];
            loop {
                if let NetworkEvent::WaggleSubscribe {
                    topic: subscribed_topic,
                    sender: piece_sender,
                    ..
                } = sender.next_event().await
                {
                    assert_eq!(subscribed_topic, topic);
                    piece_sender.try_send(message.clone()).unwrap();
                    piece_senders.push(piece_sender);
                }
            }
        };
        let receiver_future = async {
            let mut piece_senders = vec![];
            loop {
                if let NetworkEvent::WaggleSubscribe {
                    sender: piece_sender,
                    ..
                } = receiver.next_event().await
                {
                    piece_senders.push(piece_sender);
                }
            }
        };
        let received = async {
            let mut opened = false;
            loop {
                match receiver_events.recv().await.unwrap() {
                    TopicEvent::Opened { .. } => opened = true,
                    TopicEvent::Pieces { pieces, .. } => {
                        // Our subscription stream is reported before what arrives on it.
                        assert!(opened);
                        return pieces;
                    }
                    TopicEvent::Closed { .. } => panic!("the subscription should stay open"),
                }
            }
        };

        tokio::select! {
            _ = sender_future => unreachable!(),
            _ = receiver_future => unreachable!(),
            pieces = received => {
                assert_eq!(pieces.object_id, message.object_id);
                assert_eq!(pieces.metadata, message.metadata);
                assert_eq!(pieces.pieces, message.pieces);
            }
            _ = tokio::time::sleep(Duration::from_secs(30)) => {
                panic!("the piece should be delivered")
            }
        }
    })
}

/// Peers may only subscribe to the waggle topics of the forks that have them: a subscription to
/// the aggregate topic under a fork digest of a fork without it is refused.
#[test]
fn topics_of_forks_without_them_are_not_subscribable() {
    let rt = Arc::new(Runtime::new().unwrap());
    let spec = Arc::new(spec_with_all_forks_enabled());

    rt.block_on(async {
        let (mut sender, mut receiver) = common::build_node_pair(
            Arc::downgrade(&rt),
            ForkName::Pq,
            spec.clone(),
            Protocol::Tcp,
            false,
            None,
        )
        .await;

        // Gloas aggregates are on gossipsub.
        let fork_digest = fork_context(ForkName::Gloas, &spec).current_fork_digest();
        let topic = WaggleTopic::new(WaggleKind::BeaconAggregateAndProof, fork_digest);
        let _receiver_events = receiver.subscribe_waggle(topic).unwrap();

        let connected = std::cell::Cell::new(false);
        let sender_future = async {
            loop {
                match sender.next_event().await {
                    NetworkEvent::WaggleSubscribe { topic, .. } => {
                        panic!("subscription to {topic} should be refused")
                    }
                    NetworkEvent::PeerConnectedOutgoing(_) => connected.set(true),
                    _ => {}
                }
            }
        };
        let receiver_future = async {
            loop {
                receiver.next_event().await;
            }
        };

        tokio::select! {
            _ = sender_future => unreachable!(),
            _ = receiver_future => unreachable!(),
            // Long enough for the nodes to connect and the subscription to be made.
            _ = tokio::time::sleep(Duration::from_secs(5)) => {}
        }
        assert!(connected.get(), "the nodes should have connected");
    })
}
