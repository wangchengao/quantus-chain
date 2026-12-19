// SPDX-License-Identifier: MIT

use futures::StreamExt;
use litep2p::{
	config::ConfigBuilder,
	protocol::request_response::{self, DialOptions, RequestResponseEvent, RequestResponseHandle},
	transport::tcp::config::Config as TcpConfig,
	Litep2p, Litep2pEvent,
};
use std::time::Duration;

const SYNC: &str = "/0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef/sync/2";
const LEGACY: &str = "/quantus/sync/2";

fn node(legacy_only: bool) -> (Litep2p, RequestResponseHandle) {
	let protocol = if legacy_only {
		request_response::ConfigBuilder::new(LEGACY.into())
	} else {
		request_response::ConfigBuilder::new(SYNC.into()).with_fallback_names(vec![LEGACY.into()])
	};
	let (config, handle) = protocol.with_max_size(4096).build();
	let config = ConfigBuilder::new()
		.with_tcp(TcpConfig {
			listen_addresses: vec!["/ip4/127.0.0.1/tcp/0".parse().unwrap()],
			reuse_port: false,
			nodelay: true,
			..Default::default()
		})
		.with_request_response_protocol(config)
		.build();
	(Litep2p::new(config).unwrap(), handle)
}

async fn round_trips(legacy_only: bool) {
	let (mut client, mut outbound) = node(false);
	let (mut server, mut inbound) = node(legacy_only);
	let client_id = *client.local_peer_id();
	let server_id = *server.local_peer_id();
	let addr = server.listen_addresses().next().unwrap().clone();
	client.dial_address(addr).await.unwrap();
	let (dialed, accepted) = tokio::join!(client.next_event(), server.next_event());
	assert!(
		matches!(dialed, Some(Litep2pEvent::ConnectionEstablished { peer, .. }) if peer == server_id)
	);
	assert!(
		matches!(accepted, Some(Litep2pEvent::ConnectionEstablished { peer, .. }) if peer == client_id)
	);

	let sent = client.bandwidth_sink();
	let received = server.bandwidth_sink();
	let exchanges = async {
		// Cold negotiation followed by requests on the same TCP connection. Include
		// both varint prefix lengths and a normal 46-byte block request size.
		let mut expected_bytes = 0;
		for (index, len) in [46, 46, 127, 128, 256, 257, 46].into_iter().enumerate() {
			let payload = vec![index as u8; len];
			let request_id = outbound
				.send_request(server_id, payload.clone(), DialOptions::Reject)
				.await
				.unwrap();
			let event = inbound.next().await.unwrap();
			let RequestResponseEvent::RequestReceived {
				peer,
				request_id: inbound_id,
				request,
				fallback,
			} = event
			else {
				panic!("unexpected server event {event:?}");
			};
			assert_eq!(peer, client_id);
			assert_eq!(fallback, None);
			assert_eq!(request, payload);

			let response = vec![0xa0 + index as u8; 320];
			inbound.send_response(inbound_id, response.clone());
			assert_eq!(
				outbound.next().await,
				Some(RequestResponseEvent::ResponseReceived {
					peer: server_id,
					request_id,
					response,
					fallback: legacy_only.then(|| LEGACY.into()),
				})
			);

			// A second frame on the same substream need not produce a second
			// RequestReceived event. Check the byte count on the sender as well.
			expected_bytes += len + if len < 128 { 1 } else { 2 };
			assert_eq!(sent.outbound(), expected_bytes);
			assert_eq!(received.inbound(), expected_bytes);
		}
	};
	tokio::select! {
		() = exchanges => {},
		event = client.next_event() => panic!("unexpected client transport event {event:?}"),
		event = server.next_event() => panic!("unexpected server transport event {event:?}"),
	}
}

#[tokio::test]
async fn sync_requests_are_sent_once_on_cold_and_warm_tcp() {
	tokio::time::timeout(Duration::from_secs(15), round_trips(false)).await.unwrap();
}

#[tokio::test]
async fn legacy_only_peer_uses_the_negotiated_fallback_on_every_request() {
	tokio::time::timeout(Duration::from_secs(15), round_trips(true)).await.unwrap();
}
