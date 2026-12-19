// SPDX-License-Identifier: MIT

use super::*;
use crate::{codec::ProtocolCodec, yamux};
use futures::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::mpsc;

const PRIMARY: &str = "/0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef/sync/2";
const LEGACY: &str = "/quantus/sync/2";
const HEADER: &[u8] = b"\x13/multistream/1.0.0\n";

fn pair() -> (yamux::Control, mpsc::Receiver<yamux::Stream>) {
	let (a, b) = tokio::io::duplex(8192);
	let (client, mut dial) = yamux::Control::new(yamux::Connection::new(
		a.compat(),
		Default::default(),
		yamux::Mode::Client,
	));
	let (server, mut listen) = yamux::Control::new(yamux::Connection::new(
		b.compat(),
		Default::default(),
		yamux::Mode::Server,
	));
	let (tx, rx) = mpsc::channel(4);
	tokio::spawn(async move { while dial.next().await.is_some() {} });
	tokio::spawn(async move {
		let _server = server;
		while let Some(Ok(s)) = listen.next().await {
			if tx.send(s).await.is_err() {
				break;
			}
		}
	});
	(client, rx)
}

async fn open(control: yamux::Control, capability: Capability) -> NegotiatedSubstream {
	let early = EarlyRequest::new(
		bytes::Bytes::from_static(b"abc"),
		ProtocolCodec::UnsignedVarint(Some(256)),
		capability,
		BandwidthSink::new(),
	);
	TcpConnection::open_substream(
		control,
		SubstreamId::new(),
		Permit::new(mpsc::channel(1).0),
		SubstreamKeepAlive::Yes,
		PRIMARY.into(),
		vec![LEGACY.into()],
		Duration::from_millis(500),
		early,
	)
	.await
	.unwrap()
}

async fn read_first_flight(stream: &mut yamux::Stream) -> Vec<u8> {
	let mut proposal = HEADER.to_vec();
	proposal.push((PRIMARY.len() + 1) as u8);
	proposal.extend_from_slice(PRIMARY.as_bytes());
	proposal.push(b'\n');
	let mut frame = vec![0; proposal.len() + 4];
	stream.read_exact(&mut frame).await.unwrap();
	assert_eq!(&frame[..proposal.len()], proposal);
	assert_eq!(&frame[proposal.len()..], b"\x03abc");
	proposal
}

#[tokio::test]
async fn early_request_waits_for_confirmation_but_pipelines_the_body() {
	let (control, mut incoming) = pair();
	let capability = Capability::default();
	let server = async {
		let stream = incoming.recv().await.unwrap();
		let (_, _cold) = listener_select_proto(stream, [PRIMARY]).await.unwrap();
		let mut stream = incoming.recv().await.unwrap();
		// Withhold confirmation until the request has already arrived.
		let mut response = read_first_flight(&mut stream).await;
		response.extend_from_slice(b"\x02ok");
		stream.write_all(&response).await.unwrap();
		stream.flush().await.unwrap();
		stream
	};
	let client = async {
		assert!(!open(control.clone(), capability.clone()).await.request_sent);
		let mut hot = open(control.clone(), capability).await;
		assert!(hot.request_sent);
		let mut response = [0; 3];
		hot.io.read_exact(&mut response).await.unwrap();
		assert_eq!(&response, b"\x02ok");
	};
	tokio::time::timeout(Duration::from_secs(3), async { tokio::join!(server, client) })
		.await
		.unwrap();
}

async fn fallback(reject: bool) {
	let (control, mut incoming) = pair();
	let capability = Capability::default();
	capability.observe(true);
	let server = async {
		let mut stream = incoming.recv().await.unwrap();
		read_first_flight(&mut stream).await;
		if reject {
			stream.write_all(HEADER).await.unwrap();
			stream.write_all(b"\x03na\n").await.unwrap();
			stream.flush().await.unwrap();
		}
		let retry = incoming.recv().await.unwrap();
		let (_, legacy) = listener_select_proto(retry, [LEGACY]).await.unwrap();
		let next = incoming.recv().await.unwrap();
		let (_, main) = listener_select_proto(next, [PRIMARY]).await.unwrap();
		(legacy, main)
	};
	let client = async {
		let retry = open(control.clone(), capability.clone()).await;
		assert!(!retry.request_sent);
		assert_eq!(&*retry.protocol, LEGACY);
		// A late normal negotiation from a concurrent cold open cannot re-enable it.
		capability.observe(true);
		let next = open(control.clone(), capability).await;
		assert!(!next.request_sent);
		assert_eq!(&*next.protocol, PRIMARY);
	};
	tokio::time::timeout(Duration::from_secs(3), async { tokio::join!(server, client) })
		.await
		.unwrap();
}

#[tokio::test]
async fn early_request_rejection_reopens_with_legacy_and_disables_pipeline() {
	fallback(true).await;
}

#[tokio::test]
async fn early_request_timeout_reopens_with_legacy_and_disables_pipeline() {
	fallback(false).await;
}
