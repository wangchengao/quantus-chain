//! Pipeline the first request on a previously confirmed TCP substream protocol.
//! The underlying connection, authentication and response handling are unchanged.

use crate::{
	codec::ProtocolCodec,
	error::{NegotiationError, SubstreamError},
	multistream_select::{dialer_select_proto, Version},
	substream::Substream,
	yamux, BandwidthSink,
};
use bytes::Bytes;
use futures::{AsyncRead, AsyncWrite};
use std::{
	sync::{
		atomic::{AtomicU8, Ordering},
		Arc,
	},
	time::Duration,
};
use tokio_util::compat::FuturesAsyncReadCompatExt;

const COLD: u8 = 0;
const READY: u8 = 1;
const DISABLED: u8 = 2;

/// Shared by concurrent opens of the same protocol on *one* connection.
#[derive(Clone, Default)]
pub(super) struct Capability(Arc<AtomicU8>);

impl Capability {
	pub(super) fn observe(&self, primary: bool) {
		if primary {
			// A late, successful V1 negotiation must not undo a previous failure.
			let _ = self.0.compare_exchange(COLD, READY, Ordering::Relaxed, Ordering::Relaxed);
		} else {
			self.0.store(DISABLED, Ordering::Relaxed);
		}
	}

	fn ready(&self) -> bool {
		self.0.load(Ordering::Relaxed) == READY
	}
}

pub(super) struct EarlyRequest {
	pub(super) capability: Capability,
	frame: Bytes,
	max_size: Option<usize>,
	bandwidth: BandwidthSink,
}

impl EarlyRequest {
	pub(super) fn new(
		frame: Bytes,
		codec: ProtocolCodec,
		capability: Capability,
		bandwidth: BandwidthSink,
	) -> Option<Self> {
		let ProtocolCodec::UnsignedVarint(max_size) = codec else { return None };
		if max_size.is_some_and(|max| frame.len() > max) {
			return None;
		}
		Some(Self { capability, frame, max_size, bandwidth })
	}

	pub(super) async fn try_send(
		&self,
		control: &mut yamux::Control,
		protocol: &str,
		timeout: Duration,
	) -> Option<yamux::Stream> {
		if !self.capability.ready() {
			return None;
		}

		// The caller retains its original deadline. Leave time for one regular V1 open.
		let budget = (timeout / 2).min(Duration::from_secs(2));
		let attempt = async {
			let stream =
				control.open_stream().await.map_err(|_| SubstreamError::ConnectionClosed)?;
			self.negotiate(stream, protocol).await
		};
		match tokio::time::timeout(budget, attempt).await {
			Ok(Ok(stream)) => Some(stream),
			_ => {
				self.capability.observe(false);
				tracing::debug!(%protocol, "early request unconfirmed, reverting to V1");
				None
			},
		}
	}

	async fn negotiate<S: AsyncRead + AsyncWrite + Unpin>(
		&self,
		stream: S,
		protocol: &str,
	) -> Result<S, SubstreamError> {
		// A fallback list would force V1Lazy to wait for a round trip. Only the
		// already negotiated primary name is eligible for the first flight.
		let (_, mut io) = dialer_select_proto(stream, [protocol], Version::V1Lazy)
			.await
			.map_err(NegotiationError::from)?;
		Substream::send_unsigned_varint_payload(
			&mut (&mut io).compat(),
			self.frame.clone(),
			self.max_size,
		)
		.await?;
		let len = self.frame.len();
		let mut buf = unsigned_varint::encode::usize_buffer();
		self.bandwidth
			.increase_outbound(len + unsigned_varint::encode::usize(len, &mut buf).len());

		// Keep the negotiation wrapper until it consumes and validates the reply.
		// No retry after this point, even if the subsequent block response times out.
		Ok(io.complete().await.map_err(NegotiationError::from)?.inner())
	}
}
