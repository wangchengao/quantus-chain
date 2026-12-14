// This file is part of Substrate.

// Copyright (C) Parity Technologies (UK) Ltd.
// SPDX-License-Identifier: GPL-3.0-or-later WITH Classpath-exception-2.0

// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU General Public License as published by
// the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.

// This program is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
// GNU General Public License for more details.

// You should have received a copy of the GNU General Public License
// along with this program. If not, see <https://www.gnu.org/licenses/>.

// use client directly; QPowAlgorithm removed
use crate::LOG_TARGET;
use futures::{
	prelude::*,
	task::{Context, Poll},
};
use futures_timer::Delay;
use log::*;
use parking_lot::Mutex;
use primitive_types::{H256, U512};
use sc_client_api::ImportNotifications;
use sc_consensus::{BlockImportParams, BoxBlockImport, ImportResult, StateAction, StorageChanges};
use sp_api::ProvideRuntimeApi;
use sp_blockchain::HeaderBackend;
use sp_consensus::{BlockOrigin, Proposal};
use sp_consensus_qpow::{QPoWApi, Seal, POW_ENGINE_ID};
use sp_runtime::{
	traits::{Block as BlockT, Header as HeaderT},
	DigestItem,
};
use std::{
	pin::Pin,
	sync::{
		atomic::{AtomicBool, AtomicUsize, Ordering},
		Arc,
	},
	time::Duration,
};

/// Mining metadata. This is the information needed to start an actual mining loop.
#[derive(Clone, Eq, PartialEq)]
pub struct MiningMetadata<H, D> {
	/// Currently known best hash which the pre-hash is built on.
	pub best_hash: H,
	/// Mining pre-hash.
	pub pre_hash: H,
	/// Rewards preimage (32 bytes) - stored in block headers, hashed to derive wormhole address.
	pub rewards_preimage: [u8; 32],
	/// Mining target difficulty.
	pub difficulty: D,
}

/// A block template: a fully built block proposal awaiting a seal, together with
/// the metadata miners need to search for that seal.
pub struct BlockTemplate<Block: BlockT, Proof> {
	/// Mining metadata.
	pub metadata: MiningMetadata<Block::Hash, U512>,
	/// Mining proposal.
	pub proposal: Proposal<Block, Proof>,
}

/// Bound the number of complete proposals, including their storage changes. At
/// capacity we keep mining the last template, rather than invalidating issued
/// jobs. A parent change always bypasses this limit. The worst case snapshot
/// also fits a v2 miner frame (covered by the node's wire test).
pub const MAX_PARENT_TEMPLATES: usize = 9;

/// An atomic snapshot for a newly connected or already mining client.
pub struct ExternalJob {
	pub id: u32,
	pub metadata: MiningMetadata<H256, U512>,
	pub retained: Vec<(u32, H256)>,
}

struct Entry<T> {
	id: Option<u32>,
	metadata: MiningMetadata<H256, U512>,
	proposal: T,
}

/// Only exposed work needs to survive another build. The tail is the
/// current template and can be replaced freely until an id is issued.
struct Templates<T> {
	entries: Vec<Entry<T>>,
	next_id: u32,
	importing: Option<H256>,
}

impl<T> Templates<T> {
	fn new() -> Self {
		Self { entries: Vec::new(), next_id: 1, importing: None }
	}

	fn clear(&mut self) {
		self.entries.clear();
		self.importing = None;
	}

	fn best_hash(&self) -> Option<H256> {
		self.entries.last().map(|e| e.metadata.best_hash)
	}

	fn can_build(&self, parent: H256) -> bool {
		self.importing != Some(parent) &&
			(self.best_hash() != Some(parent) || self.entries.len() < MAX_PARENT_TEMPLATES)
	}

	fn publish(&mut self, metadata: MiningMetadata<H256, U512>, proposal: T) -> bool {
		let parent = metadata.best_hash;
		if !self.can_build(parent) {
			return false;
		}
		if self.best_hash() != Some(parent) {
			self.clear();
		}
		if self.entries.iter().any(|e| e.metadata.pre_hash == metadata.pre_hash) {
			return false;
		}
		if self.entries.last().is_some_and(|e| e.id.is_none()) {
			self.entries.pop();
		}
		self.entries.push(Entry { id: None, metadata, proposal });
		true
	}

	fn issue(&mut self, best: H256) -> Option<ExternalJob> {
		if self.best_hash() != Some(best) || self.importing.is_some() {
			return None;
		}
		let (current, older) = self.entries.split_last_mut()?;
		let id = *current.id.get_or_insert_with(|| {
			let id = self.next_id;
			self.next_id = self.next_id.wrapping_add(1);
			id
		});
		let retained = older.iter().filter_map(|e| Some((e.id?, e.metadata.pre_hash))).collect();
		Some(ExternalJob { id, metadata: current.metadata.clone(), retained })
	}

	/// Select, verify and reserve the exact proposal under one lock. Never
	/// try an external nonce on another template, even on the same parent.
	fn take_verified(
		&mut self,
		job: Option<u32>,
		best: H256,
		verify: impl FnOnce(H256) -> bool,
	) -> Option<T> {
		if self.importing.is_some() || self.best_hash() != Some(best) {
			return None;
		}
		let index = match job {
			Some(id) => self.entries.iter().position(|e| e.id == Some(id))?,
			None => self.entries.len().checked_sub(1)?,
		};
		if !verify(self.entries[index].metadata.pre_hash) {
			return None;
		}
		self.importing = Some(best);
		Some(self.entries.remove(index).proposal)
	}

	/// A new parent or a pause can invalidate this import while it is
	/// awaiting the client. Never clear a replacement set on completion.
	fn finish(&mut self, parent: H256, imported: bool) {
		if self.importing == Some(parent) {
			self.importing = None;
			if imported {
				self.entries.clear();
			}
		}
	}
}

/// Identifies a generation of the block template. Bumped whenever the template is
/// replaced, cleared, or consumed, so holders can detect that a snapshot went stale.
#[derive(Eq, PartialEq, Clone, Copy)]
pub struct TemplateVersion(usize);

/// Retains the latest version so changes cannot be lost before a waiter subscribes.
#[derive(Clone)]
struct TemplateVersionSignal {
	value: Arc<AtomicUsize>,
	changed: tokio::sync::watch::Sender<()>,
}

impl TemplateVersionSignal {
	fn new() -> Self {
		Self { value: Arc::new(AtomicUsize::new(0)), changed: tokio::sync::watch::channel(()).0 }
	}

	fn current(&self) -> TemplateVersion {
		TemplateVersion(self.value.load(Ordering::SeqCst))
	}

	fn increment(&self) {
		self.value.fetch_add(1, Ordering::SeqCst);
		self.changed.send_replace(());
	}

	async fn changed_since(&self, version: TemplateVersion) {
		let mut receiver = self.changed.subscribe();
		loop {
			receiver.borrow_and_update();
			if self.current() != version {
				return;
			}
			// The sender in self remains alive for the duration of this wait.
			if receiver.changed().await.is_err() {
				return;
			}
		}
	}
}

#[derive(Clone, Default)]
struct AuthoringGate {
	enabled: Arc<AtomicBool>,
}

impl AuthoringGate {
	fn is_enabled(&self) -> bool {
		self.enabled.load(Ordering::SeqCst)
	}

	fn set_enabled(&self, enabled: bool) -> bool {
		self.enabled.swap(enabled, Ordering::SeqCst) != enabled
	}
}

/// Mining worker that exposes structs to query the current block template and submit mined blocks.
pub struct MiningHandle<Block: BlockT, AC, L: sc_consensus::JustificationSyncLink<Block>, Proof> {
	version: TemplateVersionSignal,
	authoring_gate: AuthoringGate,
	client: Arc<AC>,
	justification_sync_link: Arc<L>,
	templates: Arc<Mutex<Templates<Proposal<Block, Proof>>>>,
	block_import: Arc<BoxBlockImport<Block>>,
	// Rebuild-request channel shared with the template-building task, so mining can be
	// resumed (post-sync, or after a failed import) without an external trigger.
	pending_rebuild: Arc<Mutex<Option<Block::Hash>>>,
	rebuild_notify: futures::channel::mpsc::Sender<()>,
}

impl<Block, AC, L, Proof> MiningHandle<Block, AC, L, Proof>
where
	Block: BlockT<Hash = H256>,
	AC: ProvideRuntimeApi<Block> + HeaderBackend<Block>,
	AC::Api: QPoWApi<Block>,
	L: sc_consensus::JustificationSyncLink<Block>,
{
	fn increment_version(&self) {
		self.version.increment();
	}

	pub(crate) fn new(
		client: Arc<AC>,
		block_import: BoxBlockImport<Block>,
		justification_sync_link: L,
		pending_rebuild: Arc<Mutex<Option<Block::Hash>>>,
		rebuild_notify: futures::channel::mpsc::Sender<()>,
	) -> Self {
		Self {
			version: TemplateVersionSignal::new(),
			authoring_gate: AuthoringGate::default(),
			client,
			justification_sync_link: Arc::new(justification_sync_link),
			templates: Arc::new(Mutex::new(Templates::new())),
			block_import: Arc::new(block_import),
			pending_rebuild,
			rebuild_notify,
		}
	}

	/// Enable or pause proposal building, mining, and seal submission together.
	pub fn set_authoring_enabled(&self, enabled: bool) {
		if !self.authoring_gate.set_enabled(enabled) {
			return;
		}

		*self.pending_rebuild.lock() = None;
		if enabled {
			self.request_rebuild();
		} else {
			self.templates.lock().clear();
			self.increment_version();
		}
	}

	/// Whether proposal building, mining, and seal submission are enabled.
	pub fn is_authoring_enabled(&self) -> bool {
		self.authoring_gate.is_enabled()
	}

	/// Request a rebuild of the block template on top of the current best block.
	/// Used to resume mining after the template was cleared (post-sync) or a submitted
	/// block failed to import, leaving no template.
	pub fn request_rebuild(&self) {
		if !self.is_authoring_enabled() {
			return;
		}
		let best_hash = self.client.info().best_hash;
		*self.pending_rebuild.lock() = Some(best_hash);
		let _ = self.rebuild_notify.clone().try_send(());
	}

	pub(crate) fn can_build_on(&self, parent: H256) -> bool {
		self.templates.lock().can_build(parent)
	}

	pub(crate) fn on_new_template(&self, value: BlockTemplate<Block, Proof>) {
		let mut templates = self.templates.lock();
		if self.is_authoring_enabled() &&
			value.metadata.best_hash == self.client.info().best_hash &&
			templates.publish(value.metadata, value.proposal)
		{
			self.increment_version();
		}
	}

	/// Assign a stable miner id and pin the current proposal until the
	/// parent changes. Unpublished intermediate builds need no such pin.
	pub fn external_job(&self) -> Option<ExternalJob> {
		let mut templates = self.templates.lock();
		if !self.is_authoring_enabled() {
			return None;
		}
		templates.issue(self.client.info().best_hash)
	}

	/// Wait until the template is replaced, cleared, or consumed.
	/// Changes since the supplied version are observed even before this future is polled.
	pub async fn wait_for_template_change(&self, version: TemplateVersion) {
		self.version.changed_since(version).await;
	}

	/// Get the version of the current block template.
	///
	/// This returns type `TemplateVersion` which can only compare equality. If it is unchanged,
	/// then it can be certain that `best_hash` and `metadata` were not changed.
	pub fn template_version(&self) -> TemplateVersion {
		self.version.current()
	}

	/// Get the current best hash. `None` if the worker has just started or the last
	/// template was consumed.
	pub fn best_hash(&self) -> Option<Block::Hash> {
		if !self.is_authoring_enabled() {
			return None;
		}
		self.templates.lock().best_hash()
	}

	/// Get a copy of the current mining metadata, if available.
	pub fn metadata(&self) -> Option<MiningMetadata<Block::Hash, U512>> {
		if !self.is_authoring_enabled() {
			return None;
		}
		self.templates.lock().entries.last().map(|t| t.metadata.clone())
	}

	/// Local miners submit against the current template.
	pub async fn submit(&self, seal: Seal) -> bool {
		self.submit_inner(None, seal).await
	}

	/// External miners can finish any job issued on the live parent.
	pub async fn submit_job(&self, job_id: u32, seal: Seal) -> bool {
		self.submit_inner(Some(job_id), seal).await
	}

	async fn submit_inner(&self, job: Option<u32>, seal: Seal) -> bool {
		let Ok(nonce) = <[u8; 64]>::try_from(seal.as_slice()) else {
			return false;
		};
		let (parent, proposal) = {
			let mut templates = self.templates.lock();
			if !self.is_authoring_enabled() {
				return false;
			}
			let best = self.client.info().best_hash;
			let Some(proposal) = templates.take_verified(job, best, |pre_hash| {
				match self.client.runtime_api().verify_nonce_local_mining(best, pre_hash.0, nonce) {
					Ok(valid) =>
						valid && self.is_authoring_enabled() && self.client.info().best_hash == best,
					Err(err) => {
						warn!(target: LOG_TARGET, "Runtime API error verifying seal: {:?}", err);
						false
					},
				}
			}) else {
				return false;
			};
			self.increment_version();
			(best, proposal)
		};

		let seal = DigestItem::Seal(POW_ENGINE_ID, seal);
		let (header, body) = proposal.block.deconstruct();

		let mut import_block: BlockImportParams<Block> =
			BlockImportParams::new(BlockOrigin::Own, header);
		import_block.post_digests.push(seal);
		import_block.body = Some(body);
		import_block.state_action =
			StateAction::ApplyChanges(StorageChanges::Changes(proposal.storage_changes));

		let block_number = *import_block.header.number();
		let post_hash = import_block.post_header().hash();
		let import_result = self.block_import.import_block(import_block).await;

		let imported =
			matches!(import_result, Ok(ImportResult::Imported(_) | ImportResult::AlreadyInChain));
		{
			let mut templates = self.templates.lock();
			templates.finish(parent, imported);
			self.increment_version();
		}
		if let Ok(res) = &import_result {
			res.handle_justification(&post_hash, block_number, &self.justification_sync_link);
		}
		if !imported {
			warn!(target: LOG_TARGET, "Unable to import mined block: {:?}", import_result);
			self.request_rebuild();
		}
		imported
	}
}

impl<Block, AC, L, Proof> Clone for MiningHandle<Block, AC, L, Proof>
where
	Block: BlockT<Hash = H256>,
	AC: ProvideRuntimeApi<Block>,
	L: sc_consensus::JustificationSyncLink<Block>,
{
	fn clone(&self) -> Self {
		Self {
			version: self.version.clone(),
			authoring_gate: self.authoring_gate.clone(),
			client: self.client.clone(),
			justification_sync_link: self.justification_sync_link.clone(),
			templates: self.templates.clone(),
			block_import: self.block_import.clone(),
			pending_rebuild: self.pending_rebuild.clone(),
			rebuild_notify: self.rebuild_notify.clone(),
		}
	}
}

/// Reason why the stream fired - either a block was imported or enough transactions arrived.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RebuildTrigger {
	/// Initial trigger to bootstrap mining (fires once on first poll).
	Initial,
	/// A new block was imported from the network.
	BlockImported,
	/// Enough new transactions arrived to trigger a rebuild.
	NewTransactions,
}

/// A stream that waits for a block import or new transactions (with rate limiting).
///
/// This enables block producers to include new transactions faster by rebuilding
/// the block being mined when transactions arrive, rather than waiting for the
/// next block import or timeout.
///
/// Rate limiting prevents excessive rebuilds via `min_rebuild_interval`.
pub struct UntilImportedOrTransaction<Block: BlockT, TxHash> {
	/// Block import notifications stream.
	import_notifications: ImportNotifications<Block>,
	/// Transaction pool import notifications stream.
	tx_notifications: Pin<Box<dyn Stream<Item = TxHash> + Send>>,
	/// Minimum interval between transaction-triggered rebuilds.
	min_rebuild_interval: Duration,
	/// Rate limit delay - if set, we're waiting before we can fire again.
	rate_limit_delay: Option<Delay>,
	/// Whether we've fired the initial trigger yet.
	initial_fired: bool,
	/// Whether we have pending transactions waiting to trigger a rebuild.
	has_pending_tx: bool,
}

impl<Block: BlockT, TxHash> UntilImportedOrTransaction<Block, TxHash> {
	/// Create a new stream.
	///
	/// # Arguments
	/// * `import_notifications` - Stream of block import notifications
	/// * `tx_notifications` - Stream of transaction import notifications
	/// * `min_rebuild_interval` - Minimum time between transaction-triggered rebuilds
	pub fn new(
		import_notifications: ImportNotifications<Block>,
		tx_notifications: impl Stream<Item = TxHash> + Send + 'static,
		min_rebuild_interval: Duration,
	) -> Self {
		Self {
			import_notifications,
			tx_notifications: Box::pin(tx_notifications),
			min_rebuild_interval,
			rate_limit_delay: None,
			initial_fired: false,
			has_pending_tx: false,
		}
	}
}

impl<Block: BlockT, TxHash> Stream for UntilImportedOrTransaction<Block, TxHash> {
	type Item = RebuildTrigger;

	fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context) -> Poll<Option<RebuildTrigger>> {
		// Fire immediately on first poll to bootstrap mining at genesis
		if !self.initial_fired {
			self.initial_fired = true;
			debug!(target: LOG_TARGET, "Initial trigger, bootstrapping block production");
			return Poll::Ready(Some(RebuildTrigger::Initial));
		}

		// Check for block imports first - these always trigger immediately
		if let Poll::Ready(notification) =
			Stream::poll_next(Pin::new(&mut self.import_notifications), cx)
		{
			match notification {
				Some(_) => {
					// Block import resets pending state since we'll build fresh
					self.has_pending_tx = false;
					self.rate_limit_delay = None;
					debug!(target: LOG_TARGET, "Block imported, triggering rebuild");
					return Poll::Ready(Some(RebuildTrigger::BlockImported));
				},
				None => return Poll::Ready(None),
			}
		}

		// Drain all pending transaction notifications
		while let Poll::Ready(Some(_)) = Stream::poll_next(Pin::new(&mut self.tx_notifications), cx)
		{
			self.has_pending_tx = true;
		}

		// If we have pending transactions, check rate limit
		if self.has_pending_tx {
			// Check if rate limit allows firing (no delay or delay expired)
			let can_fire = match self.rate_limit_delay.as_mut() {
				None => true,
				Some(delay) => Future::poll(Pin::new(delay), cx).is_ready(),
			};

			if can_fire {
				self.has_pending_tx = false;
				self.rate_limit_delay = Some(Delay::new(self.min_rebuild_interval));
				debug!(target: LOG_TARGET, "New transaction(s), triggering rebuild");
				return Poll::Ready(Some(RebuildTrigger::NewTransactions));
			}
		}

		Poll::Pending
	}
}

#[cfg(test)]
mod parent_jobs {
	use super::*;

	fn metadata(parent: u8, hash: u8) -> MiningMetadata<H256, U512> {
		MiningMetadata {
			best_hash: H256::repeat_byte(parent),
			pre_hash: H256::repeat_byte(hash),
			rewards_preimage: [0; 32],
			difficulty: U512::one(),
		}
	}

	fn issue(jobs: &mut Templates<u8>, parent: u8, hash: u8) -> ExternalJob {
		assert!(jobs.publish(metadata(parent, hash), hash));
		jobs.issue(H256::repeat_byte(parent)).unwrap()
	}

	#[test]
	fn delayed_seal_uses_original_hash_and_proposal_across_refreshes() {
		let mut jobs = Templates::new();
		let best = H256::repeat_byte(1);
		let a = issue(&mut jobs, 1, 11);
		let b = issue(&mut jobs, 1, 12);
		let c = issue(&mut jobs, 1, 13);
		assert_eq!(c.retained, vec![(a.id, a.metadata.pre_hash), (b.id, b.metadata.pre_hash)]);
		assert_eq!(jobs.issue(best).unwrap().id, c.id);
		assert_eq!(jobs.take_verified(Some(999), best, |_| panic!()), None);
		assert_eq!(jobs.take_verified(Some(a.id), best, |h| h == c.metadata.pre_hash), None);
		assert_eq!(jobs.take_verified(Some(a.id), best, |h| h == a.metadata.pre_hash), Some(11));
		assert!(!jobs.publish(metadata(1, 14), 14));
		assert_eq!(jobs.take_verified(Some(b.id), best, |_| panic!()), None);
		jobs.finish(best, true);
		assert!(jobs.issue(best).is_none());
		assert_eq!(jobs.take_verified(Some(c.id), best, |_| panic!()), None);
	}

	#[test]
	fn failed_import_keeps_other_seals_and_retires_consumed_id() {
		let mut jobs = Templates::new();
		let best = H256::repeat_byte(1);
		let a = issue(&mut jobs, 1, 11);
		let b = issue(&mut jobs, 1, 12);
		assert_eq!(jobs.take_verified(Some(b.id), best, |_| true), Some(12));
		jobs.finish(best, false);
		assert_eq!(jobs.issue(best).unwrap().id, a.id);
		assert_eq!(jobs.take_verified(Some(b.id), best, |_| panic!()), None);
		assert_eq!(jobs.take_verified(Some(a.id), best, |_| true), Some(11));
	}

	#[test]
	fn a_different_best_hash_or_pause_invalidates_the_entire_set() {
		let mut jobs = Templates::new();
		let old = H256::repeat_byte(1);
		let new = H256::repeat_byte(2);
		let a = issue(&mut jobs, 1, 11);
		issue(&mut jobs, 1, 12);
		assert_eq!(jobs.take_verified(Some(a.id), new, |_| panic!()), None);
		assert!(jobs.issue(new).is_none());
		assert_eq!(jobs.take_verified(Some(a.id), old, |_| true), Some(11));
		let b = issue(&mut jobs, 2, 13);
		assert!(b.retained.is_empty());
		jobs.finish(old, true);
		assert_eq!(jobs.issue(new).unwrap().id, b.id);
		jobs.clear();
		let c = issue(&mut jobs, 2, 13);
		assert_ne!(b.id, c.id);
		assert_eq!(jobs.take_verified(Some(b.id), new, |_| panic!()), None);
	}

	#[test]
	fn pressure_coalesces_builds_instead_of_evicting_issued_work() {
		let mut jobs = Templates::new();
		for hash in 1..=32 {
			assert!(jobs.publish(metadata(1, hash), hash));
		}
		assert_eq!(jobs.entries.len(), 1);
		let first = jobs.issue(H256::repeat_byte(1)).unwrap();
		for hash in 1..MAX_PARENT_TEMPLATES {
			issue(&mut jobs, 1, hash as u8);
		}
		assert!(!jobs.can_build(H256::repeat_byte(1)));
		assert!(!jobs.publish(metadata(1, 99), 99));
		let snapshot = jobs.issue(H256::repeat_byte(1)).unwrap();
		assert_eq!(snapshot.retained.len(), MAX_PARENT_TEMPLATES - 1);
		assert_eq!(snapshot.retained[0].0, first.id);
		assert!(issue(&mut jobs, 2, 101).retained.is_empty());
	}

	#[test]
	fn an_unpublished_refresh_cannot_steal_an_issued_seal() {
		let mut jobs = Templates::new();
		let a = issue(&mut jobs, 1, 11);
		assert!(jobs.publish(metadata(1, 12), 12));
		assert_eq!(jobs.take_verified(Some(a.id), H256::repeat_byte(1), |_| true), Some(11));
	}
}

#[cfg(test)]
mod tests {
	use super::AuthoringGate;

	#[test]
	fn authoring_gate_is_shared_and_starts_disabled() {
		let gate = AuthoringGate::default();
		let clone = gate.clone();

		assert!(!gate.is_enabled());
		assert!(clone.set_enabled(true));
		assert!(gate.is_enabled());
		assert!(gate.set_enabled(false));
		assert!(!clone.is_enabled());
	}
}

#[cfg(test)]
mod template_version_signal_tests {
	use super::TemplateVersionSignal;
	use futures::{executor::block_on, task::ArcWake, Future, FutureExt};
	use std::sync::{
		atomic::{AtomicUsize, Ordering},
		Arc,
	};

	#[derive(Default)]
	struct WakeCounter(AtomicUsize);
	impl ArcWake for WakeCounter {
		fn wake_by_ref(this: &Arc<Self>) {
			this.0.fetch_add(1, Ordering::SeqCst);
		}
	}

	#[test]
	fn change_before_subscription_is_retained() {
		let signal = TemplateVersionSignal::new();
		let version = signal.current();
		signal.increment();
		assert!(signal.changed_since(version).now_or_never().is_some());
	}

	#[test]
	fn change_wakes_all_waiters_without_a_timer() {
		let signal = TemplateVersionSignal::new();
		let version = signal.current();
		let mut first = Box::pin(signal.changed_since(version));
		let mut second = Box::pin(signal.changed_since(version));
		let counter = Arc::new(WakeCounter::default());
		let waker = futures::task::waker(counter.clone());
		let mut context = std::task::Context::from_waker(&waker);
		assert!(first.as_mut().poll(&mut context).is_pending());
		assert!(second.as_mut().poll(&mut context).is_pending());
		signal.clone().increment();
		assert_eq!(counter.0.load(Ordering::SeqCst), 2);
		assert!(first.as_mut().poll(&mut context).is_ready());
		assert!(second.as_mut().poll(&mut context).is_ready());
	}

	#[test]
	fn cancelled_wait_does_not_consume_next_change() {
		let signal = TemplateVersionSignal::new();
		let version = signal.current();
		assert!(signal.changed_since(version).now_or_never().is_none());
		signal.increment();
		block_on(signal.changed_since(version));
		assert!(signal.changed_since(signal.current()).now_or_never().is_none());
	}
}
