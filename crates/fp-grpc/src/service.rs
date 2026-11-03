//! The **v2** trust-surface [`FingerprintService`]: compute + in-context dedup +
//! two-step seal. Per `ComputeBatchFingerprint` it builds the spec-0001
//! `canonical(tx)`, drives the OPRF to `F`, and records/deduplicates each `F` in the
//! batch's `loader_context` through consensus (returning the first/duplicate
//! outcome); `SealBatch` finalizes the batch, binding its declared `count` and `f_fold` to the
//! cursor's finalized claim pool. **Both are authenticated** as an active BDP enclave of the
//! attester they declare. Error handling mirrors the BDP pattern via `crate::error`.
//!
//! ## Who may claim and seal
//!
//! Each write carries `attester`, `enclave_pk` and an Ed25519 signature (`page_sig` on a claim
//! page, `enclave_sig` on a seal), and each is checked **before anything is submitted to
//! consensus** (`FingerprintService::authenticate`):
//!
//! 1. the signature verifies under `enclave_pk` over the bytes rebuilt from the request's own
//!    fields ([`fp_core::claim_page_message`] / [`fp_core::seal_request_message`]);
//! 2. the [`EnclaveRegistry`](crate::EnclaveRegistry) — L2's `EnclaveRegistry`, in production
//!    — knows `enclave_pk` as an **active** deployment;
//! 3. that deployment's attester **equals** the request's `attester`.
//!
//! A failure is `PERMISSION_DENIED` with an `EnclaveRejectedError` detail and nothing is
//! claimed or sealed — the check is an authorisation gate, not an annotation. A registry that
//! cannot answer is `UNAVAILABLE` (`EnclaveRegistryUnavailableError`), never a denial: the
//! producer gives up on a denial, and this node's view of L2 being down is no verdict on the
//! request.
//!
//! **Every committee signing round on this surface sits behind that check.** Certification runs
//! only on the seal path, after the seal has authenticated — including on an idempotent
//! replay, which re-enters through the same gate — so no unauthenticated request can make this
//! node gather, hash to the curve, or sign; and no unauthenticated request can make it claim,
//! so the OPRF work of a claim page is spent only on a page a registered enclave signed.
//! `GetSealedBatch` needs no enclave precisely because it does none of those things: it is a
//! local read of finalized state.
//!
//! ## The certificate, made once and stored
//!
//! Both `SealBatch` and `GetSealedBatch` return the **seal certificate** (`fs_epoch`,
//! `worldwide_day`, `group_key`, `dst`, `handle_sig`): the committee threshold-signs the
//! batch's handle with the epoch's **attestation key** `s_e` — the second polynomial of the
//! epoch's DKG ceremony, beside the OPRF key `k_e` — under the hash-to-curve domain
//! [`DST_SEAL`](fp_core::FpSuite::DST_SEAL). `group_key` is therefore `PK_att`, never
//! `PK_e`: the OPRF key evaluates caller-chosen points, so a signature under it would be
//! obtainable through the OPRF path.
//!
//! **It is made once, at seal time, and lands in replicated state.** After the seal applies,
//! this node builds the `v3` handle message from the finalized record and the **live** signing
//! epoch (the epoch whose share it holds now — not the record's pool epoch, whose shares may
//! already be erased when a batch is sealed after a rollover), runs one committee round over
//! the cursor, verifies the bytes, and submits a `Certify` command; every replica re-verifies
//! it against the epoch directory and stores it on the record ([`Self::certify_seal`]). The
//! response is then answered from the **stored** certificate, not from the signature this node
//! happens to hold.
//!
//! Every input to the signed message is a fact the FS established: the count and fold it bound
//! to the cursor's claim pool, the consensus day the seal applied on, and the attester address
//! and attempt id the front door authenticated. Only `fs_epoch` is not the record's — it is the
//! epoch the committee signed under.
//!
//! That is what makes `GetSealedBatch` trivial and honest: it returns the stored certificate
//! or nothing, and **never signs**. Any replica answers identically — including one that never
//! served the seal, and one whose shares for the signing epoch are long erased, neither of
//! which could re-derive a signature — and a retry's answer is identical by construction
//! rather than by re-deriving a deterministic signature.
//!
//! An empty `handle_sig` is the contracted *no certificate (yet)* answer (the BDP's
//! `NotServedYet` path), never an error and never a statement about the seal: the batch is
//! sealed either way. It means the certification round or its apply did not complete, and the
//! reason is logged; a replayed `SealBatch` for a record that carries no certificate runs the
//! round again, which is how a failed one heals.
//!
//! The FS is amount-blind and stays that way: the seal carries no amount aggregate, because
//! the FS could not check one. `Σ C_j` is computed in the BDP enclave and travels to L2 through
//! its per-batch quote.
//!
//! ## The signing epoch's directory entry
//!
//! A certificate says "signed under `group_key` for `fs_epoch`"; the **epoch entry** beside it
//! ([`epoch_entry`]) says that `group_key` IS epoch `fs_epoch`'s key — its canonical directory
//! entry, signed by the epoch before it. `GetEpoch` serves any epoch's entry, so a consumer
//! walks the chain from epoch 0 and needs no committee configuration beyond epoch 0's key.

use std::collections::BTreeMap;
use std::sync::Arc;

use pilota::{Bytes, FastStr};
use tracing::{debug, info, warn};
use volo_grpc::{Request, Response, Status};

use fp_canonical::{Calendar, SchemePolicy};
use fp_core::epoch_entry::g1_to_eip2537;
use fp_core::{
    claim_page_message, fr_to_be32, handle_message, seal_request_message, verify_enclave_sig,
    FpSuite, PageItem, PsoFpV1,
};
use fp_types::dedup::{
    ClaimEntry, ClaimStatus, LoaderContext, SealCertificate, SealRecord, SealState,
};

use crate::convert::{fingerprint_parts, fixed, fixed32, preimage_from, require_loader_context};
use crate::dedup::{DedupBackend, SignedEpochEntry};
use crate::enclave::{EnclaveRegistry, EnclaveStatus, NoEnclaves};
use crate::error::{fp_error_to_status, invalid_argument, FpError};
use crate::net::pso::transaction_fingerprinting::fingerprint::v2 as pb;
use crate::oprf_backend::OprfBackend;

/// The v2 service: computes fingerprints over any [`OprfBackend`] AND
/// records/deduplicates them (in the batch's `loader_context`) via any
/// [`DedupBackend`], plus finalizes seals. Cheap to clone (backends behind `Arc`).
pub struct FingerprintService<B, D> {
    oprf: Arc<B>,
    dedup: Arc<D>,
    schemes: Arc<SchemePolicy>,
    /// The deployment calendar (`dedup.genesis_secs` + `dedup.epoch_len_secs`) — the
    /// settlement-timestamp → key-epoch mapping.
    calendar: Calendar,
    /// Which enclaves may claim and seal here. Defaults to [`NoEnclaves`] — a service that was
    /// never told where its enclaves come from cannot authenticate one, and failing closed is
    /// the only safe reading of a missing source.
    enclaves: Arc<dyn EnclaveRegistry>,
    /// Whether claims and seals are authenticated at all. `false` (dev only) skips the
    /// signature and the registry: a seal's declared `attester` is taken at its word, and a
    /// claim page's identity fields are ignored.
    authenticate: bool,
}

impl<B, D> Clone for FingerprintService<B, D> {
    fn clone(&self) -> Self {
        Self {
            oprf: self.oprf.clone(),
            dedup: self.dedup.clone(),
            schemes: self.schemes.clone(),
            calendar: self.calendar,
            enclaves: self.enclaves.clone(),
            authenticate: self.authenticate,
        }
    }
}

impl<B: OprfBackend, D: DedupBackend> FingerprintService<B, D> {
    /// Build the service over a committee backend + a dedup backend, accepting the
    /// default financial-institution identifier schemes ([`SchemePolicy::default`]).
    pub fn new(oprf: B, dedup: D) -> Self {
        Self::from_arc(Arc::new(oprf), dedup)
    }

    /// Build over an already-shared OPRF backend (so v1 and v2 can share one committee).
    /// The calendar defaults to production days at genesis 0; production wiring sets the
    /// deployment calendar via [`Self::with_calendar`].
    pub fn from_arc(oprf: Arc<B>, dedup: D) -> Self {
        Self {
            oprf,
            dedup: Arc::new(dedup),
            schemes: Arc::new(SchemePolicy::default()),
            calendar: Calendar::production(0),
            enclaves: Arc::new(NoEnclaves),
            authenticate: true,
        }
    }

    /// Accept claims and seals from the enclaves this registry knows as active, instead of
    /// from nobody.
    ///
    /// Production wiring passes the L2 source (`fp_l2::L2EnclaveRegistry`). Without this call
    /// every claim and seal is refused `PERMISSION_DENIED`, which is a loud failure for a
    /// misconfigured node rather than a silently open one.
    pub fn with_enclave_registry(mut self, enclaves: impl EnclaveRegistry) -> Self {
        self.enclaves = Arc::new(enclaves);
        self
    }

    /// Accept every claim and seal **without** authenticating it: the signatures and
    /// `enclave_pk` are ignored, and a seal's declared `attester` is recorded as-is. The wiring
    /// for `enclaves { authenticate = false }` — a dev deployment whose client is no enclave.
    pub fn without_enclave_authentication(mut self) -> Self {
        self.authenticate = false;
        self
    }

    /// Accept the given financial-institution identifier schemes instead of the default set — the
    /// configured (`fingerprint.financial_institution_id_schemes`) policy. Must match every other node
    /// on the network, and the v1 service sharing this committee.
    pub fn with_scheme_policy(mut self, schemes: SchemePolicy) -> Self {
        self.schemes = Arc::new(schemes);
        self
    }

    /// Use the deployment calendar (`dedup.genesis_secs` + `dedup.epoch_len_secs`) —
    /// epochs are genesis-relative, so every node (and every client picking a `PK_e`)
    /// must use the same calendar, and the v1 service sharing this committee must too.
    pub fn with_calendar(mut self, calendar: Calendar) -> Self {
        self.calendar = calendar;
        self
    }

    /// The accepted-scheme policy this service enforces.
    pub fn scheme_policy(&self) -> &SchemePolicy {
        &self.schemes
    }

    fn to_fingerprint(be: [u8; 32]) -> pb::Fingerprint {
        let (fingerprint, compact_fingerprint) = fingerprint_parts(be);
        pb::Fingerprint {
            fingerprint,
            compact_fingerprint,
            _unknown_fields: Default::default(),
        }
    }

    /// The signing epoch's directory entry for a certified seal response, or `None` when
    /// there is no certificate or this node's directory does not hold the entry (a normal
    /// answer — the certificate stands on its own; the entry is what ties its key to the
    /// chain).
    async fn epoch_entry_of(
        &self,
        certificate: Option<&SealCertificate>,
    ) -> Option<pb::EpochEntry> {
        let fs_epoch = certificate?.fs_epoch;
        match self.dedup.get_epoch(fs_epoch).await {
            Ok(entry) => entry.map(epoch_entry),
            Err(e) => {
                debug!(fs_epoch, error = %e, "no directory entry to attach to the seal response");
                None
            }
        }
    }

    /// Certify a freshly-sealed `record`: run one committee round over its handle, verify the
    /// bytes, and submit the certificate to consensus. Returns the certificate as **replicated
    /// state now holds it** — which is what the response carries — or `None` when there is
    /// none to produce.
    ///
    /// Every input to the signed message comes out of `record`: the count and fold the FS bound
    /// to the cursor's claim pool, the day the seal applied on, and the attester address and
    /// attempt id the front door verified at seal time. Nothing is taken from the calling
    /// request. The one value that is not the record's is `fs_epoch`: the **live** signing
    /// epoch ([`OprfBackend::signing_epoch`](crate::OprfBackend::signing_epoch)), deliberately
    /// not `record.fs_epoch` — a batch sealed after a rollover would otherwise need shares that
    /// are being erased precisely so they cannot be used later.
    ///
    /// `None` is a normal answer, never an error:
    ///
    /// - this node holds no live share, so it has no epoch to sign under;
    /// - the committee could not sign (no quorum, transport, an epoch it does not serve);
    /// - the certificate did not verify here;
    /// - the `Certify` apply refused it, or the submission failed.
    ///
    /// The seal is already finalized in replicated state by the time this runs, so failing the
    /// RPC would hide an established fact behind a transport error; the contract instead says
    /// an empty `handle_sig` means *no certificate*, which the BDP handles as its
    /// `NotServedYet` path. A caller that wants one retries `SealBatch`: the seal apply is
    /// idempotent, and an uncertified record makes this run again.
    async fn certify_seal(
        &self,
        ctx: LoaderContext,
        record: &SealRecord,
    ) -> Option<SealCertificate> {
        let Some(fs_epoch) = self.oprf.signing_epoch().await else {
            warn!(
                pool_epoch = record.fs_epoch,
                "SealBatch: no live signing epoch on this node; returning no certificate"
            );
            return None;
        };
        // Exactly the bytes the BDP recomputes from what it sent (`bdp-fs-handle-v3`), built
        // from the record's established facts plus the epoch about to sign. Only the cursor, the
        // pool and the attempt id travel to the committee; every signer rebuilds these bytes from
        // its own record of that attempt.
        let message = handle_message(
            &record.attester,
            ctx.as_bytes(),
            &record.seal_id,
            record.count,
            &record.f_fold,
            fs_epoch,
            record.worldwide_day,
        );
        let certificate = match self
            .oprf
            .sign_seal_handle(
                fs_epoch,
                *ctx.as_bytes(),
                record.fs_epoch,
                record.seal_id,
                message.clone(),
            )
            .await
        {
            Ok(c) => c,
            Err(e) => {
                warn!(
                    fs_epoch, error = %e,
                    "SealBatch: the committee could not sign the seal handle; returning no certificate"
                );
                return None;
            }
        };
        // Re-verify the exact wire bytes under the exact rule the enclave will apply — decode
        // (which is the S2 validation) then `e(sig, G2) == e(H2C(msg, dst), PK_att)`. The backend
        // verified its own result too; this is the check over the octets that actually leave
        // the process, which is the artefact the other repo consumes. It also spares consensus
        // a command its apply would only reject.
        if !PsoFpV1::verify_handle_bytes(&certificate.group_key, &message, &certificate.signature) {
            warn!(
                fs_epoch,
                "SealBatch: the committee's seal certificate did not verify under PK_att; withholding it"
            );
            return None;
        }
        let (Ok(group_key), Ok(signature)) = (
            <[u8; 96]>::try_from(certificate.group_key.as_slice()),
            <[u8; 48]>::try_from(certificate.signature.as_slice()),
        ) else {
            warn!(
                fs_epoch,
                "SealBatch: the backend returned a mis-sized key/signature; withholding it"
            );
            return None;
        };
        // Into the log: replicated state, not this node's memory, is where a certificate has to
        // live — the node a later read reaches is not this one, and the signing epoch's shares
        // will be erased long before the record's retention ends. Await the apply exactly as
        // the seal's was awaited, and answer with what the apply stored.
        match self
            .dedup
            .certify(
                ctx,
                record.fs_epoch,
                record.seal_id,
                fs_epoch,
                group_key,
                signature,
            )
            .await
        {
            Ok(handle) => handle.record.certificate,
            Err(e) => {
                warn!(fs_epoch, error = %e, "SealBatch: the certificate could not be recorded; returning none");
                None
            }
        }
    }

    /// Authenticate a claim page or a seal as an active enclave of `attester`: verify
    /// `signature` under `enclave_pk` over `message` (the bytes rebuilt from the request), then
    /// require the registry to know `enclave_pk` as an **active** deployment of **that**
    /// attester.
    ///
    /// Runs BEFORE anything is submitted — a refused request must leave no trace in replicated
    /// state. Every way the request itself fails is [`FpError::EnclaveRejected`] (→
    /// `PERMISSION_DENIED` + `EnclaveRejectedError`), with the reasons kept distinct because
    /// they call for different fixes: a bad signature is an encoder bug or the wrong key, an
    /// unknown key is an enclave nobody registered (or one revoked), an inactive one is a
    /// deployment L2 no longer trusts, and a mismatch is a request speaking for an
    /// organisation its enclave does not belong to. A registry that cannot answer is
    /// [`FpError::EnclaveRegistryUnavailable`] (→ `UNAVAILABLE`), because that is a fact about
    /// this node, not about the request.
    ///
    /// The signature is checked first so an unsigned or forged request costs this node no L2
    /// read at all.
    async fn authenticate(
        &self,
        rpc: &'static str,
        attester: &[u8; 20],
        enclave_pk: &[u8; 32],
        message: &[u8],
        signature: &[u8; 64],
    ) -> Result<(), FpError> {
        verify_enclave_sig(enclave_pk, message, signature).map_err(|e| {
            warn!(rpc, attester = %hex(attester), enclave_pk = %hex(enclave_pk), error = %e, "request refused: unusable enclave signature");
            FpError::EnclaveRejected(format!("{e}"))
        })?;
        let status = self.enclaves.lookup(enclave_pk).await.map_err(|e| {
            warn!(rpc, enclave_pk = %hex(enclave_pk), error = %e, "request not checked: the enclave registry is unavailable");
            FpError::EnclaveRegistryUnavailable(e.0)
        })?;
        match status {
            EnclaveStatus::Active { attester: owner } if &owner == attester => Ok(()),
            EnclaveStatus::Active { attester: owner } => {
                warn!(
                    rpc, attester = %hex(attester), enclave_pk = %hex(enclave_pk), owner = %hex(&owner),
                    "request refused: the enclave is registered to a different attester than the request declares"
                );
                Err(FpError::EnclaveRejected(
                    "enclave_pk is registered to a different attester than the request's attester"
                        .into(),
                ))
            }
            EnclaveStatus::Inactive { attester: owner } => {
                warn!(rpc, enclave_pk = %hex(enclave_pk), owner = %hex(&owner), "request refused: the enclave deployment is not active");
                Err(FpError::EnclaveRejected(
                    "enclave_pk is a registered deployment that is not active".into(),
                ))
            }
            EnclaveStatus::Unknown => {
                warn!(rpc, attester = %hex(attester), enclave_pk = %hex(enclave_pk), "request refused: no deployment is registered for this enclave key");
                Err(FpError::EnclaveRejected(
                    "no deployment is registered for enclave_pk on this network".into(),
                ))
            }
        }
    }

    /// Authenticate a claim page (`ComputeBatchFingerprint`): the identity fields' shape, then
    /// [`Self::authenticate`] over the page bytes rebuilt from the request **as decoded** —
    /// before any normalisation, so the producer never has to reproduce it.
    ///
    /// Only the two enum numbers are checked for range here, and only because they enter the
    /// signed bytes at fixed width: `direction` is one byte there, so an out-of-range value
    /// would otherwise alias an in-range one under the same signature.
    async fn authenticate_page(
        &self,
        ctx: LoaderContext,
        request: &pb::ComputeBatchFingerprintRequest,
    ) -> Result<(), FpError> {
        let attester = fixed::<20>(request.attester.as_ref(), "attester")?;
        let enclave_pk = fixed::<32>(request.enclave_pk.as_ref(), "enclave_pk")?;
        let signature = fixed::<64>(request.page_sig.as_ref(), "page_sig")?;
        let items = request
            .transaction_batch
            .iter()
            .map(page_item)
            .collect::<Result<Vec<_>, _>>()?;
        let message = claim_page_message(&attester, ctx.as_bytes(), items.into_iter());
        self.authenticate(
            "ComputeBatchFingerprint",
            &attester,
            &enclave_pk,
            &message,
            &signature,
        )
        .await
    }
}

/// One request item as the claim-page signature covers it: the raw values, proto3 defaults for
/// an absent `transaction_data` or `amount` (the item is refused later, as unfingerprintable).
fn page_item(item: &pb::compute_batch_fingerprint_request::Item) -> Result<PageItem<'_>, FpError> {
    let data = item.transaction_data.as_ref();
    let amount = data.and_then(|d| d.amount.as_ref());
    let currency = amount.map_or(0, |a| a.currency.inner());
    let direction = data.map_or(0, |d| d.direction.inner());
    Ok(PageItem {
        item_id: item.item_id.as_ref(),
        bank_identifier: data.map_or("", |d| d.bank_identifier.as_ref()),
        currency: u32::try_from(currency)
            .map_err(|_| FpError::InvalidArgument("currency out of range".into()))?,
        units: amount.map_or(0, |a| a.units),
        atto: amount.map_or(0, |a| a.atto),
        settlement_date: data.map_or(0, |d| d.settlement_date),
        direction: u8::try_from(direction)
            .map_err(|_| FpError::InvalidArgument("direction out of range".into()))?,
    })
}

/// The wire form of a stored certificate: `(fs_epoch, group_key, dst, handle_sig)`, or four
/// empty values for the contracted *no certificate* answer. Both handlers build their response
/// through this, so a certified seal and a certified read are byte-identical by construction.
///
/// `dst` is this service's protocol constant rather than a stored value — the tag is not a
/// per-seal fact, it is what `handle_sig` was made under, and it is delivered only because the
/// BDP configures no committee and must hardcode nothing.
fn certificate_fields(certificate: Option<SealCertificate>) -> (u32, Bytes, FastStr, Bytes) {
    match certificate {
        Some(c) => (
            c.fs_epoch,
            Bytes::copy_from_slice(&c.group_key),
            FastStr::new(std::str::from_utf8(PsoFpV1::DST_SEAL).expect("DST_SEAL is ASCII")),
            Bytes::copy_from_slice(&c.signature),
        ),
        // The response's `fs_epoch` is the CERTIFICATE's signing epoch, so with no certificate
        // there is no epoch to state either.
        None => (0, Bytes::new(), FastStr::empty(), Bytes::new()),
    }
}

/// The wire form of a directory entry: the exact canonical bytes and digest, the previous
/// committee's signature in the EIP-2537 G1 layout (empty for epoch 0, or while unrecovered), and
/// the decoded fields.
fn epoch_entry(signed: SignedEpochEntry) -> pb::EpochEntry {
    let SignedEpochEntry { entry, sig_prev } = signed;
    let sig_prev = sig_prev
        .and_then(|s| g1_to_eip2537(&s))
        .map_or_else(Bytes::new, |wide| Bytes::copy_from_slice(&wide));
    pb::EpochEntry {
        epoch: entry.epoch,
        canonical: Bytes::from(entry.canonical()),
        digest: Bytes::copy_from_slice(&entry.digest()),
        sig_prev,
        pk_att: Bytes::copy_from_slice(&entry.pk_att),
        dst: FastStr::new(String::from_utf8_lossy(&entry.dst)),
        start_wwd: entry.start_wwd,
        members_hash: Bytes::copy_from_slice(&entry.members_hash),
        prev_hash: Bytes::copy_from_slice(&entry.prev_hash),
        _unknown_fields: Default::default(),
    }
}

/// An address or key as lowercase hex, for log lines. Attester addresses and enclave public
/// keys are public identities (L2 lists them) — no secret and no user data, so logging one is
/// safe and is what makes a refusal diagnosable at all.
fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// Map a dedup [`ClaimStatus`] to the wire `(DedupStatus, winning_context)` pair.
fn dedup_status(status: &ClaimStatus) -> (pb::DedupStatus, Bytes) {
    match status {
        ClaimStatus::Claimed => (pb::DedupStatus::DEDUP_STATUS_FIRST, Bytes::new()),
        ClaimStatus::Idempotent => (pb::DedupStatus::DEDUP_STATUS_IDEMPOTENT, Bytes::new()),
        ClaimStatus::Duplicate { winning_ctx } => (
            pb::DedupStatus::DEDUP_STATUS_DUPLICATE,
            Bytes::copy_from_slice(winning_ctx.as_bytes()),
        ),
    }
}

impl<B: OprfBackend, D: DedupBackend> pb::FingerprintService for FingerprintService<B, D> {
    async fn compute_batch_fingerprint(
        &self,
        req: Request<pb::ComputeBatchFingerprintRequest>,
    ) -> Result<Response<pb::ComputeBatchFingerprintResponse>, Status> {
        let inner = req.into_inner();
        // v2 always dedups: the batch cursor is required.
        let ctx =
            require_loader_context(inner.loader_context.as_ref()).map_err(fp_error_to_status)?;
        // Every page claims, so every page is authenticated — before a single preimage is built
        // or a committee round spent on it.
        if self.authenticate {
            self.authenticate_page(ctx, &inner)
                .await
                .map_err(fp_error_to_status)?;
        }
        let batch = inner.transaction_batch;
        debug!(items = batch.len(), "gRPC v2 ComputeBatchFingerprint");

        // Build every preimage, grouping by key epoch so each epoch is one committee
        // fan-out round (the gateway combines all its points at once).
        let mut by_epoch: BTreeMap<u32, Vec<(FastStr, Vec<u8>)>> = BTreeMap::new();
        for item in &batch {
            let data = item
                .transaction_data
                .as_ref()
                .ok_or_else(|| invalid_argument("transaction_data missing"))?;
            let (epoch, preimage) = preimage_from(
                &self.schemes,
                &self.calendar,
                data.bank_identifier.as_ref(),
                data.amount.as_ref(),
                data.settlement_date,
                data.direction.inner(),
            )
            .map_err(fp_error_to_status)?;
            by_epoch
                .entry(epoch)
                .or_default()
                .push((item.item_id.clone(), preimage));
        }

        let mut results = Vec::with_capacity(batch.len());
        for (epoch, items) in by_epoch {
            let (ids, preimages): (Vec<FastStr>, Vec<Vec<u8>>) = items.into_iter().unzip();
            let fingerprints = self
                .oprf
                .fingerprint_batch(epoch, preimages)
                .await
                .map_err(|e| {
                    warn!(epoch, error = %e, "v2 ComputeBatchFingerprint OPRF failed");
                    fp_error_to_status(FpError::from(e))
                })?;
            let fps: Vec<[u8; 32]> = fingerprints.iter().map(fr_to_be32).collect();

            // Record/deduplicate this epoch's F's in context (submit → await
            // finalization). `claim` returns exactly one outcome per entry in entry
            // order, so `ids` / `fps` / `applied` are index-aligned — map POSITIONALLY.
            // We must NOT key the outcome by F: two items in one batch can share an F
            // (identical tx fields), and the store reports them distinctly (the first
            // Claimed, the second Idempotent under the same cursor). An F-keyed map
            // would collapse those two into one entry and mis-report both.
            let entries: Vec<ClaimEntry> = fps.iter().map(|f| ClaimEntry::new(*f, ctx)).collect();
            let applied = self.dedup.claim(epoch, entries).await.map_err(|e| {
                warn!(epoch, error = %e, "v2 ComputeBatchFingerprint dedup failed");
                fp_error_to_status(FpError::from(e))
            })?;
            debug_assert_eq!(
                applied.len(),
                fps.len(),
                "dedup returns one outcome per entry"
            );

            for ((item_id, f), outcome) in ids.into_iter().zip(fps).zip(applied) {
                let (status, winning_context) = dedup_status(&outcome.status);
                results.push(pb::compute_batch_fingerprint_response::ItemFingerprint {
                    item_id,
                    fingerprint: Some(Self::to_fingerprint(f)),
                    dedup_status: status,
                    winning_context,
                    // The pool this claim landed in — what the BDP names when it seals.
                    fs_epoch: epoch,
                });
            }
        }
        Ok(Response::new(pb::ComputeBatchFingerprintResponse {
            results,
            _unknown_fields: Default::default(),
        }))
    }

    /// `SealBatch`: authenticate the enclave, submit the batch's declared contents, await the
    /// finalized handle, and return the committee's certificate over it.
    ///
    /// The seal declares only what the FS can check — `count` and `f_fold`. The pre-plan
    /// `cfold`/`total_c` are gone: they ranged over `C`, which the FS does not hold, so it could
    /// only relay them. The batch's amount aggregate is computed in the BDP enclave and reaches L2
    /// through the enclave's per-batch quote, not through here.
    ///
    /// **The enclave check runs in this handler, first.** `attester`, `seal_id`, `enclave_pk`
    /// and `enclave_sig` are required; the signature is verified over the request bytes and the
    /// key must be an active deployment of the declared attester (see `Self::authenticate`).
    /// A failure is `PERMISSION_DENIED` and **nothing is submitted** — an unauthorised seal must
    /// not exist in replicated state, so this cannot be deferred into the apply, which has no
    /// signature to check by then anyway.
    ///
    /// Content validation, by contrast, happens INSIDE the consensus apply: the seal's
    /// `(ctx, fs_epoch)` pool must pass all three bindings — the count binding (`PL-255`), the
    /// pool-sum binding (decomposition sound and consistent with the bucket's indexed claims), and
    /// the fold binding (the declared `f_fold` equals the pool's own accumulator) — before a
    /// `SealRecord` is cut. Any failed binding surfaces through the one
    /// [`DedupBackendError::Failed`](crate::dedup::DedupBackendError::Failed) →
    /// `DedupRejectedError` / `Aborted` path, deterministic on every node. The split is the
    /// natural one: who may seal is a question about this request, what the seal contains is a
    /// question about replicated state.
    async fn seal_batch(
        &self,
        req: Request<pb::SealBatchRequest>,
    ) -> Result<Response<pb::SealBatchResponse>, Status> {
        let r = req.into_inner();
        let ctx = require_loader_context(r.loader_context.as_ref()).map_err(fp_error_to_status)?;
        // REQUIRED: the fold binding always runs, so an omitted `f_fold` could only fail as a
        // mismatch against zeros. Rejecting it here names the actual problem instead.
        let f_fold = fixed32(r.f_fold.as_ref(), "f_fold").map_err(fp_error_to_status)?;
        // The seal's identity inputs. All are required and all are checked for shape BEFORE
        // anything is verified or submitted: they enter the bytes the enclave signed and the
        // bytes the committee will sign, so a mis-sized one is named as the producer bug it is
        // rather than surfacing as a signature that mysteriously fails.
        let attester = fixed::<20>(r.attester.as_ref(), "attester").map_err(fp_error_to_status)?;
        let seal_id = fixed::<32>(r.seal_id.as_ref(), "seal_id").map_err(fp_error_to_status)?;
        // The pool being sealed: a cursor whose records settled in two epochs holds two pools
        // and is sealed once per pool (PL-408). Inside the enclave's signature.
        let fs_epoch = r.fs_epoch;
        if self.authenticate {
            let enclave_pk =
                fixed::<32>(r.enclave_pk.as_ref(), "enclave_pk").map_err(fp_error_to_status)?;
            let signature =
                fixed::<64>(r.enclave_sig.as_ref(), "enclave_sig").map_err(fp_error_to_status)?;
            let message = seal_request_message(
                &attester,
                ctx.as_bytes(),
                &seal_id,
                r.count,
                &f_fold,
                fs_epoch,
            );
            self.authenticate("SealBatch", &attester, &enclave_pk, &message, &signature)
                .await
                .map_err(fp_error_to_status)?;
        }
        info!(count = r.count, fs_epoch, attester = %hex(&attester), "gRPC v2 SealBatch");
        let handle = self
            .dedup
            .seal(ctx, fs_epoch, r.count, f_fold, attester, seal_id)
            .await
            .map_err(|e| {
                warn!(count = r.count, error = %e, "v2 SealBatch failed");
                fp_error_to_status(FpError::from(e))
            })?;
        let record = handle.record;
        // Certify unless the record already carries a certificate. That covers both shapes of
        // a repeat: an honest retry of a certified batch answers with the ORIGINAL bytes and
        // signs nothing, while a retry of a batch whose certification round failed runs it
        // again — which is how a failed round heals, and why this is keyed on the record's
        // state rather than on whether this call cut the record.
        let certificate = match record.certificate {
            Some(c) => Some(c),
            None => self.certify_seal(ctx, &record).await,
        };
        let epoch_entry = self.epoch_entry_of(certificate.as_ref()).await;
        let (fs_epoch, group_key, dst, handle_sig) = certificate_fields(certificate);
        Ok(Response::new(pb::SealBatchResponse {
            sealed: true,
            applied_height: record.applied_height,
            // The certificate's OWN epoch — the one it was signed under, which is the live
            // epoch at certification time and not necessarily the record's pool epoch. The day
            // is the record's: what the committee dated the batch to, and what it signed.
            fs_epoch,
            worldwide_day: record.worldwide_day,
            group_key,
            dst,
            handle_sig,
            epoch_entry,
            _unknown_fields: Default::default(),
        }))
    }

    /// `GetSealedBatch`: recover a sealed batch's finalized record by cursor — **certificate
    /// included**, so a lost `SealBatch` response is fully recoverable from any replica.
    ///
    /// The read carries no inputs but the cursor, the pool and optionally the attempt's
    /// `seal_id`, and it **signs nothing**: the certificate is part of the finalized record, so
    /// this returns exactly the bytes `SealBatch` returned for that attempt. With no `seal_id`
    /// it reads the pool's current attempt — the one settlement chose, else the latest
    /// proposal. That is what lets any replica answer — including one that never
    /// served the seal, and one whose shares for the signing epoch have been erased. The two
    /// remaining inputs of the signed message (`attester`, `seal_id`) come back with it, so a
    /// reader can rebuild the message from this response alone.
    ///
    /// An unsealed cursor (or an attempt never proposed) is `sealed = false`, a normal negative
    /// answer; `state` says whether a record is still proposed or settlement chose it. An empty
    /// `handle_sig`
    /// on a sealed one is the contracted *no certificate (yet)*: the certification round at
    /// seal time did not complete, and a replayed `SealBatch` will run it again.
    async fn get_sealed_batch(
        &self,
        req: Request<pb::GetSealedBatchRequest>,
    ) -> Result<Response<pb::GetSealedBatchResponse>, Status> {
        let r = req.into_inner();
        let ctx = require_loader_context(r.loader_context.as_ref()).map_err(fp_error_to_status)?;
        // Optional: empty names no attempt; anything else must be a whole 32-byte id.
        let seal_id = if r.seal_id.is_empty() {
            None
        } else {
            Some(fixed::<32>(r.seal_id.as_ref(), "seal_id").map_err(fp_error_to_status)?)
        };
        let record = self
            .dedup
            .get_sealed_batch(ctx, r.fs_epoch, seal_id)
            .await
            .map_err(|e| {
                warn!(error = %e, "v2 GetSealedBatch failed");
                fp_error_to_status(FpError::from(e))
            })?;
        let resp = match record {
            Some(r) => {
                // A pure read of what consensus recorded — no round, no signature.
                let epoch_entry = self.epoch_entry_of(r.certificate.as_ref()).await;
                let (fs_epoch, group_key, dst, handle_sig) = certificate_fields(r.certificate);
                pb::GetSealedBatchResponse {
                    sealed: true,
                    count: r.count,
                    applied_height: r.applied_height,
                    f_fold: Bytes::copy_from_slice(&r.f_fold),
                    // The certificate's signing epoch; the day is the record's own.
                    fs_epoch,
                    worldwide_day: r.worldwide_day,
                    group_key,
                    dst,
                    handle_sig,
                    // The remaining two inputs of the signed message, so a reader can rebuild
                    // it from this response alone — the point of the read existing at all.
                    attester: Bytes::copy_from_slice(&r.attester),
                    seal_id: Bytes::copy_from_slice(&r.seal_id),
                    epoch_entry,
                    state: match r.state {
                        SealState::Proposed => pb::SealState::SEAL_STATE_PROPOSED,
                        SealState::Confirmed => pb::SealState::SEAL_STATE_CONFIRMED,
                    },
                    _unknown_fields: Default::default(),
                }
            }
            // Unsealed cursor: a normal negative answer, not an error.
            None => pb::GetSealedBatchResponse {
                sealed: false,
                ..Default::default()
            },
        };
        Ok(Response::new(resp))
    }

    /// `GetEpoch`: one epoch of the self-certifying directory, from finalized state. `NOT_FOUND`
    /// when this node's directory holds no entry for it — not finalized here, or its chain
    /// back to epoch 0 is incomplete.
    async fn get_epoch(
        &self,
        req: Request<pb::GetEpochRequest>,
    ) -> Result<Response<pb::GetEpochResponse>, Status> {
        let epoch = req.into_inner().epoch;
        let entry = self.dedup.get_epoch(epoch).await.map_err(|e| {
            warn!(epoch, error = %e, "v2 GetEpoch failed");
            fp_error_to_status(FpError::from(e))
        })?;
        let Some(entry) = entry else {
            return Err(Status::new(
                volo_grpc::Code::NotFound,
                format!("epoch {epoch} has no directory entry here"),
            ));
        };
        Ok(Response::new(pb::GetEpochResponse {
            entry: Some(epoch_entry(entry)),
            _unknown_fields: Default::default(),
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::{HashMap, VecDeque};
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Mutex;

    use rand::{rngs::StdRng, SeedableRng};
    use volo_grpc::Code;

    use fp_core::enclave::{enclave_public_key, sign_as_enclave};
    use fp_core::{GroupKey, Point, PsoFpV1, Variant};
    use fp_state::management::dkg::LocalCommittee;
    use fp_types::dedup::{ClaimOutcome, SealHandle};

    use crate::dedup::{DedupBackend, DedupBackendError, NoDedup, SignedEpochEntry};
    use crate::enclave::{LookupFuture, RegistryUnavailable};
    use crate::net::pso::transaction_fingerprinting::common::v1 as common;
    use crate::net::pso::transaction_fingerprinting::fingerprint::v2::FingerprintService as _;
    use crate::oprf::InProcessOprf;
    use fp_core::epoch_entry::{g1_from_eip2537, g2_to_eip2537, EpochEntry};

    const SECS_V1: u64 = 20_354 * 86_400;
    const EPOCH_V1: u32 = 2907;
    /// The day the mock committee dates a sealed batch to (the record's `worldwide_day`,
    /// a `YYYYMMDD` network day).
    const SEAL_DAY: u64 = 20_260_910;
    const SEAL_ID: [u8; 32] = [0x5D; 32];
    const CTX: [u8; 32] = [0x33; 32];

    /// The test enclave's Ed25519 seed. Its public key is DERIVED, never written down: a test
    /// that hardcoded both could pass while the derivation was wrong.
    const ENCLAVE_SEED: [u8; 32] = [0x5A; 32];
    /// A second enclave, so "signed by someone else" is a real signature by a real other key
    /// rather than corrupted bytes.
    const OTHER_SEED: [u8; 32] = [0x7C; 32];
    /// The attester the test enclave is registered to.
    const ATTESTER: [u8; 20] = [0xA7; 20];
    /// Another attester, registered on the same network.
    const OTHER_ATTESTER: [u8; 20] = [0xB0; 20];

    /// The attester address the registry below records for the test enclave.
    fn attester() -> [u8; 20] {
        ATTESTER
    }

    /// L2's answers, written down: what a production node gets from `EnclaveRegistry`. Counts
    /// its lookups, so a test can assert that a request refused on its signature cost no L2
    /// read, and can play an L2 that is down.
    #[derive(Default)]
    struct StaticRegistry {
        known: HashMap<[u8; 32], EnclaveStatus>,
        down: bool,
        lookups: Arc<AtomicUsize>,
    }
    impl StaticRegistry {
        /// The registry plus `seed`'s enclave answered as `status`.
        fn with(mut self, seed: &[u8; 32], status: EnclaveStatus) -> Self {
            self.known.insert(enclave_public_key(seed), status);
            self
        }
        /// A registry that cannot answer at all.
        fn down() -> Self {
            Self {
                down: true,
                ..Self::default()
            }
        }
    }
    impl EnclaveRegistry for StaticRegistry {
        fn lookup<'a>(&'a self, enclave_pk: &'a [u8; 32]) -> LookupFuture<'a> {
            self.lookups.fetch_add(1, Ordering::SeqCst);
            let answer = if self.down {
                Err(RegistryUnavailable("L2 is down".into()))
            } else {
                Ok(self
                    .known
                    .get(enclave_pk)
                    .copied()
                    .unwrap_or(EnclaveStatus::Unknown))
            };
            Box::pin(std::future::ready(answer))
        }
    }

    /// The registry every authenticated test wires in: the test enclave, active for
    /// [`ATTESTER`].
    fn registry() -> StaticRegistry {
        StaticRegistry::default().with(&ENCLAVE_SEED, EnclaveStatus::Active { attester: ATTESTER })
    }

    /// A `SealBatchRequest` signed by `seed`'s enclave, declaring `attester`, over the values
    /// it actually carries — the producer's side of the wire contract, exercised rather than
    /// restated.
    fn signed_seal(
        seed: &[u8; 32],
        attester: [u8; 20],
        ctx: [u8; 32],
        count: u64,
        f_fold: [u8; 32],
    ) -> pb::SealBatchRequest {
        let message =
            fp_core::seal_request_message(&attester, &ctx, &SEAL_ID, count, &f_fold, EPOCH_V1);
        pb::SealBatchRequest {
            loader_context: Bytes::copy_from_slice(&ctx),
            fs_epoch: EPOCH_V1,
            count,
            f_fold: Bytes::copy_from_slice(&f_fold),
            attestation: Bytes::new(),
            attester: Bytes::copy_from_slice(&attester),
            seal_id: Bytes::copy_from_slice(&SEAL_ID),
            enclave_pk: Bytes::copy_from_slice(&enclave_public_key(seed)),
            enclave_sig: Bytes::copy_from_slice(&sign_as_enclave(seed, &message)),
            _unknown_fields: Default::default(),
        }
    }

    /// The honest request the registry accepts: the test enclave, for its own attester, over
    /// `(CTX, SEAL_ID, 5, [3; 32])`.
    fn honest_seal() -> pb::SealBatchRequest {
        signed_seal(&ENCLAVE_SEED, ATTESTER, CTX, 5, [3; 32])
    }

    /// A service whose registry knows the test enclave (so a correctly signed seal passes).
    fn sealing_service(dedup: MockDedup) -> FingerprintService<InProcessOprf, MockDedup> {
        FingerprintService::new(oprf(), dedup).with_enclave_registry(registry())
    }

    /// The claim-page item exactly as the producer signs it — restated here from the wire
    /// fields, NOT taken from the handler's own mapping, so the handler's mapping is tested.
    fn signed_item(item: &pb::compute_batch_fingerprint_request::Item) -> PageItem<'_> {
        let data = item
            .transaction_data
            .as_ref()
            .expect("test items carry data");
        let amount = data.amount.as_ref().expect("test items carry an amount");
        PageItem {
            item_id: item.item_id.as_ref(),
            bank_identifier: data.bank_identifier.as_ref(),
            currency: amount.currency.inner() as u32,
            units: amount.units,
            atto: amount.atto,
            settlement_date: data.settlement_date,
            direction: data.direction.inner() as u8,
        }
    }

    /// A claim page signed by `seed`'s enclave, declaring `attester`, over its own items.
    fn signed_page(
        seed: &[u8; 32],
        attester: [u8; 20],
        ctx: [u8; 32],
        items: Vec<pb::compute_batch_fingerprint_request::Item>,
    ) -> pb::ComputeBatchFingerprintRequest {
        let message = claim_page_message(&attester, &ctx, items.iter().map(signed_item));
        pb::ComputeBatchFingerprintRequest {
            transaction_batch: items,
            loader_context: Bytes::copy_from_slice(&ctx),
            page_sig: Bytes::copy_from_slice(&sign_as_enclave(seed, &message)),
            attester: Bytes::copy_from_slice(&attester),
            enclave_pk: Bytes::copy_from_slice(&enclave_public_key(seed)),
            _unknown_fields: Default::default(),
        }
    }

    /// The honest page: the test enclave, for its own attester, under `CTX`.
    fn honest_page(
        items: Vec<pb::compute_batch_fingerprint_request::Item>,
    ) -> pb::ComputeBatchFingerprintRequest {
        signed_page(&ENCLAVE_SEED, ATTESTER, CTX, items)
    }

    /// A service whose registry knows the test enclave (so a correctly signed page claims).
    fn claiming_service(dedup: MockDedup) -> FingerprintService<InProcessOprf, MockDedup> {
        FingerprintService::new(oprf(), dedup).with_enclave_registry(registry())
    }

    /// **The BDP's verification rule, written out over the response's own bytes** — the
    /// consumer's check (`bdp-sync-prover`'s `seal::verify_handle`) transliterated: decode the
    /// compressed key and signature (decoding IS the on-curve/subgroup validation), hash the
    /// message under the tag *the response delivered*, and pair. Deliberately built from
    /// commonware primitives rather than `FpSuite::verify_handle_bytes`, so it does not simply
    /// re-run the function the handler used.
    fn bdp_verify(group_key: &[u8], dst: &str, signature: &[u8], message: &[u8]) -> bool {
        use commonware_codec::DecodeExt;
        use commonware_math::algebra::HashToGroup;
        let (Ok(pk), Ok(sig)) = (
            <GroupKey<PsoFpV1>>::decode(group_key),
            <Point<PsoFpV1>>::decode(signature),
        ) else {
            return false;
        };
        let h = <Point<PsoFpV1> as HashToGroup>::hash_to_group(dst.as_bytes(), message);
        <PsoFpV1 as FpSuite>::Variant::verify(&pk, &h, &sig).is_ok()
    }

    /// The captured argument tuple of a `seal` call (so a test can assert the handler
    /// extracted the wire fields correctly, since the response echoes none of them):
    /// `(ctx, count, f_fold, attester, seal_id)`.
    type SealArgs = (LoaderContext, u32, u64, [u8; 32], [u8; 20], [u8; 32]);

    /// A dedup backend that replays a scripted sequence of [`ClaimStatus`] (one per
    /// claimed entry, in order) so the wire-mapping is tested independently of real
    /// consensus.
    ///
    /// The seal half models the ONE property the handler depends on: a certificate lives on
    /// the record, `certify` writes it there (first write wins), and a later `seal`/read of the
    /// same cursor returns the record as it now stands. Without that, the handler's "certify
    /// only an uncertified record, then answer from what was stored" could not be tested.
    struct MockDedup {
        statuses: Mutex<VecDeque<ClaimStatus>>,
        seals: Arc<Mutex<Vec<SealArgs>>>,
        /// The sealed records this backend holds, by cursor — the mock's replicated state.
        records: Mutex<HashMap<(LoaderContext, u32), SealRecord>>,
        /// Certification attempts, so a test can assert one happened (or did not).
        certifies: Arc<Mutex<Vec<(LoaderContext, u32)>>>,
        /// `certify` fails, standing in for a round whose apply was rejected.
        certify_fails: bool,
        /// The epoch directory entries this replica holds, by epoch.
        entries: HashMap<u32, SignedEpochEntry>,
    }
    impl MockDedup {
        fn new(statuses: impl IntoIterator<Item = ClaimStatus>) -> Self {
            Self {
                statuses: Mutex::new(statuses.into_iter().collect()),
                seals: Arc::new(Mutex::new(Vec::new())),
                records: Mutex::new(HashMap::new()),
                certifies: Arc::new(Mutex::new(Vec::new())),
                certify_fails: false,
                entries: HashMap::new(),
            }
        }
        /// A mock whose directory holds `entry` for its epoch.
        fn with_entry(mut self, entry: SignedEpochEntry) -> Self {
            self.entries.insert(entry.entry.epoch, entry);
            self
        }
        /// The mock plus a shared handle to inspect the seal args it captured.
        fn with_seal_capture() -> (Self, Arc<Mutex<Vec<SealArgs>>>) {
            let m = Self::new([]);
            let seals = m.seals.clone();
            (m, seals)
        }
        /// A mock already holding `record` under the tests' cursor — the read path's fixture,
        /// and the "a node that did not serve the seal answers it" one.
        fn with_stored_seal(record: SealRecord) -> Self {
            let m = Self::new([]);
            m.records
                .lock()
                .unwrap()
                .insert((LoaderContext::new(CTX), record.fs_epoch), record);
            m
        }
        /// A mock whose `certify` always fails: the failed-round path.
        fn refusing_certificates() -> Self {
            Self {
                certify_fails: true,
                ..Self::new([])
            }
        }
    }
    impl DedupBackend for MockDedup {
        async fn claim(
            &self,
            _fs_epoch: u32,
            entries: Vec<ClaimEntry>,
        ) -> Result<Vec<ClaimOutcome>, DedupBackendError> {
            let mut q = self.statuses.lock().unwrap();
            Ok(entries
                .iter()
                .map(|e| ClaimOutcome {
                    f: e.f,
                    status: q.pop_front().expect("scripted status"),
                })
                .collect())
        }
        async fn seal(
            &self,
            ctx: LoaderContext,
            fs_epoch: u32,
            count: u64,
            f_fold: [u8; 32],
            attester: [u8; 20],
            seal_id: [u8; 32],
        ) -> Result<SealHandle, DedupBackendError> {
            self.seals
                .lock()
                .unwrap()
                .push((ctx, fs_epoch, count, f_fold, attester, seal_id));
            // Idempotent, like the real apply: a re-seal of a sealed pool returns the record
            // as it stands, certificate included.
            let record = *self
                .records
                .lock()
                .unwrap()
                .entry((ctx, fs_epoch))
                .or_insert(SealRecord {
                    f_fold,
                    count,
                    applied_height: 7,
                    // The pool the request named; the day is the committee's own statement.
                    fs_epoch,
                    worldwide_day: SEAL_DAY,
                    // The two facts the front door verified, recorded as the real state
                    // machine records them (they are what the certificate is built from).
                    attester,
                    seal_id,
                    certificate: None,
                    state: SealState::Proposed,
                });
            Ok(SealHandle { ctx, record })
        }
        async fn certify(
            &self,
            ctx: LoaderContext,
            pool_epoch: u32,
            seal_id: [u8; 32],
            fs_epoch: u32,
            group_key: [u8; 96],
            signature: [u8; 48],
        ) -> Result<SealHandle, DedupBackendError> {
            self.certifies.lock().unwrap().push((ctx, fs_epoch));
            if self.certify_fails {
                return Err(DedupBackendError::Failed("certify refused".into()));
            }
            let mut records = self.records.lock().unwrap();
            let record = records
                .get_mut(&(ctx, pool_epoch))
                .filter(|r| r.seal_id == seal_id)
                .ok_or(DedupBackendError::Failed("not sealed".into()))?;
            // First write wins, exactly as the apply does.
            if record.certificate.is_none() {
                record.certificate = Some(SealCertificate {
                    fs_epoch,
                    group_key,
                    signature,
                });
            }
            Ok(SealHandle {
                ctx,
                record: *record,
            })
        }
        /// One attempt per pool in this fake: a named attempt is read only if it is that one.
        async fn get_sealed_batch(
            &self,
            ctx: LoaderContext,
            fs_epoch: u32,
            seal_id: Option<[u8; 32]>,
        ) -> Result<Option<SealRecord>, DedupBackendError> {
            Ok(self
                .records
                .lock()
                .unwrap()
                .get(&(ctx, fs_epoch))
                .copied()
                .filter(|r| seal_id.is_none_or(|id| id == r.seal_id)))
        }
        async fn get_epoch(
            &self,
            epoch: u32,
        ) -> Result<Option<SignedEpochEntry>, DedupBackendError> {
            Ok(self.entries.get(&epoch).cloned())
        }
    }

    /// The directory entry of `EPOCH_V1` as replicated state would hold it: `pk_att` is the
    /// test committee's attestation key, `sig_prev` a valid G1 point standing in for the
    /// previous committee's signature.
    fn signed_entry() -> SignedEpochEntry {
        let dealt = {
            let mut rng = StdRng::seed_from_u64(0x5e);
            LocalCommittee::<PsoFpV1>::generate(&mut rng, b"fp-grpc-dkg", 7)
                .unwrap()
                .dealt_key()
        };
        let pk_att: [u8; 96] = PsoFpV1::compress_key(dealt.att_sharing.public())
            .try_into()
            .unwrap();
        let entry = EpochEntry::new(
            EPOCH_V1,
            g2_to_eip2537(&pk_att).unwrap(),
            PsoFpV1::DST_SEAL.to_vec(),
            20_260_910,
            [0x11; 32],
            [0x22; 32],
        )
        .unwrap();
        let sig_prev: [u8; 48] =
            PsoFpV1::compress(&PsoFpV1::handle_point(b"a previous committee's signature"))
                .try_into()
                .unwrap();
        SignedEpochEntry {
            entry,
            sig_prev: Some(sig_prev),
        }
    }

    /// The wire form of a directory entry against the replicated one: the exact canonical
    /// bytes and digest, the decoded fields, and `sig_prev` widened to the EIP-2537 G1 layout.
    fn assert_entry_matches(wire: &pb::EpochEntry, want: &SignedEpochEntry) {
        assert_eq!(wire.epoch, want.entry.epoch);
        assert_eq!(
            wire.canonical.as_ref(),
            want.entry.canonical().as_slice(),
            "the exact canonical bytes"
        );
        assert_eq!(
            wire.digest.as_ref(),
            &want.entry.digest(),
            "keccak256(canonical)"
        );
        assert_eq!(
            wire.pk_att.as_ref(),
            &want.entry.pk_att,
            "PK_att in the EIP-2537 G2 layout"
        );
        assert_eq!(wire.dst.as_bytes(), want.entry.dst.as_slice());
        assert_eq!(wire.start_wwd, want.entry.start_wwd);
        assert_eq!(wire.members_hash.as_ref(), &want.entry.members_hash);
        assert_eq!(wire.prev_hash.as_ref(), &want.entry.prev_hash);
        match want.sig_prev {
            Some(compressed) => {
                assert_eq!(wire.sig_prev.len(), 128, "EIP-2537 G1");
                let wide: [u8; 128] = wire.sig_prev.as_ref().try_into().unwrap();
                assert_eq!(
                    g1_from_eip2537(&wide),
                    Some(compressed),
                    "sig_prev widens the stored signature"
                );
            }
            None => assert!(wire.sig_prev.is_empty(), "no signature ⇒ empty sig_prev"),
        }
    }

    // `GetEpoch` serves the entry replicated state holds, byte-exact, and `NOT_FOUND` for an
    // epoch this node's directory has no entry for (not finalized here, or a gap in the chain).
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn v2_get_epoch_serves_the_entry_and_not_found_otherwise() {
        let want = signed_entry();
        let svc = sealing_service(MockDedup::new([]).with_entry(want.clone()));
        let req = |epoch| {
            Request::new(pb::GetEpochRequest {
                epoch,
                _unknown_fields: Default::default(),
            })
        };
        let resp = svc
            .get_epoch(req(EPOCH_V1))
            .await
            .expect("found")
            .into_inner();
        assert_entry_matches(resp.entry.as_ref().expect("entry"), &want);

        let status = svc
            .get_epoch(req(EPOCH_V1 + 1))
            .await
            .expect_err("unknown epoch");
        assert_eq!(status.code(), Code::NotFound);

        // Epoch 0's shape: no predecessor, so no signature, and the wire says so with an
        // empty field rather than zero bytes.
        let genesis = SignedEpochEntry {
            entry: EpochEntry {
                epoch: 0,
                ..want.entry.clone()
            },
            sig_prev: None,
        };
        let svc = sealing_service(MockDedup::new([]).with_entry(genesis.clone()));
        let resp = svc.get_epoch(req(0)).await.expect("found").into_inner();
        assert_entry_matches(resp.entry.as_ref().expect("entry"), &genesis);

        // Without dedup wired there is no directory to read.
        let status = FingerprintService::new(oprf(), NoDedup)
            .get_epoch(req(0))
            .await
            .expect_err("no dedup");
        assert_eq!(status.code(), Code::FailedPrecondition);
    }

    // A certified seal response carries the SIGNING epoch's directory entry — the statement
    // that its `group_key` is that epoch's attestation key — and the read returns the same.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn v2_certified_seal_responses_carry_the_signing_epochs_entry() {
        let want = signed_entry();
        let svc = sealing_service(MockDedup::new([]).with_entry(want.clone()));
        let sealed = svc
            .seal_batch(Request::new(honest_seal()))
            .await
            .expect("seal")
            .into_inner();
        assert!(!sealed.handle_sig.is_empty(), "certified");
        let entry = sealed
            .epoch_entry
            .as_ref()
            .expect("the signing epoch's entry rides the seal response");
        assert_entry_matches(entry, &want);
        assert_eq!(
            entry.epoch, sealed.fs_epoch,
            "the entry is the certificate's signing epoch's"
        );
        // The certificate's key IS the entry's key: compressed on the seal, EIP-2537 on the entry.
        let group_key: [u8; 96] = sealed.group_key.as_ref().try_into().unwrap();
        assert_eq!(
            g2_to_eip2537(&group_key).unwrap().as_slice(),
            entry.pk_att.as_ref()
        );

        let read = svc
            .get_sealed_batch(Request::new(pb::GetSealedBatchRequest {
                fs_epoch: EPOCH_V1,
                loader_context: Bytes::copy_from_slice(&CTX),
                seal_id: Bytes::new(),
                _unknown_fields: Default::default(),
            }))
            .await
            .expect("read")
            .into_inner();
        assert_eq!(
            read.epoch_entry, sealed.epoch_entry,
            "the read serves the same entry"
        );

        // No certificate ⇒ no entry either (nothing states a signing epoch).
        let svc = sealing_service(MockDedup::refusing_certificates().with_entry(want));
        let uncertified = svc
            .seal_batch(Request::new(honest_seal()))
            .await
            .expect("seal")
            .into_inner();
        assert!(uncertified.handle_sig.is_empty());
        assert!(
            uncertified.epoch_entry.is_none(),
            "no certificate ⇒ no signing epoch to name"
        );
    }

    /// A committee that can no longer sign anything: every share it held has been erased (S4
    /// forward secrecy), so it serves no epoch. The read path must not care.
    struct ErasedCommittee;
    impl OprfBackend for ErasedCommittee {
        async fn fingerprint_batch(
            &self,
            epoch: u32,
            _preimages: Vec<Vec<u8>>,
        ) -> Result<Vec<ark_bn254::Fr>, crate::oprf_backend::OprfBackendError> {
            Err(crate::oprf_backend::OprfBackendError::UnknownEpoch { epoch })
        }
        async fn signing_epoch(&self) -> Option<u32> {
            None
        }
        async fn sign_seal_handle(
            &self,
            _fs_epoch: u32,
            _ctx: [u8; 32],
            _pool_epoch: u32,
            _seal_id: [u8; 32],
            _message: Vec<u8>,
        ) -> Result<crate::oprf_backend::HandleCertificate, crate::oprf_backend::OprfBackendError>
        {
            Err(crate::oprf_backend::OprfBackendError::Failed(
                "every share is erased".into(),
            ))
        }
    }

    fn oprf() -> InProcessOprf {
        let mut rng = StdRng::seed_from_u64(0x5e);
        let dealt = LocalCommittee::<PsoFpV1>::generate(&mut rng, b"fp-grpc-dkg", 7)
            .unwrap()
            .dealt_key();
        InProcessOprf::from_dealt(EPOCH_V1, &dealt)
    }

    fn item(id: &str, units: u64) -> pb::compute_batch_fingerprint_request::Item {
        pb::compute_batch_fingerprint_request::Item {
            item_id: FastStr::new(id),
            transaction_data: Some(pb::TransactionFingerprintData {
                bank_identifier: FastStr::new("dbc:GB:NWBK"),
                amount: Some(common::Money {
                    currency: common::Currency::CURRENCY_GBP,
                    units,
                    atto: 0,
                    _unknown_fields: Default::default(),
                }),
                settlement_date: SECS_V1,
                direction: pb::Direction::DIRECTION_DEBIT,
                _unknown_fields: Default::default(),
            }),
        }
    }

    // v2 compute_batch maps each dedup outcome to the wire (DedupStatus, winning_context).
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn v2_batch_maps_dedup_outcomes() {
        let winner = LoaderContext::new([0x77; 32]);
        // Distinct units ⇒ distinct F, so each item maps to its own scripted status.
        let svc = claiming_service(MockDedup::new([
            ClaimStatus::Claimed,
            ClaimStatus::Duplicate {
                winning_ctx: winner,
            },
            ClaimStatus::Idempotent,
        ]));
        let req = honest_page(vec![item("a", 11), item("b", 22), item("c", 33)]);
        let resp = svc
            .compute_batch_fingerprint(Request::new(req))
            .await
            .expect("v2 batch")
            .into_inner();
        let by_id: HashMap<_, _> = resp
            .results
            .into_iter()
            .map(|r| (r.item_id.to_string(), r))
            .collect();
        assert_eq!(by_id["a"].dedup_status, pb::DedupStatus::DEDUP_STATUS_FIRST);
        assert_eq!(
            by_id["b"].dedup_status,
            pb::DedupStatus::DEDUP_STATUS_DUPLICATE
        );
        assert_eq!(
            by_id["b"].winning_context.as_ref(),
            winner.as_bytes(),
            "duplicate echoes winning cursor"
        );
        assert_eq!(
            by_id["c"].dedup_status,
            pb::DedupStatus::DEDUP_STATUS_IDEMPOTENT
        );
        assert!(
            by_id["a"].winning_context.is_empty(),
            "first claim has no winner"
        );
    }

    // Two items in ONE batch sharing an F (identical tx fields ⇒ identical F) must keep
    // DISTINCT dedup verdicts by position — the first Claimed (FIRST), the second
    // Idempotent (IDEMPOTENT). A regression to an F-keyed map would collapse both to the
    // last verdict; this pins the positional mapping.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn v2_batch_same_fingerprint_items_do_not_collapse() {
        let svc = claiming_service(MockDedup::new([
            ClaimStatus::Claimed,
            ClaimStatus::Idempotent,
        ]));
        let req = honest_page(vec![item("a", 11), item("b", 11)]); // same units ⇒ same F
        let resp = svc
            .compute_batch_fingerprint(Request::new(req))
            .await
            .expect("v2 batch")
            .into_inner();
        let by_id: HashMap<_, _> = resp
            .results
            .iter()
            .map(|r| (r.item_id.to_string(), r))
            .collect();
        assert_eq!(by_id["a"].dedup_status, pb::DedupStatus::DEDUP_STATUS_FIRST);
        assert_eq!(
            by_id["b"].dedup_status,
            pb::DedupStatus::DEDUP_STATUS_IDEMPOTENT
        );
        assert_eq!(
            by_id["a"].fingerprint.as_ref().unwrap().fingerprint,
            by_id["b"].fingerprint.as_ref().unwrap().fingerprint,
            "same tx ⇒ same F on both items"
        );
    }

    // v2 requires a loader_context (it always dedups) — empty is rejected.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn v2_batch_requires_loader_context() {
        let svc = claiming_service(MockDedup::new([]));
        let req = pb::ComputeBatchFingerprintRequest {
            loader_context: Bytes::new(),
            ..honest_page(vec![item("a", 11)])
        };
        let status = svc
            .compute_batch_fingerprint(Request::new(req))
            .await
            .expect_err("must reject");
        assert_eq!(status.code(), Code::InvalidArgument);
    }

    // The page's identity fields are REQUIRED and fixed-width. A missing or mis-sized one is
    // INVALID_ARGUMENT (a shape problem, named) — and nothing is claimed: `MockDedup::new([])`
    // has no scripted outcome, so a claim reaching it would panic the test.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn v2_batch_requires_well_formed_identity_fields() {
        type Mutate = fn(&mut pb::ComputeBatchFingerprintRequest);
        let cases: [(&str, Mutate); 6] = [
            ("missing attester", |r| r.attester = Bytes::new()),
            ("missing enclave_pk", |r| r.enclave_pk = Bytes::new()),
            ("missing page_sig", |r| r.page_sig = Bytes::new()),
            ("short attester", |r| {
                r.attester = Bytes::copy_from_slice(&[0xA7; 19])
            }),
            ("short enclave_pk", |r| {
                r.enclave_pk = Bytes::copy_from_slice(&[1; 31])
            }),
            ("long page_sig", |r| {
                r.page_sig = Bytes::copy_from_slice(&[0; 65])
            }),
        ];
        for (case, mutate) in cases {
            let registry = registry();
            let lookups = registry.lookups.clone();
            let svc =
                FingerprintService::new(oprf(), MockDedup::new([])).with_enclave_registry(registry);
            let mut req = honest_page(vec![item("a", 11)]);
            mutate(&mut req);
            let status = svc
                .compute_batch_fingerprint(Request::new(req))
                .await
                .expect_err("must reject");
            assert_eq!(status.code(), Code::InvalidArgument, "{case}");
            assert_eq!(lookups.load(Ordering::SeqCst), 0, "{case}: no L2 read");
        }
    }

    // A page whose items were altered after signing — a field, the order, the number — does
    // not verify, and is refused before the registry is even asked: a forged page costs this
    // node neither an L2 read nor a committee round.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn v2_batch_refuses_a_tampered_page() {
        type Mutate = fn(&mut pb::ComputeBatchFingerprintRequest);
        let cases: [(&str, Mutate); 7] = [
            ("units", |r| {
                r.transaction_batch[0]
                    .transaction_data
                    .as_mut()
                    .unwrap()
                    .amount
                    .as_mut()
                    .unwrap()
                    .units += 1
            }),
            ("bank_identifier", |r| {
                r.transaction_batch[0]
                    .transaction_data
                    .as_mut()
                    .unwrap()
                    .bank_identifier = FastStr::new("dbc:GB:BARC")
            }),
            ("item_id", |r| {
                r.transaction_batch[0].item_id = FastStr::new("z")
            }),
            ("order", |r| r.transaction_batch.swap(0, 1)),
            ("dropped item", |r| {
                r.transaction_batch.pop();
            }),
            ("loader_context", |r| {
                r.loader_context = Bytes::copy_from_slice(&[0x44; 32])
            }),
            ("attester", |r| {
                r.attester = Bytes::copy_from_slice(&OTHER_ATTESTER)
            }),
        ];
        for (field, mutate) in cases {
            let registry = registry();
            let lookups = registry.lookups.clone();
            let svc =
                FingerprintService::new(oprf(), MockDedup::new([])).with_enclave_registry(registry);
            let mut req = honest_page(vec![item("a", 11), item("b", 22)]);
            mutate(&mut req);
            let status = svc
                .compute_batch_fingerprint(Request::new(req))
                .await
                .expect_err("must refuse");
            assert_eq!(status.code(), Code::PermissionDenied, "tampered {field}");
            assert_eq!(lookups.load(Ordering::SeqCst), 0, "{field}: no L2 read");
        }
    }

    // A correctly signed page is still refused unless the registry vouches for its key, AS an
    // active deployment, OF the attester the page declares. Each refusal is the whole point of
    // one of the three checks.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn v2_batch_refuses_an_enclave_the_registry_does_not_vouch_for() {
        let registry =
            || registry().with(&OTHER_SEED, EnclaveStatus::Inactive { attester: ATTESTER });
        let cases = [
            (
                "unregistered key",
                StaticRegistry::default(),
                honest_page(vec![item("a", 11)]),
            ),
            (
                "inactive deployment",
                registry(),
                signed_page(&OTHER_SEED, ATTESTER, CTX, vec![item("a", 11)]),
            ),
            (
                // Self-consistently signed for OTHER_ATTESTER by an enclave of ATTESTER: an
                // enclave may only ever speak for its own organisation.
                "another attester's name",
                registry(),
                signed_page(&ENCLAVE_SEED, OTHER_ATTESTER, CTX, vec![item("a", 11)]),
            ),
        ];
        for (case, registry, req) in cases {
            let svc =
                FingerprintService::new(oprf(), MockDedup::new([])).with_enclave_registry(registry);
            let status = svc
                .compute_batch_fingerprint(Request::new(req))
                .await
                .expect_err("must refuse");
            assert_eq!(status.code(), Code::PermissionDenied, "{case}");
        }
        // ...and with NO registry at all (the `NoEnclaves` default) the honest page is refused
        // too: a node that was never told where its enclaves come from fails closed.
        let bare = FingerprintService::new(oprf(), MockDedup::new([]));
        let status = bare
            .compute_batch_fingerprint(Request::new(honest_page(vec![item("a", 11)])))
            .await
            .expect_err("must refuse");
        assert_eq!(status.code(), Code::PermissionDenied, "no registry");
    }

    // A registry that cannot answer is UNAVAILABLE — retryable — never PERMISSION_DENIED: the
    // producer gives up on a denial, and this node's view of L2 being down says nothing about
    // the page. Nothing is claimed either way.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn v2_batch_is_unavailable_while_the_registry_is() {
        let svc = FingerprintService::new(oprf(), MockDedup::new([]))
            .with_enclave_registry(StaticRegistry::down());
        let status = svc
            .compute_batch_fingerprint(Request::new(honest_page(vec![item("a", 11)])))
            .await
            .expect_err("must not claim");
        assert_eq!(status.code(), Code::Unavailable);
    }

    // Only the enum numbers are range-checked before the signature, and only because they
    // enter the signed bytes at fixed width: a `direction` past one byte would otherwise alias
    // an in-range one under the same signature.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn v2_batch_refuses_an_enum_number_the_signed_bytes_cannot_hold() {
        let svc = claiming_service(MockDedup::new([]));
        let mut req = honest_page(vec![item("a", 11)]);
        req.transaction_batch[0]
            .transaction_data
            .as_mut()
            .unwrap()
            .direction = pb::Direction::from(257);
        let status = svc
            .compute_batch_fingerprint(Request::new(req))
            .await
            .expect_err("must reject");
        assert_eq!(status.code(), Code::InvalidArgument);
    }

    // `enclaves { authenticate = false }`: an UNSIGNED page with no identity at all claims.
    // The registry is not consulted (the service still holds the `NoEnclaves` default).
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn v2_batch_skips_the_enclave_check_when_authentication_is_off() {
        let svc = FingerprintService::new(oprf(), MockDedup::new([ClaimStatus::Claimed]))
            .without_enclave_authentication();
        let req = pb::ComputeBatchFingerprintRequest {
            page_sig: Bytes::new(),
            attester: Bytes::new(),
            enclave_pk: Bytes::new(),
            ..honest_page(vec![item("a", 11)])
        };
        let resp = svc
            .compute_batch_fingerprint(Request::new(req))
            .await
            .expect("unsigned page claimed")
            .into_inner();
        assert_eq!(resp.results.len(), 1);
    }

    // v2 seal_batch echoes the finalized handle AND extracts the wire fields correctly
    // (cursor, count, f_fold, attester, seal_id) — verified via the captured backend args,
    // since the response echoes none of them.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn v2_seal_batch_returns_handle_and_forwards_fields() {
        let (mock, seals) = MockDedup::with_seal_capture();
        let svc = sealing_service(mock);
        let resp = svc
            .seal_batch(Request::new(honest_seal()))
            .await
            .expect("seal")
            .into_inner();
        assert!(resp.sealed);
        assert_eq!(resp.applied_height, 7);
        let captured = seals.lock().unwrap();
        assert_eq!(captured.len(), 1);
        let (ctx, fs_epoch, count, f_fold, attester, seal_id) = captured[0];
        assert_eq!(ctx.as_bytes(), &CTX, "cursor forwarded");
        assert_eq!(fs_epoch, EPOCH_V1, "the pool the request named forwarded");
        assert_eq!(count, 5, "count forwarded");
        assert_eq!(f_fold, [3; 32], "f_fold forwarded");
        // The attester reaches the state machine only after being VERIFIED here, which is what
        // makes it an established fact on the record rather than a relayed claim.
        assert_eq!(attester, ATTESTER, "the verified attester forwarded");
        assert_eq!(seal_id, SEAL_ID, "seal_id forwarded");
    }

    /// The `v3` handle message for the record `honest_seal()` produces, under `fs_epoch`.
    fn expected_message(fs_epoch: u32) -> Vec<u8> {
        handle_message(&attester(), &CTX, &SEAL_ID, 5, &[3; 32], fs_epoch, SEAL_DAY)
    }

    // The seal certificate: a correctly signed request comes back with a threshold signature
    // over the `v3` handle, and it verifies under the BDP's own rule, over the response's own
    // bytes — and over a message built from the RECORD's count and fold, which is what `v3`
    // added: a certificate that did not commit to the batch's contents certified only that
    // SOMETHING was sealed under this cursor.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn v2_seal_batch_returns_a_verifiable_certificate() {
        let svc = sealing_service(MockDedup::new([]));
        let resp = svc
            .seal_batch(Request::new(honest_seal()))
            .await
            .expect("seal")
            .into_inner();

        assert!(resp.sealed);
        assert_eq!(
            resp.fs_epoch, EPOCH_V1,
            "the epoch the certificate was signed under"
        );
        assert_eq!(
            resp.worldwide_day, SEAL_DAY,
            "the day the committee dated the batch to"
        );
        assert_eq!(resp.group_key.len(), 96, "PK_att is a compressed G2 point");
        assert_eq!(
            resp.handle_sig.len(),
            48,
            "the handle signature is a compressed G1 point"
        );
        assert_eq!(
            resp.dst.as_str(),
            "PSO-FP-v1-SEAL_BLS12381G1_XMD:SHA-256_SSWU_RO_",
            "the tag is delivered so the BDP hardcodes nothing"
        );
        assert!(
            resp.dst.is_ascii() && !resp.dst.is_empty(),
            "the BDP refuses any other shape"
        );

        // The consumer's check, over exactly what the wire carries.
        let message = expected_message(resp.fs_epoch);
        assert!(
            bdp_verify(
                resp.group_key.as_ref(),
                resp.dst.as_str(),
                resp.handle_sig.as_ref(),
                &message
            ),
            "e(handle_sig, G2) == e(H2C(handle_message, dst), group_key) must hold"
        );
        // ...and only over that message: a handle re-dated by an untrusted host does not verify.
        let redated = handle_message(
            &attester(),
            &CTX,
            &SEAL_ID,
            5,
            &[3; 32],
            resp.fs_epoch,
            SEAL_DAY + 1,
        );
        assert!(
            !bdp_verify(
                resp.group_key.as_ref(),
                resp.dst.as_str(),
                resp.handle_sig.as_ref(),
                &redated
            ),
            "the signed day is bound"
        );
        // Nor over other CONTENTS — the `v3` binding: same cursor, same attempt, one record more.
        let restated = handle_message(
            &attester(),
            &CTX,
            &SEAL_ID,
            6,
            &[3; 32],
            resp.fs_epoch,
            SEAL_DAY,
        );
        assert!(
            !bdp_verify(
                resp.group_key.as_ref(),
                resp.dst.as_str(),
                resp.handle_sig.as_ref(),
                &restated
            ),
            "the signed count is bound"
        );
        let refolded = handle_message(
            &attester(),
            &CTX,
            &SEAL_ID,
            5,
            &[4; 32],
            resp.fs_epoch,
            SEAL_DAY,
        );
        assert!(
            !bdp_verify(
                resp.group_key.as_ref(),
                resp.dst.as_str(),
                resp.handle_sig.as_ref(),
                &refolded
            ),
            "the signed fold is bound"
        );
        // Nor under the OPRF tag — the domain separation the whole single-key design rests on.
        assert!(
            !bdp_verify(
                resp.group_key.as_ref(),
                "PSO-FP-v1-H2C_BLS12381G1_XMD:SHA-256_SSWU_RO_",
                resp.handle_sig.as_ref(),
                &message
            ),
            "a handle signature must not verify under the OPRF tag"
        );
    }

    // The certificate goes into REPLICATED STATE, and the response is answered from what was
    // stored — so a retry signs nothing at all and returns the original bytes.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn v2_the_certificate_is_stored_and_a_retry_returns_the_same_bytes() {
        let mock = MockDedup::new([]);
        let certifies = mock.certifies.clone();
        let svc = sealing_service(mock);

        let first = svc
            .seal_batch(Request::new(honest_seal()))
            .await
            .expect("seal")
            .into_inner();
        assert!(!first.handle_sig.is_empty(), "the seal certified");
        assert_eq!(
            certifies.lock().unwrap().len(),
            1,
            "one certification round"
        );

        // The lost-response retry: the identical tuple, answered from the stored certificate.
        let retry = svc
            .seal_batch(Request::new(honest_seal()))
            .await
            .expect("retry")
            .into_inner();
        assert_eq!(
            retry.handle_sig, first.handle_sig,
            "the ORIGINAL certificate, byte for byte"
        );
        assert_eq!(retry.group_key, first.group_key);
        assert_eq!(retry.fs_epoch, first.fs_epoch);
        assert_eq!(retry.worldwide_day, first.worldwide_day);
        assert_eq!(
            certifies.lock().unwrap().len(),
            1,
            "a certified record is never re-signed"
        );
    }

    // A certification that fails leaves the attempt recorded with no certificate — the contracted
    // empty-`handle_sig` answer, not an error — and a replayed `SealBatch` runs the round
    // again. That is how a failed round heals, and why the retry is keyed on the record's
    // state rather than on whether this call cut the record.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn v2_a_failed_certification_leaves_the_seal_and_heals_on_replay() {
        let failing = MockDedup::refusing_certificates();
        let attempts = failing.certifies.clone();
        let svc = sealing_service(failing);

        let resp = svc
            .seal_batch(Request::new(honest_seal()))
            .await
            .expect("seal succeeds")
            .into_inner();
        assert!(resp.sealed, "the batch is sealed regardless");
        assert_eq!(resp.applied_height, 7);
        assert!(
            resp.handle_sig.is_empty(),
            "empty handle_sig means no certificate"
        );
        assert!(resp.group_key.is_empty());
        assert!(resp.dst.is_empty());
        assert_eq!(
            resp.fs_epoch, 0,
            "no certificate ⇒ no signing epoch to state"
        );
        assert_eq!(attempts.lock().unwrap().len(), 1);

        // The replay tries again (the record still carries none) — here it is allowed to
        // succeed, standing in for the transient failure clearing.
        let healing = MockDedup::new([]);
        let attempts = healing.certifies.clone();
        let svc = sealing_service(healing);
        svc.seal_batch(Request::new(honest_seal()))
            .await
            .expect("seal");
        let replay = svc
            .seal_batch(Request::new(honest_seal()))
            .await
            .expect("replay")
            .into_inner();
        assert!(
            !replay.handle_sig.is_empty(),
            "an uncertified record is certified on replay"
        );
        assert_eq!(
            attempts.lock().unwrap().len(),
            1,
            "and once certified, never again"
        );
    }

    // The certificate is signed under the LIVE epoch. The stored record is pooled under an
    // older one, so a handler that signed under `record.fs_epoch` would ask for a key whose
    // shares are being erased precisely so they cannot be used later.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn v2_the_certificate_names_the_live_signing_epoch() {
        let pooled_earlier = SealRecord {
            f_fold: [3; 32],
            count: 5,
            applied_height: 7,
            fs_epoch: EPOCH_V1 - 1,
            worldwide_day: SEAL_DAY,
            attester: attester(),
            seal_id: SEAL_ID,
            certificate: None,
            state: SealState::Proposed,
        };
        let svc = sealing_service(MockDedup::with_stored_seal(pooled_earlier));
        let resp = svc
            .seal_batch(Request::new(honest_seal()))
            .await
            .expect("seal")
            .into_inner();

        assert_eq!(
            resp.fs_epoch, EPOCH_V1,
            "signed under the epoch the node serves NOW"
        );
        assert!(
            bdp_verify(
                resp.group_key.as_ref(),
                resp.dst.as_str(),
                resp.handle_sig.as_ref(),
                &expected_message(EPOCH_V1)
            ),
            "the message binds the SIGNING epoch, so it verifies under the live key"
        );
    }

    // The four identity fields are REQUIRED. An omitted one is INVALID_ARGUMENT (a shape
    // problem, named), not PERMISSION_DENIED (an authorisation verdict) — and in every case
    // NOTHING reaches consensus: an unauthenticated seal must leave no trace in replicated state.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn v2_seal_batch_requires_its_identity_fields() {
        type Mutate = fn(&mut pb::SealBatchRequest);
        let cases: [(&str, Mutate); 4] = [
            ("attester", |r| r.attester = Bytes::new()),
            ("seal_id", |r| r.seal_id = Bytes::new()),
            ("enclave_pk", |r| r.enclave_pk = Bytes::new()),
            ("enclave_sig", |r| r.enclave_sig = Bytes::new()),
        ];
        for (name, mutate) in cases {
            let (mock, seals) = MockDedup::with_seal_capture();
            let svc = sealing_service(mock);
            let mut req = honest_seal();
            mutate(&mut req);
            let status = svc
                .seal_batch(Request::new(req))
                .await
                .expect_err("must reject");
            assert_eq!(status.code(), Code::InvalidArgument, "missing {name}");
            assert!(
                seals.lock().unwrap().is_empty(),
                "missing {name} must not reach consensus"
            );
        }
    }

    // A present-but-wrong-length identity field is a producer bug that must be named, not
    // signed over or hashed into a message that then fails to authenticate for no visible
    // reason. Checked BEFORE anything is submitted.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn v2_seal_batch_rejects_malformed_identity_fields() {
        type Mutate = fn(&mut pb::SealBatchRequest);
        let cases: [(&str, Mutate); 4] = [
            ("attester", |r| {
                r.attester = Bytes::copy_from_slice(&[0xA7; 19])
            }),
            ("seal_id", |r| {
                r.seal_id = Bytes::copy_from_slice(&[0x5D; 16])
            }),
            ("enclave_pk", |r| {
                r.enclave_pk = Bytes::copy_from_slice(&[1; 33])
            }),
            ("enclave_sig", |r| {
                r.enclave_sig = Bytes::copy_from_slice(&[0u8; 65])
            }),
        ];
        for (name, mutate) in cases {
            let (mock, seals) = MockDedup::with_seal_capture();
            let svc = sealing_service(mock);
            let mut req = honest_seal();
            mutate(&mut req);
            let status = svc
                .seal_batch(Request::new(req))
                .await
                .expect_err("must reject");
            assert_eq!(status.code(), Code::InvalidArgument, "short {name}");
            assert!(
                seals.lock().unwrap().is_empty(),
                "short {name} must not reach consensus"
            );
        }
    }

    // An enclave nobody registered cannot seal, however valid its signature: the signature
    // proves who signed, the REGISTRY decides who may. This is the whole ownership check.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn v2_seal_batch_refuses_an_unregistered_enclave() {
        let mock = MockDedup::new([]);
        let seals = mock.seals.clone();
        let certifies = mock.certifies.clone();
        let svc = sealing_service(mock);
        // Correctly signed, self-consistent — and by a key this network never registered.
        let req = signed_seal(&OTHER_SEED, ATTESTER, CTX, 5, [3; 32]);
        let status = svc
            .seal_batch(Request::new(req))
            .await
            .expect_err("must refuse");
        assert_eq!(status.code(), Code::PermissionDenied);
        assert!(
            seals.lock().unwrap().is_empty(),
            "an unregistered enclave must not reach consensus"
        );
        // ...and no committee round ran either. The certification path is reachable ONLY
        // through an authenticated seal, so an unauthenticated caller cannot make this node
        // gather, hash-to-curve or sign anything — there is no signing lever in front of the
        // enclave check.
        assert!(
            certifies.lock().unwrap().is_empty(),
            "a refused seal must not certify anything"
        );

        // ...and with NO registry at all (the `NoEnclaves` default) even the honest enclave is
        // refused: a node that was never told where its enclaves come from fails closed.
        let bare = FingerprintService::new(oprf(), MockDedup::new([]));
        let status = bare
            .seal_batch(Request::new(honest_seal()))
            .await
            .expect_err("must refuse");
        assert_eq!(
            status.code(),
            Code::PermissionDenied,
            "no registry ⇒ nobody may seal"
        );
    }

    // A registered deployment L2 no longer trusts — retiring past its grace, a suspended
    // attester, a measurement taken off the allowlist — may not seal.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn v2_seal_batch_refuses_an_inactive_deployment() {
        let (mock, seals) = MockDedup::with_seal_capture();
        let svc = FingerprintService::new(oprf(), mock).with_enclave_registry(
            StaticRegistry::default().with(
                &ENCLAVE_SEED,
                EnclaveStatus::Inactive { attester: ATTESTER },
            ),
        );
        let status = svc
            .seal_batch(Request::new(honest_seal()))
            .await
            .expect_err("must refuse");
        assert_eq!(status.code(), Code::PermissionDenied);
        assert!(
            status.message().contains("not active"),
            "{}",
            status.message()
        );
        assert!(seals.lock().unwrap().is_empty());
    }

    // `enclaves { authenticate = false }`: an UNSIGNED seal by an attester nobody registered is
    // accepted, and the declared attester is what reaches consensus. The registry is not
    // consulted (the service still holds the `NoEnclaves` default). A declared attester of the
    // wrong shape is still an InvalidArgument — it enters the record.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn v2_seal_batch_skips_the_enclave_check_when_authentication_is_off() {
        let (mock, seals) = MockDedup::with_seal_capture();
        let svc = FingerprintService::new(oprf(), mock).without_enclave_authentication();
        let req = pb::SealBatchRequest {
            enclave_pk: Bytes::new(),
            enclave_sig: Bytes::new(),
            ..signed_seal(&OTHER_SEED, OTHER_ATTESTER, CTX, 5, [3; 32])
        };
        let resp = svc
            .seal_batch(Request::new(req))
            .await
            .expect("unsigned seal accepted")
            .into_inner();
        assert!(resp.sealed);
        {
            let captured = seals.lock().unwrap();
            assert_eq!(captured.len(), 1);
            assert_eq!(
                captured[0].4, OTHER_ATTESTER,
                "the declared attester forwarded as-is"
            );
        }

        let mut req = honest_seal();
        req.attester = Bytes::from_static(&[1; 19]);
        let status = svc
            .seal_batch(Request::new(req))
            .await
            .expect_err("must reject");
        assert_eq!(
            status.code(),
            Code::InvalidArgument,
            "the attester still has to be 20 bytes"
        );
    }

    // An enclave of one attester, self-consistently signing a seal in ANOTHER attester's name:
    // refused. Without this comparison any registered enclave could seal under any
    // organisation's name — and the handle the committee signs names the attester.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn v2_seal_batch_refuses_another_attesters_name() {
        let (mock, seals) = MockDedup::with_seal_capture();
        let svc = FingerprintService::new(oprf(), mock).with_enclave_registry(registry().with(
            &OTHER_SEED,
            EnclaveStatus::Active {
                attester: OTHER_ATTESTER,
            },
        ));
        let req = signed_seal(&ENCLAVE_SEED, OTHER_ATTESTER, CTX, 5, [3; 32]);
        let status = svc
            .seal_batch(Request::new(req))
            .await
            .expect_err("must refuse");
        assert_eq!(status.code(), Code::PermissionDenied);
        assert!(
            status.message().contains("different attester"),
            "{}",
            status.message()
        );
        assert!(
            seals.lock().unwrap().is_empty(),
            "a mismatch must not reach consensus"
        );
    }

    // Every signed field is bound: tampering with the attester, the cursor, the attempt id, the
    // count, the fold or the pool after signing breaks the signature, so the seal is refused —
    // before the registry is even asked. This is what makes the signature an authorisation of
    // one specific batch rather than of the sealer.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn v2_seal_batch_refuses_a_tampered_request() {
        type Mutate = fn(&mut pb::SealBatchRequest);
        let cases: [(&str, Mutate); 6] = [
            ("attester", |r| {
                r.attester = Bytes::copy_from_slice(&OTHER_ATTESTER)
            }),
            ("loader_context", |r| {
                r.loader_context = Bytes::copy_from_slice(&[0x44; 32])
            }),
            ("seal_id", |r| {
                r.seal_id = Bytes::copy_from_slice(&[0x11; 32])
            }),
            ("count", |r| r.count += 1),
            ("f_fold", |r| r.f_fold = Bytes::copy_from_slice(&[4; 32])),
            ("fs_epoch", |r| r.fs_epoch += 1),
        ];
        for (field, mutate) in cases {
            let (mock, seals) = MockDedup::with_seal_capture();
            let registry = registry();
            let lookups = registry.lookups.clone();
            let svc = FingerprintService::new(oprf(), mock).with_enclave_registry(registry);
            let mut req = honest_seal();
            mutate(&mut req);
            let status = svc
                .seal_batch(Request::new(req))
                .await
                .expect_err("must refuse");
            assert_eq!(status.code(), Code::PermissionDenied, "tampered {field}");
            assert!(
                seals.lock().unwrap().is_empty(),
                "tampered {field} must not reach consensus"
            );
            assert_eq!(lookups.load(Ordering::SeqCst), 0, "{field}: no L2 read");
        }
    }

    // The same attacks stated from the other side: a signature the enclave really made, but
    // over ANOTHER cursor or ANOTHER attempt, does not authorise this one. (A replay of an old
    // authorisation onto a new batch is exactly the case this refuses.)
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn v2_seal_batch_refuses_a_signature_over_another_batch() {
        // Signed over a different cursor, transplanted onto this request.
        let elsewhere = signed_seal(&ENCLAVE_SEED, ATTESTER, [0x99; 32], 5, [3; 32]);
        let mut req = honest_seal();
        req.enclave_sig = elsewhere.enclave_sig;
        let svc = sealing_service(MockDedup::new([]));
        assert_eq!(
            svc.seal_batch(Request::new(req))
                .await
                .expect_err("must refuse")
                .code(),
            Code::PermissionDenied,
            "a signature over another cursor authorises nothing here"
        );

        // Signed over a different attempt id, same everything else.
        let other_attempt =
            fp_core::seal_request_message(&ATTESTER, &CTX, &[0x11; 32], 5, &[3; 32], EPOCH_V1);
        let mut req = honest_seal();
        req.enclave_sig = Bytes::copy_from_slice(&sign_as_enclave(&ENCLAVE_SEED, &other_attempt));
        let svc = sealing_service(MockDedup::new([]));
        assert_eq!(
            svc.seal_batch(Request::new(req))
                .await
                .expect_err("must refuse")
                .code(),
            Code::PermissionDenied,
            "a signature over another seal_id authorises nothing here"
        );

        // A claim-page signature is never a seal authorisation: the tags differ.
        let page = honest_page(vec![item("a", 11)]);
        let mut req = honest_seal();
        req.enclave_sig = page.page_sig;
        let svc = sealing_service(MockDedup::new([]));
        assert_eq!(
            svc.seal_batch(Request::new(req))
                .await
                .expect_err("must refuse")
                .code(),
            Code::PermissionDenied,
            "a page signature authorises no seal"
        );
    }

    // A registry that cannot answer is UNAVAILABLE, never PERMISSION_DENIED — the BDP treats a
    // denial as final and would deliver the pool unsealed over this node's own outage.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn v2_seal_batch_is_unavailable_while_the_registry_is() {
        let (mock, seals) = MockDedup::with_seal_capture();
        let svc =
            FingerprintService::new(oprf(), mock).with_enclave_registry(StaticRegistry::down());
        let status = svc
            .seal_batch(Request::new(honest_seal()))
            .await
            .expect_err("must not seal");
        assert_eq!(status.code(), Code::Unavailable);
        assert!(seals.lock().unwrap().is_empty());
    }

    // seal_batch rejects malformed input: an empty cursor, and a present-but-wrong-length f_fold.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn v2_seal_batch_rejects_bad_input() {
        let svc = sealing_service(MockDedup::new([]));
        // Empty cursor → InvalidArgument.
        let req = pb::SealBatchRequest {
            loader_context: Bytes::new(),
            ..honest_seal()
        };
        assert_eq!(
            svc.seal_batch(Request::new(req))
                .await
                .expect_err("empty ctx")
                .code(),
            Code::InvalidArgument
        );

        // A malformed `f_fold` IS rejected — the FS reads it, so a producer's encoder bug should
        // surface here rather than as a binding that fails for no visible reason.
        let req = pb::SealBatchRequest {
            f_fold: Bytes::copy_from_slice(&[3; 16]),
            ..honest_seal()
        };
        assert_eq!(
            svc.seal_batch(Request::new(req))
                .await
                .expect_err("short f_fold")
                .code(),
            Code::InvalidArgument
        );
    }

    // GetSealedBatch returns the finalized record for a sealed cursor — **including the
    // certificate replicated state holds**, and including the attester and attempt id, so a
    // reader can rebuild the signed message from this response alone. This node never served
    // the seal (it only holds the record) and never signs on this path.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn v2_get_sealed_batch_returns_record_and_certificate() {
        let certificate = SealCertificate {
            fs_epoch: 12,
            group_key: [0x6B; 96],
            signature: [0x51; 48],
        };
        let record = SealRecord {
            f_fold: [1; 32],
            count: 9,
            applied_height: 42,
            fs_epoch: EPOCH_V1,
            worldwide_day: SEAL_DAY,
            attester: attester(),
            seal_id: SEAL_ID,
            certificate: Some(certificate),
            state: SealState::Proposed,
        };
        let mock = MockDedup::with_stored_seal(record);
        let certifies = mock.certifies.clone();
        let svc = sealing_service(mock);
        let req = pb::GetSealedBatchRequest {
            fs_epoch: EPOCH_V1,
            loader_context: Bytes::copy_from_slice(&CTX),
            seal_id: Bytes::new(),
            _unknown_fields: Default::default(),
        };
        let resp = svc
            .get_sealed_batch(Request::new(req))
            .await
            .expect("read")
            .into_inner();
        assert!(resp.sealed);
        assert_eq!(
            resp.f_fold.as_ref(),
            &[1; 32],
            "the read returns the stored, FS-computed fold"
        );
        assert_eq!(resp.count, 9);
        assert_eq!(resp.applied_height, 42);
        assert_eq!(resp.worldwide_day, SEAL_DAY);
        // The certificate, verbatim — epoch, key and signature as stored.
        assert_eq!(
            resp.fs_epoch, 12,
            "the CERTIFICATE's signing epoch, not the pool epoch"
        );
        assert_eq!(resp.group_key.as_ref(), &[0x6B; 96]);
        assert_eq!(resp.handle_sig.as_ref(), &[0x51; 48]);
        assert_eq!(
            resp.dst.as_str(),
            "PSO-FP-v1-SEAL_BLS12381G1_XMD:SHA-256_SSWU_RO_"
        );
        // ...and the two remaining inputs of the signed message.
        assert_eq!(resp.attester.as_ref(), &attester());
        assert_eq!(resp.seal_id.as_ref(), &SEAL_ID);
        assert_eq!(resp.state, pb::SealState::SEAL_STATE_PROPOSED);
        assert!(
            certifies.lock().unwrap().is_empty(),
            "the read path signs nothing"
        );
    }

    // The read returns the IDENTICAL certificate `SealBatch` did, for the same sealed batch —
    // because both answer from the record, so a caller that lost the seal response recovers it
    // byte for byte rather than something merely equivalent.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn v2_get_sealed_batch_returns_the_same_certificate_as_seal_batch() {
        let svc = sealing_service(MockDedup::new([]));
        let sealed = svc
            .seal_batch(Request::new(honest_seal()))
            .await
            .expect("seal")
            .into_inner();
        let read = svc
            .get_sealed_batch(Request::new(pb::GetSealedBatchRequest {
                fs_epoch: EPOCH_V1,
                loader_context: Bytes::copy_from_slice(&CTX),
                seal_id: Bytes::new(),
                _unknown_fields: Default::default(),
            }))
            .await
            .expect("read")
            .into_inner();

        assert_eq!(read.fs_epoch, sealed.fs_epoch);
        assert_eq!(read.worldwide_day, sealed.worldwide_day);
        assert_eq!(read.group_key, sealed.group_key, "the same committee key");
        assert_eq!(read.dst, sealed.dst, "the same tag");
        assert_eq!(
            read.handle_sig, sealed.handle_sig,
            "byte-identical signature"
        );
        assert!(
            !read.handle_sig.is_empty(),
            "and it is a real certificate, not two empties"
        );
        // The read is self-sufficient: the message can be rebuilt from it alone.
        let message = handle_message(
            &read.attester.as_ref().try_into().expect("20-byte attester"),
            &CTX,
            read.seal_id.as_ref(),
            read.count,
            &read.f_fold.as_ref().try_into().expect("32-byte fold"),
            read.fs_epoch,
            read.worldwide_day,
        );
        assert!(
            bdp_verify(
                read.group_key.as_ref(),
                read.dst.as_str(),
                read.handle_sig.as_ref(),
                &message
            ),
            "the handle message rebuilt from the READ ALONE must verify"
        );
    }

    // A sealed record with no certificate reads back as sealed with an empty `handle_sig` —
    // "no certificate available", never a signing attempt.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn v2_get_sealed_batch_without_a_certificate_returns_none_and_does_not_sign() {
        let record = SealRecord {
            f_fold: [1; 32],
            count: 9,
            applied_height: 42,
            fs_epoch: EPOCH_V1,
            worldwide_day: SEAL_DAY,
            attester: attester(),
            seal_id: SEAL_ID,
            certificate: None,
            state: SealState::Proposed,
        };
        let mock = MockDedup::with_stored_seal(record);
        let certifies = mock.certifies.clone();
        let svc = sealing_service(mock);
        let resp = svc
            .get_sealed_batch(Request::new(pb::GetSealedBatchRequest {
                fs_epoch: EPOCH_V1,
                loader_context: Bytes::copy_from_slice(&CTX),
                seal_id: Bytes::new(),
                _unknown_fields: Default::default(),
            }))
            .await
            .expect("read")
            .into_inner();
        assert!(resp.sealed, "the batch is sealed");
        assert!(
            resp.handle_sig.is_empty(),
            "and simply has no certificate yet"
        );
        assert!(resp.group_key.is_empty());
        assert!(resp.dst.is_empty());
        assert!(
            certifies.lock().unwrap().is_empty(),
            "the read must never certify"
        );
    }

    // The certificate outlives the key that made it. This node holds NO shares at all — the
    // signing epoch's are erased — and the read still answers with the stored certificate,
    // because reading is not signing. A read that re-derived the signature could not do this,
    // which is the concrete reason the certificate is replicated state.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn v2_a_certificate_survives_the_erasure_of_its_signing_epoch() {
        let certificate = SealCertificate {
            fs_epoch: 12,
            group_key: [0x6B; 96],
            signature: [0x51; 48],
        };
        let record = SealRecord {
            f_fold: [1; 32],
            count: 9,
            applied_height: 42,
            fs_epoch: EPOCH_V1,
            worldwide_day: SEAL_DAY,
            attester: attester(),
            seal_id: SEAL_ID,
            certificate: Some(certificate),
            state: SealState::Proposed,
        };
        let svc = FingerprintService::new(ErasedCommittee, MockDedup::with_stored_seal(record))
            .with_enclave_registry(registry());
        let resp = svc
            .get_sealed_batch(Request::new(pb::GetSealedBatchRequest {
                fs_epoch: EPOCH_V1,
                loader_context: Bytes::copy_from_slice(&CTX),
                seal_id: Bytes::new(),
                _unknown_fields: Default::default(),
            }))
            .await
            .expect("read")
            .into_inner();
        assert!(resp.sealed);
        assert_eq!(
            resp.fs_epoch, 12,
            "the certificate's own epoch, long retired"
        );
        assert_eq!(resp.group_key.as_ref(), &[0x6B; 96]);
        assert_eq!(
            resp.handle_sig.as_ref(),
            &[0x51; 48],
            "served whole, with nothing re-signed"
        );
    }

    // GetSealedBatch on an unsealed cursor is a normal negative answer (sealed=false), not an error.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn v2_get_sealed_batch_unsealed_is_negative() {
        let svc = sealing_service(MockDedup::new([]));
        let req = pb::GetSealedBatchRequest {
            fs_epoch: EPOCH_V1,
            loader_context: Bytes::copy_from_slice(&[0x33; 32]),
            seal_id: Bytes::new(),
            _unknown_fields: Default::default(),
        };
        let resp = svc
            .get_sealed_batch(Request::new(req))
            .await
            .expect("read")
            .into_inner();
        assert!(!resp.sealed);
        assert_eq!(resp.count, 0);
        assert_eq!(resp.applied_height, 0);
        assert!(resp.f_fold.is_empty());
    }

    // GetSealedBatch requires a cursor.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn v2_get_sealed_batch_requires_loader_context() {
        let svc = sealing_service(MockDedup::new([]));
        let req = pb::GetSealedBatchRequest {
            fs_epoch: EPOCH_V1,
            loader_context: Bytes::new(),
            seal_id: Bytes::new(),
            _unknown_fields: Default::default(),
        };
        let status = svc
            .get_sealed_batch(Request::new(req))
            .await
            .expect_err("must reject");
        assert_eq!(status.code(), Code::InvalidArgument);
    }

    // The read reports the attempt's state, and an optional `seal_id` names the attempt: the
    // named attempt when it exists, `sealed = false` for one never proposed, and a malformed id
    // refused as INVALID_ARGUMENT rather than read as "no attempt named".
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn v2_get_sealed_batch_reports_state_and_reads_a_named_attempt() {
        let record = SealRecord {
            f_fold: [1; 32],
            count: 9,
            applied_height: 42,
            fs_epoch: EPOCH_V1,
            worldwide_day: SEAL_DAY,
            attester: attester(),
            seal_id: SEAL_ID,
            certificate: None,
            state: SealState::Confirmed,
        };
        let svc = sealing_service(MockDedup::with_stored_seal(record));
        let read = |seal_id: &[u8]| pb::GetSealedBatchRequest {
            fs_epoch: EPOCH_V1,
            loader_context: Bytes::copy_from_slice(&CTX),
            seal_id: Bytes::copy_from_slice(seal_id),
            _unknown_fields: Default::default(),
        };

        for named in [&[][..], &SEAL_ID[..]] {
            let resp = svc
                .get_sealed_batch(Request::new(read(named)))
                .await
                .expect("read")
                .into_inner();
            assert!(resp.sealed);
            assert_eq!(resp.seal_id.as_ref(), &SEAL_ID);
            assert_eq!(resp.state, pb::SealState::SEAL_STATE_CONFIRMED);
        }

        let other = svc
            .get_sealed_batch(Request::new(read(&[0x77; 32])))
            .await
            .expect("read")
            .into_inner();
        assert!(
            !other.sealed,
            "an attempt never proposed reads as no record"
        );
        assert_eq!(other.state, pb::SealState::SEAL_STATE_UNSPECIFIED);

        let status = svc
            .get_sealed_batch(Request::new(read(&[0x77; 5])))
            .await
            .expect_err("a malformed seal_id must be refused");
        assert_eq!(status.code(), Code::InvalidArgument);
    }

    // On a compute-only deployment (NoDedup) GetSealedBatch is not configured →
    // FailedPrecondition (so a regression that reads FS state on a dedup-disabled node
    // would be caught).
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn v2_get_sealed_batch_not_configured_without_dedup() {
        let svc = FingerprintService::new(oprf(), NoDedup);
        let req = pb::GetSealedBatchRequest {
            fs_epoch: EPOCH_V1,
            loader_context: Bytes::copy_from_slice(&[0x33; 32]),
            seal_id: Bytes::new(),
            _unknown_fields: Default::default(),
        };
        let status = svc
            .get_sealed_batch(Request::new(req))
            .await
            .expect_err("no dedup");
        assert_eq!(status.code(), Code::FailedPrecondition);
    }
}
