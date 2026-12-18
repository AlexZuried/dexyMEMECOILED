//! Batch attestation: the proof-of-behaviour chain.
//!
//! Byte-compatible with `apex_protocol.core.crypto.attest`.
//!
//! A batch is attested by an ordered chain of self-verifying claims:
//!
//! ```text
//! SLOT -> ENVELOPE* -> INTENT* -> CLEARING* -> NETTING? -> SOLVER? -> STATE? -> RECEIPT
//! ```
//!
//! `chain_head = HashChain("APEX-ATTESTATION").link(claim_root_i)` and
//! `attest_root = domain_hash("APEX-ATTESTATION", [claim roots], chain_head)`.
//! Reordering, dropping, or editing any claim changes the root.

use crate::certificate::{verify_certificate, ClearingCertificate};
use crate::claims::{verify_claim_chain, Claim, ClaimBody};
use crate::commit::{beacon, domain_hash_json, HashChain};
use crate::json::Json;
use crate::sha256::hex_encode;

/// Domain tag for the attestation root and its chain.
pub const ATTEST_TAG: &str = "APEX-ATTESTATION";

/// One batch's full proof-of-behaviour.
#[derive(Clone, Debug)]
pub struct BatchAttestation {
    /// Batch id these claims describe.
    pub batch_id: i64,
    /// Ordered claims (one per core function).
    pub claims: Vec<Claim>,
    /// The clearing certificate (price seals -> opened prices).
    pub certificate: Option<ClearingCertificate>,
    /// Hash-chain head over the claim roots.
    pub chain_head: [u8; 32],
    /// The single root an L1 settlement posts.
    pub attest_root: [u8; 32],
}

impl BatchAttestation {
    /// Hash-chain head over an ordered claim list.
    #[must_use]
    pub fn chain_head_for(claims: &[Claim]) -> [u8; 32] {
        let mut chain = HashChain::new(ATTEST_TAG);
        for c in claims {
            let root = c.claim_root();
            chain.link(&root);
        }
        chain.head()
    }

    /// Attestation root over the claims and the chain head.
    #[must_use]
    pub fn root_for(claims: &[Claim], chain_head: [u8; 32]) -> [u8; 32] {
        let roots: Vec<Json> = claims
            .iter()
            .map(|c| Json::str(&hex_encode(&c.claim_root())))
            .collect();
        domain_hash_json(
            ATTEST_TAG,
            &[&Json::Arr(roots), &Json::str(&hex_encode(&chain_head))],
        )
    }

    /// Recompute `chain_head` and `attest_root` from the claims.
    #[must_use]
    pub fn recompute(&self) -> Self {
        let head = Self::chain_head_for(&self.claims);
        Self {
            batch_id: self.batch_id,
            claims: self.claims.clone(),
            certificate: self.certificate.clone(),
            chain_head: head,
            attest_root: Self::root_for(&self.claims, head),
        }
    }

    /// Claim kinds in order.
    #[must_use]
    pub fn claim_kinds(&self) -> Vec<&'static str> {
        self.claims.iter().map(Claim::kind).collect()
    }

    /// First claim of a kind, if any.
    #[must_use]
    pub fn claim_of(&self, kind: &str) -> Option<&Claim> {
        self.claims.iter().find(|c| c.kind() == kind)
    }

    /// Verify structure: chain, root, every claim, and the certificate.
    ///
    /// # Errors
    ///
    /// Returns `Err` when the input is invalid or verification fails.
    pub fn verify(&self) -> Result<(), String> {
        verify_claim_chain(&self.claims)?;
        let head = Self::chain_head_for(&self.claims);
        if head != self.chain_head {
            return Err("claim chain head mismatch".into());
        }
        if Self::root_for(&self.claims, head) != self.attest_root {
            return Err("attestation root mismatch".into());
        }
        if let Some(cert) = &self.certificate {
            verify_certificate(cert, None, None)?;
        }
        Ok(())
    }

    /// Verify and bind to an expected intent root / state root.
    /// Fails closed: if an expected root is supplied but there is no
    /// certificate to bind it, the binding cannot be established and this
    /// returns `Err` (Python's `if ... and certificate is not None` silently
    /// skips the check, which would turn a binding request into a no-op).
    ///
    /// # Errors
    ///
    /// Returns `Err` when the input is invalid or verification fails.
    pub fn verify_bound(
        &self,
        expected_intent_root: Option<[u8; 32]>,
        expected_state_root: Option<[u8; 32]>,
    ) -> Result<(), String> {
        self.verify()?;
        let want_intent = expected_intent_root.is_some();
        let want_state = expected_state_root.is_some();
        if (want_intent || want_state) && self.certificate.is_none() {
            return Err("attestation has no certificate to bind roots to".into());
        }
        if let Some(cert) = &self.certificate {
            if let Some(ir) = expected_intent_root {
                if cert.intent_root != ir {
                    return Err("attestation intent root mismatch".into());
                }
            }
            if let Some(sr) = expected_state_root {
                if cert.state_root != sr {
                    return Err("attestation state root mismatch".into());
                }
            }
        }
        Ok(())
    }

    /// Canonical dict.
    #[must_use]
    pub fn to_json(&self) -> Json {
        Json::obj(vec![
            ("batch_id", Json::i64(self.batch_id)),
            (
                "claims",
                Json::arr(
                    self.claims
                        .iter()
                        .map(|c| {
                            Json::obj(vec![
                                ("kind", Json::str(c.kind())),
                                ("batch_id", Json::i64(c.batch_id)),
                                ("body", c.body_json()),
                                ("claim_root", Json::str(&hex_encode(&c.claim_root()))),
                            ])
                        })
                        .collect(),
                ),
            ),
            (
                "certificate",
                match &self.certificate {
                    Some(c) => c.to_json(),
                    None => Json::Null,
                },
            ),
            ("chain_head", Json::str(&hex_encode(&self.chain_head))),
            ("attest_root", Json::str(&hex_encode(&self.attest_root))),
        ])
    }
}

/// Draw beacon committed by an attestation (tie-break / rotation seed).
#[must_use]
pub fn attestation_beacon(attestation: &BatchAttestation) -> [u8; 32] {
    beacon(&format!("{ATTEST_TAG}-DRAW"), &attestation.attest_root)
}

/// Assembly inputs for `build_attestation` — a deterministic composition.
#[derive(Clone, Debug)]
pub struct AttestationInputs {
    /// Slot claim (the batch's L1 anchor).
    pub slot_claim: Claim,
    /// Envelope claims (sealed envelopes known at submission time).
    pub envelope_claims: Vec<Claim>,
    /// Intent claims.
    pub intent_claims: Vec<Claim>,
    /// Clearing claims (one per cleared pair).
    pub clearing_claims: Vec<Claim>,
    /// Netting claim, if any.
    pub netting_claim: Option<Claim>,
    /// Solver claim, if any.
    pub solver_claim: Option<Claim>,
    /// State claim, if any.
    pub state_claim: Option<Claim>,
    /// The clearing certificate to attach (Python builds a default one when
    /// `None`, from the result/intent root/state root/netting root).
    pub certificate: Option<ClearingCertificate>,
}

/// Assemble the full per-batch claim chain.
///
/// The chain is built *only* from the input claims (each already built by the
/// component that owns it); this function adds the `ReceiptClaim` binding
/// every prior root, computes the chain head and the attestation root.
///
/// Mirrors Python `build_attestation` (including attaching the certificate),
/// but takes the component claims directly instead of a `SlotContext` and an
/// intent list: the caller already owns each claim, so the chain is a pure
/// composition.  The certificate is passed in `inputs.certificate`; if absent
/// the attestation carries no certificate (use `build_attestation_with_cert`
/// for the Python convenience default).
#[must_use]
pub fn build_attestation(inputs: &AttestationInputs, batch_id: i64) -> BatchAttestation {
    let mut claims: Vec<Claim> = Vec::new();
    claims.push(inputs.slot_claim.clone());
    claims.extend(inputs.envelope_claims.iter().cloned());
    claims.extend(inputs.intent_claims.iter().cloned());
    claims.extend(inputs.clearing_claims.iter().cloned());
    if let Some(n) = &inputs.netting_claim {
        claims.push(n.clone());
    }
    if let Some(s) = &inputs.solver_claim {
        claims.push(s.clone());
    }
    if let Some(st) = &inputs.state_claim {
        claims.push(st.clone());
    }
    let component_roots: Vec<[u8; 32]> = claims.iter().map(Claim::claim_root).collect();
    claims.push(Claim {
        batch_id,
        body: ClaimBody::Receipt { component_roots },
    });
    let head = BatchAttestation::chain_head_for(&claims);
    let root = BatchAttestation::root_for(&claims, head);
    BatchAttestation {
        batch_id,
        claims,
        certificate: inputs.certificate.clone(),
        chain_head: head,
        attest_root: root,
    }
}

/// Python-style convenience: build the certificate from `result` and the
/// roots of the claims already in `inputs`, then assemble the attestation.
///
/// Mirrors Python `build_attestation(...)`'s default certificate:
/// `build_certificate(result, intent_root, state_root, netting_root)`.
#[must_use]
pub fn build_attestation_with_cert(
    inputs: &AttestationInputs,
    result: &crate::clearing::ClearingResult,
    intent_root: [u8; 32],
    state_root: [u8; 32],
    netting_root: [u8; 32],
) -> BatchAttestation {
    let cert = crate::certificate::build_certificate(
        result,
        intent_root,
        state_root,
        netting_root,
        None,
        None,
    );
    let mut with_cert = inputs.clone();
    with_cert.certificate = Some(cert);
    build_attestation(&with_cert, result.batch_id)
}
