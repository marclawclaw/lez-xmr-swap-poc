//! What an outside observer of LEZ learns: every transaction and the
//! public state of every account a run touched, searched for the values
//! the run knows, plus the structure each transaction shows.
//!
//! The observer reads the sequencer's blocks and public state and holds no
//! viewing key of either party.

use std::time::Instant;

use anyhow::Result;
use common::transaction::LeeTransaction;
use lee::AccountId;
use sequencer_service_rpc::RpcClient as _;
use serde::Serialize;

use crate::{Ctx, Known};

#[derive(Debug, Default, Serialize)]
pub struct TxView {
    pub block_id: u64,
    pub hash: String,
    pub system: bool,
    pub kind: String,
    pub bytes: usize,
    pub root_account: String,
    pub root_program: String,
    /// First byte of a public root message: the escrow's instruction tag.
    pub root_tag: Option<u8>,
    pub root_message_bytes: usize,
    pub witness_entries: usize,
    pub nonce_signers: usize,
    pub public_actors: Vec<String>,
    pub private_actions: usize,
    pub async_publications: usize,
    pub recovery_bindings: usize,
    pub boundary: String,
    pub validity: String,
    pub program_image_claims: String,
    pub proof_bytes: usize,
    pub found: Vec<String>,
    pub fee: Option<(u64, u64, u128)>,
}

#[derive(Debug, Default, Serialize)]
pub struct StateView {
    pub label: String,
    pub account: String,
    pub exists: bool,
    pub bytes: usize,
    pub found: Vec<String>,
}

#[derive(Debug, Default, Serialize)]
pub struct Report {
    pub first_block: u64,
    pub last_block: u64,
    pub transactions: Vec<TxView>,
    /// System transactions (one per block) in which no known value was
    /// found; counted rather than listed.
    pub quiet_system_transactions: usize,
    pub state: Vec<StateView>,
    /// Known values seen nowhere.
    pub unseen: Vec<String>,
}

fn find(haystack: &[u8], needle: &[u8]) -> bool {
    needle.len() >= 8 && haystack.windows(needle.len()).any(|w| w == needle)
}

fn short(id: &AccountId) -> String {
    let s = id.to_string();
    s.chars().take(10).collect()
}

pub async fn scan(ctx: &Ctx, first_block: u64, last_block: u64, known: &Known) -> Result<Report> {
    let mut report = Report { first_block, last_block, ..Report::default() };
    let mut seen = vec![false; known.len()];
    let labels: std::collections::BTreeMap<[u8; 32], String> = known
        .iter()
        .filter(|(_, v)| v.len() == 32)
        .map(|(l, v)| (v.as_slice().try_into().unwrap(), l.clone()))
        .collect();
    let name = |id: &AccountId| labels.get(id.value()).cloned().unwrap_or_else(|| short(id));
    for block_id in first_block..=last_block {
        let Some(block) = ctx.chain.client.get_block(block_id).await? else { continue };
        let receipts = block.body.receipts.len();
        for (i, tx) in block.body.transactions.iter().enumerate() {
            let bytes = borsh::to_vec(tx)?;
            let mut view = TxView {
                block_id,
                hash: hex::encode(tx.hash().0),
                system: i >= receipts,
                bytes: bytes.len(),
                fee: block.body.receipts.get(i).map(|r| (r.fee.gas_exec, r.fee.gas_stor, r.fee.fee_base)),
                ..TxView::default()
            };
            for (k, (label, value)) in known.iter().enumerate() {
                if find(&bytes, value) {
                    view.found.push(label.clone());
                    seen[k] = true;
                }
            }
            match tx {
                LeeTransaction::Public(tx) => {
                    let m = tx.message();
                    view.kind = "public".into();
                    view.root_account = name(&m.execution.root.to.account_id);
                    view.root_program = name(&m.execution.root.to.program_account_id);
                    view.root_tag = m.execution.root.message.first().copied();
                    view.root_message_bytes = m.execution.root.message.len();
                    view.witness_entries = tx.witness_set().entries().len();
                    view.nonce_signers = m.nonces.len();
                    view.public_actors = m
                        .public_context
                        .actors
                        .iter()
                        .map(|(a, auth)| format!("{}@{} {:?}", name(&a.account_id), name(&a.program_account_id), auth))
                        .collect();
                }
                LeeTransaction::PrivacyPreserving(tx) => {
                    let m = tx.message();
                    view.kind = "privacy-preserving".into();
                    if let Some(root) = &m.execution.public_root {
                        view.root_account = name(&root.to.account_id);
                        view.root_program = name(&root.to.program_account_id);
                        view.root_tag = root.message.first().copied();
                        view.root_message_bytes = root.message.len();
                    }
                    view.witness_entries = tx.witness_set().entries().len();
                    view.proof_bytes = borsh::to_vec(tx.witness_set().proof())?.len();
                    view.nonce_signers = m.nonces.len();
                    view.public_actors = m
                        .public_context
                        .actors
                        .iter()
                        .map(|(a, auth)| format!("{}@{} {:?}", name(&a.account_id), name(&a.program_account_id), auth))
                        .collect();
                    view.private_actions = m.execution.private_actions.len();
                    view.async_publications = m.execution.async_messages.len();
                    view.recovery_bindings = m.execution.recovery_bindings.len();
                    view.boundary = format!("{:?}", m.execution.boundary).chars().take(600).collect();
                    view.validity = format!("{:?}", m.execution.validity);
                    view.program_image_claims = format!("{:?}", m.execution.program_image_claims).chars().take(400).collect();
                }
            }
            if view.system && view.found.is_empty() {
                report.quiet_system_transactions += 1;
                continue;
            }
            report.transactions.push(view);
        }
    }
    for (label, value) in known {
        if value.len() != 32 || !(label.contains("account") || label.contains("escrow")) {
            continue;
        }
        let id = AccountId::new(value.as_slice().try_into().unwrap());
        let account = ctx.chain.account(id).await?;
        let mut view = StateView { label: label.clone(), account: id.to_string(), exists: account.is_some(), ..StateView::default() };
        if let Some(account) = account {
            let bytes = borsh::to_vec(&account)?;
            view.bytes = bytes.len();
            for (k, (l, v)) in known.iter().enumerate() {
                if find(&bytes, v) {
                    view.found.push(l.clone());
                    seen[k] = true;
                }
            }
        }
        report.state.push(view);
    }
    report.unseen = known.iter().zip(seen).filter(|(_, s)| !s).map(|((l, _), _)| l.clone()).collect();
    Ok(report)
}

// ------------------------------------------------ off-chain cost

#[derive(Debug, Default, Serialize)]
pub struct Offchain {
    pub samples: usize,
    pub dleq_prove_ms: Vec<f64>,
    pub dleq_verify_ms: Vec<f64>,
    pub dleq_wire_bytes: usize,
    pub pok_make_us: Vec<f64>,
    pub pok_check_us: Vec<f64>,
    pub pok_wire_bytes: usize,
    pub threads: String,
}

/// Times A's cross-curve DLEQ proof against B's proof of knowledge and
/// torsion check, single-threaded on this machine.
pub fn offchain_bench() -> Result<Offchain> {
    use lez_xmr_swap_sdk::{CrossCurveDleqProofV1, CrossCurveScalar};
    let mut out = Offchain { samples: 10, threads: "one thread".into(), ..Offchain::default() };
    let mut rng = rand::rngs::OsRng;
    for _ in 0..out.samples {
        let mut bytes: [u8; 32] = rand::random();
        bytes[31] &= 0x0f;
        let scalar = CrossCurveScalar::from_monero_little_endian(bytes)?;
        let t0 = Instant::now();
        let proof = CrossCurveDleqProofV1::prove(&scalar, &mut rng)?;
        out.dleq_prove_ms.push(t0.elapsed().as_secs_f64() * 1e3);
        let wire = proof.to_wire_bytes()?;
        out.dleq_wire_bytes = wire.len();
        let t0 = Instant::now();
        CrossCurveDleqProofV1::from_wire_bytes(&wire)?.verify()?;
        out.dleq_verify_ms.push(t0.elapsed().as_secs_f64() * 1e3);
    }
    for _ in 0..1000 {
        let message = crate::scalar::pok_message(&[7; 32], b"maker", &[1; 200]);
        let t0 = Instant::now();
        let share = crate::scalar::make_share(&message);
        out.pok_make_us.push(t0.elapsed().as_secs_f64() * 1e6);
        let t0 = Instant::now();
        crate::scalar::check_share(&share.point, &share.pok, &message)?;
        out.pok_check_us.push(t0.elapsed().as_secs_f64() * 1e6);
    }
    out.pok_wire_bytes = 32 + 64;
    Ok(out)
}
