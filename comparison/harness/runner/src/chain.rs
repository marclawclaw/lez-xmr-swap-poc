//! A LEZ v0.4.1 sequencer seen through its JSON-RPC, and what each
//! transaction cost.

use std::time::{Duration, Instant};

use anyhow::{Context as _, Result, bail};
use common::{HashType, transaction::LeeTransaction};
use lee::{AccountId, Account};
use sequencer_service_rpc::{RpcClient as _, SequencerClient, SequencerClientBuilder};
use serde::Serialize;

pub struct Chain {
    pub client: SequencerClient,
    pub url: String,
    pub zone: [u8; 32],
}

/// One transaction as the chain settled it.
#[derive(Debug, Clone, Serialize)]
pub struct Settled {
    pub label: String,
    pub hash: String,
    pub kind: &'static str,
    pub block_id: u64,
    pub block_timestamp_ms: u64,
    pub success: bool,
    /// Borsh size of the transaction as submitted.
    pub tx_bytes: usize,
    pub gas_exec: u64,
    pub gas_stor: u64,
    pub fee_base: u128,
    pub tip: u128,
    pub refund: u128,
    /// Wall time from building to inclusion, including any proving.
    pub wall_ms: u128,
}

impl Chain {
    pub async fn connect(url: &str) -> Result<Self> {
        let client = SequencerClientBuilder::default()
            .request_timeout(Duration::from_secs(600))
            .max_request_size(64 * 1024 * 1024)
            .max_response_size(256 * 1024 * 1024)
            .build(url)
            .context("sequencer client")?;
        let zone = client.get_zone_id().await.context("getZoneId")?.0;
        Ok(Self {
            client,
            url: url.to_owned(),
            zone,
        })
    }

    pub async fn send(&self, tx: LeeTransaction) -> Result<HashType> {
        self.client
            .send_transaction(tx)
            .await
            .map_err(|e| anyhow::anyhow!("sendTransaction refused: {e}"))
    }

    /// Waits for `hash` to be in a block and reads its receipt.
    pub async fn settle(&self, label: &str, hash: HashType, started: Instant) -> Result<Settled> {
        let deadline = Instant::now() + Duration::from_secs(30);
        loop {
            if let Some((tx, block_id)) = self.client.get_transaction(hash).await? {
                let receipt = self
                    .client
                    .get_transaction_receipt(hash)
                    .await?
                    .context("a transaction in a block has a receipt")?;
                let block = self
                    .client
                    .get_block(block_id)
                    .await?
                    .context("the block of a transaction")?;
                let kind = match tx {
                    LeeTransaction::Public(_) => "public",
                    LeeTransaction::PrivacyPreserving(_) => "privacy-preserving",
                };
                let tx_bytes = borsh::to_vec(&tx)?.len();
                return Ok(Settled {
                    label: label.to_owned(),
                    hash: hex::encode(hash.0),
                    kind,
                    block_id,
                    block_timestamp_ms: block.header.timestamp,
                    success: receipt.success,
                    tx_bytes,
                    gas_exec: receipt.fee.gas_exec,
                    gas_stor: receipt.fee.gas_stor,
                    fee_base: receipt.fee.fee_base,
                    tip: receipt.fee.tip,
                    refund: receipt.fee.refund,
                    wall_ms: started.elapsed().as_millis(),
                });
            }
            if Instant::now() > deadline {
                bail!("{label}: transaction {} not included", hex::encode(hash.0));
            }
            tokio::time::sleep(Duration::from_millis(250)).await;
        }
    }

    pub async fn submit(&self, label: &str, tx: LeeTransaction) -> Result<Settled> {
        let started = Instant::now();
        let hash = self.send(tx).await.with_context(|| label.to_owned())?;
        self.settle(label, hash, started).await
    }

    pub async fn nonce(&self, account: AccountId) -> Result<u128> {
        Ok(self.client.get_accounts_nonces(vec![account]).await?[0].0)
    }

    pub async fn account(&self, account: AccountId) -> Result<Option<Account>> {
        Ok(self.client.get_account(account).await?)
    }

    pub async fn balance(&self, account: AccountId) -> Result<u128> {
        Ok(self.client.get_account_balance(account).await?)
    }

    /// The timestamp of the last block, in ms: LEZ consensus time.
    pub async fn now_ms(&self) -> Result<u64> {
        let id = self.client.get_last_block_id().await?;
        let block = self.client.get_block(id).await?.context("the last block")?;
        Ok(block.header.timestamp)
    }

    /// Every user transaction in blocks `from..=to`, as settled.
    pub async fn settled_in(&self, label: &str, from: u64, to: u64) -> Result<Vec<Settled>> {
        let mut out = Vec::new();
        for id in from..=to {
            let Some(block) = self.client.get_block(id).await? else { continue };
            for (tx, receipt) in block.body.transactions.iter().zip(&block.body.receipts) {
                out.push(Settled {
                    label: label.to_owned(),
                    hash: hex::encode(tx.hash().0),
                    kind: match tx {
                        LeeTransaction::Public(_) => "public",
                        LeeTransaction::PrivacyPreserving(_) => "privacy-preserving",
                    },
                    block_id: id,
                    block_timestamp_ms: block.header.timestamp,
                    success: receipt.success,
                    tx_bytes: borsh::to_vec(tx)?.len(),
                    gas_exec: receipt.fee.gas_exec,
                    gas_stor: receipt.fee.gas_stor,
                    fee_base: receipt.fee.fee_base,
                    tip: receipt.fee.tip,
                    refund: receipt.fee.refund,
                    wall_ms: 0,
                });
            }
        }
        Ok(out)
    }

    pub async fn client_tx(&self, hash: HashType) -> Result<(LeeTransaction, u64)> {
        self.client.get_transaction(hash).await?.context("transaction on chain")
    }

    pub async fn last_block_id(&self) -> Result<u64> {
        Ok(self.client.get_last_block_id().await?)
    }

    pub async fn channel_id(&self) -> Result<[u8; 32]> {
        let id = self.client.get_channel_id().await?;
        Ok(id.0)
    }

    /// The hash of the genesis block, checked against the zone id.
    pub async fn genesis_hash(&self, channel: &[u8; 32]) -> Result<[u8; 32]> {
        use sha2::{Digest as _, Sha256};
        for id in 0..4 {
            if let Some(block) = self.client.get_block(id).await? {
                let hash = block.header.hash.0;
                let zone: [u8; 32] = Sha256::new()
                    .chain_update(b"/LEZ/v0.4/GenesisZone")
                    .chain_update(channel)
                    .chain_update(hash)
                    .finalize()
                    .into();
                if zone == self.zone {
                    return Ok(hash);
                }
            }
        }
        bail!("no early block hashes to the zone id")
    }

    /// Waits until a block at or after `at_ms` exists.
    pub async fn wait_until_ms(&self, at_ms: u64) -> Result<()> {
        loop {
            if self.now_ms().await? >= at_ms {
                return Ok(());
            }
            tokio::time::sleep(Duration::from_millis(500)).await;
        }
    }
}
