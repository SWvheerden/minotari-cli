use serde::{Deserialize, Serialize};
use tari_common_types::types::{CompressedCommitment, CompressedPublicKey, FixedHash};
use tari_crypto::compressed_key::CompressedKey;
use tari_transaction_components::{
    MicroMinotari,
    key_manager::{TariKeyId, TransactionKeyManagerInterface},
    rpc::models::MinimalUtxoSyncInfo,
    transaction_components::{EncryptedData, MemoField, TransactionOutput, WalletOutput},
};
use tari_utilities::ByteArray;

use crate::{
    WalletError,
    exclusive_spend::{SpendProvenance, exclusively_spendable},
};

/// HTTP API tip info response - matches the actual API structure
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HttpTipInfoResponse {
    pub metadata: HttpChainMetadata,
}

/// HTTP API chain metadata structure
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HttpChainMetadata {
    pub best_block_height: u64,
    pub best_block_hash: Vec<u8>,
    pub accumulated_difficulty: String,
    pub pruned_height: u64,
    pub timestamp: u64,
}

/// HTTP API block header response
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HttpHeaderResponse {
    pub hash: Vec<u8>,
    pub height: u64,
    pub timestamp: u64,
}

/// HTTP API single block response
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SingleBlockResponse {
    pub block: HttpBlock,
}

/// HTTP API block structure  
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HttpBlock {
    pub header: HttpBlockHeader,
    pub body: HttpBlockBody,
}

/// HTTP API block header structure
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HttpBlockHeader {
    pub height: u64,
    pub hash: Vec<u8>,
    pub timestamp: u64,
}

/// HTTP API block body structure
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HttpBlockBody {
    pub outputs: Vec<TransactionOutput>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IncompleteScannedOutput {
    pub output_hash: FixedHash,
    pub commitment: CompressedCommitment,
    pub value: MicroMinotari,
    pub commitment_mask_key_id: TariKeyId,
    pub sender_offset_public_key: CompressedPublicKey,
    pub encrypted_data: EncryptedData,
    pub memo: MemoField,
    pub key_manager_index: usize,
    pub provenance: SpendProvenance,
}

impl IncompleteScannedOutput {
    pub fn new(
        scanning_info: &ScanningOutputStruct,
        value: MicroMinotari,
        commitment_mask_key_id: TariKeyId,
        memo: MemoField,
        index: usize,
        provenance: SpendProvenance,
    ) -> Result<Self, WalletError> {
        let output_hash = FixedHash::try_from(scanning_info.min_info.output_hash.clone())
            .map_err(|e| WalletError::DataError(e.to_string()))?;
        Ok(Self {
            output_hash,
            commitment: scanning_info.commitment.clone(),
            value,
            commitment_mask_key_id,
            sender_offset_public_key: scanning_info.sender_offset_public_key.clone(),
            encrypted_data: scanning_info.encrypted_data.clone(),
            memo,
            key_manager_index: index,
            provenance,
        })
    }

    pub fn to_wallet_output<KM: TransactionKeyManagerInterface>(
        &self,
        output: TransactionOutput,
        key_manager: &KM,
    ) -> Result<Option<WalletOutput>, WalletError> {
        // The value and mask were decrypted from the summary; only the output it describes may carry them
        if output.hash() != self.output_hash || output.commitment != self.commitment {
            return Ok(None);
        }
        if exclusively_spendable(
            output.features.output_type,
            &output.script,
            &output.covenant,
            self.provenance,
        )
        .is_err()
        {
            return Ok(None);
        }
        match WalletOutput::new_imported(
            self.value,
            self.commitment_mask_key_id.clone(),
            self.memo.clone(),
            output,
            key_manager,
        ) {
            Ok(wo) => Ok(Some(wo)),
            Err(_e) => Ok(None),
        }
    }
}

#[derive(Clone, Serialize, Deserialize)]
pub struct ScanningOutputStruct {
    pub min_info: MinimalUtxoSyncInfo,
    pub commitment: CompressedCommitment,
    pub encrypted_data: EncryptedData,
    pub sender_offset_public_key: CompressedPublicKey,
}

impl TryFrom<MinimalUtxoSyncInfo> for ScanningOutputStruct {
    type Error = WalletError;

    fn try_from(mim_info: MinimalUtxoSyncInfo) -> Result<Self, Self::Error> {
        let commitment = CompressedCommitment::from_canonical_bytes(&mim_info.commitment)
            .map_err(|e| WalletError::DataError(e.to_string()))?;
        let encrypted_data =
            EncryptedData::from_bytes(&mim_info.encrypted_data).map_err(|e| WalletError::DataError(e.to_string()))?;
        let sender_offset_public_key = CompressedKey::from_canonical_bytes(&mim_info.sender_offset_public_key)
            .map_err(|e| WalletError::DataError(e.to_string()))?;
        Ok(Self {
            min_info: mim_info,
            commitment,
            encrypted_data,
            sender_offset_public_key,
        })
    }
}

#[cfg(test)]
mod test {
    use tari_script::{TariScript, script};
    use tari_transaction_components::{
        key_manager::KeyManager,
        transaction_components::{OutputFeatures, OutputType},
    };

    use super::*;

    /// What the scan of the block summary found for `output`.
    fn scanned(
        output: &TransactionOutput,
        provenance: SpendProvenance,
        key_manager: &KeyManager,
    ) -> IncompleteScannedOutput {
        IncompleteScannedOutput {
            output_hash: output.hash(),
            commitment: output.commitment.clone(),
            value: MicroMinotari(100),
            commitment_mask_key_id: key_manager.get_random_key(None, None).unwrap().key_id,
            sender_offset_public_key: output.sender_offset_public_key.clone(),
            encrypted_data: output.encrypted_data.clone(),
            memo: MemoField::new_empty(),
            key_manager_index: 0,
            provenance,
        }
    }

    fn found(output: TransactionOutput, provenance: SpendProvenance, key_manager: &KeyManager) -> Option<WalletOutput> {
        scanned(&output, provenance, key_manager)
            .to_wallet_output(output, key_manager)
            .unwrap()
    }

    fn with(output_type: OutputType, script: TariScript) -> TransactionOutput {
        TransactionOutput {
            features: OutputFeatures {
                output_type,
                ..Default::default()
            },
            script,
            ..Default::default()
        }
    }

    #[test]
    fn an_output_the_wallet_cannot_spend_alone_is_not_a_wallet_output() {
        let key_manager = KeyManager::new_random().unwrap();
        let dh = SpendProvenance::DiffieHellman;
        let nop = script!(Nop).unwrap();
        let to_spend_key = script!(PushPubKey(Box::new(key_manager.get_spend_key().pub_key))).unwrap();

        // A sender who paid with a Nop script knows the mask and can take it back
        assert!(found(with(OutputType::Standard, nop.clone()), dh, &key_manager).is_none());
        assert!(found(with(OutputType::Burn, to_spend_key.clone()), dh, &key_manager).is_none());
        assert!(found(with(OutputType::Standard, to_spend_key.clone()), dh, &key_manager).is_some());
        // A validator node deposit is paid one-sided to the wallet's own address
        for deposit in [OutputType::ValidatorNodeRegistration, OutputType::ValidatorNodeExit] {
            assert!(found(with(deposit, to_spend_key.clone()), dh, &key_manager).is_some());
        }

        // The wallet's own burn is still recognised
        let own_burn = found(with(OutputType::Burn, nop), SpendProvenance::OwnViewKey, &key_manager).unwrap();
        assert_eq!(own_burn.features().output_type, OutputType::Burn);
    }

    #[test]
    fn the_decrypted_value_is_only_given_to_the_output_it_was_decrypted_from() {
        let key_manager = KeyManager::new_random().unwrap();
        let clawback = with(OutputType::Standard, script!(Nop).unwrap());
        // A decoy in the same block copies the clawback's encrypted data under a script that passes the check
        let decoy = TransactionOutput {
            script: script!(PushPubKey(Box::new(key_manager.get_spend_key().pub_key))).unwrap(),
            ..clawback.clone()
        };
        let scanned = scanned(&clawback, SpendProvenance::DiffieHellman, &key_manager);
        assert!(scanned.to_wallet_output(decoy, &key_manager).unwrap().is_none());
        assert!(scanned.to_wallet_output(clawback, &key_manager).unwrap().is_none());
    }
}
