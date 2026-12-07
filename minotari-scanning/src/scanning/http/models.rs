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
    use tari_script::script;
    use tari_transaction_components::{
        key_manager::KeyManager,
        transaction_components::{OutputFeatures, OutputType},
    };

    use super::*;

    fn scanned(provenance: SpendProvenance, key_manager: &KeyManager) -> IncompleteScannedOutput {
        IncompleteScannedOutput {
            output_hash: FixedHash::zero(),
            value: MicroMinotari(100),
            commitment_mask_key_id: key_manager.get_random_key(None, None).unwrap().key_id,
            sender_offset_public_key: CompressedPublicKey::default(),
            encrypted_data: EncryptedData::default(),
            memo: MemoField::new_empty(),
            key_manager_index: 0,
            provenance,
        }
    }

    #[test]
    fn an_output_the_wallet_cannot_spend_alone_is_not_a_wallet_output() {
        let key_manager = KeyManager::new_random().unwrap();
        let nop = |features| TransactionOutput {
            features,
            script: script!(Nop).unwrap(),
            ..Default::default()
        };

        // A sender who paid with a Nop script knows the mask and can take it back
        let clawback = nop(OutputFeatures::default());
        assert!(
            scanned(SpendProvenance::DiffieHellman, &key_manager)
                .to_wallet_output(clawback, &key_manager)
                .unwrap()
                .is_none()
        );
        let to_spend_key = script!(PushPubKey(Box::new(key_manager.get_spend_key().pub_key))).unwrap();
        let received_burn = TransactionOutput {
            script: to_spend_key.clone(),
            ..nop(OutputFeatures::create_burn_output())
        };
        assert!(
            scanned(SpendProvenance::DiffieHellman, &key_manager)
                .to_wallet_output(received_burn, &key_manager)
                .unwrap()
                .is_none()
        );
        let payment = TransactionOutput {
            script: to_spend_key,
            ..Default::default()
        };
        assert!(
            scanned(SpendProvenance::DiffieHellman, &key_manager)
                .to_wallet_output(payment, &key_manager)
                .unwrap()
                .is_some()
        );

        // The wallet's own burn is still recognised
        let own_burn = nop(OutputFeatures::create_burn_output());
        let wallet_output = scanned(SpendProvenance::OwnViewKey, &key_manager)
            .to_wallet_output(own_burn, &key_manager)
            .unwrap()
            .unwrap();
        assert_eq!(wallet_output.features().output_type, OutputType::Burn);
    }
}
