//! Whether an output can be spent by this wallet alone. Only such outputs are stored as wallet funds.

use serde::{Deserialize, Serialize};
use tari_script::{Opcode, TariScript};
use tari_transaction_components::{
    key_manager::{RecoveryProvenance, TransactionKeyManagerInterface, error::KeyManagerError},
    transaction_components::{OutputType, WalletOutput, covenants::Covenant},
};
use thiserror::Error;

/// Which key opened an output's encrypted data, which decides how far the wallet can trust the output's shape.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum SpendProvenance {
    /// Opened with this wallet's private view key, so this wallet (or another holder of its view key) built it.
    OwnViewKey,
    /// Opened with the Diffie-Hellman key of the sender offset key, as for a payment received from someone else.
    DiffieHellman,
    /// Supplied by the user together with its keys, so a Nop script is the user's own choice.
    UserImport,
}

impl From<RecoveryProvenance> for SpendProvenance {
    fn from(provenance: RecoveryProvenance) -> Self {
        match provenance {
            RecoveryProvenance::OwnViewKey => Self::OwnViewKey,
            RecoveryProvenance::DiffieHellman => Self::DiffieHellman,
        }
    }
}

/// Why an output is not spendable by this wallet alone.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum NotExclusive {
    #[error("the output has a covenant")]
    Covenant,
    #[error("the output's script does not require a key only this wallet holds")]
    ScriptNotBoundToWallet,
    #[error("the output type {0} is not one the wallet receives funds in")]
    OutputType(OutputType),
}

/// The script shapes a received output may have: a one-sided payment and a legacy stealth payment. Each ends in a
/// key the scanner (`WalletOutput::new_imported`, or the console wallet for migrated outputs) checked is this
/// wallet's.
fn is_wallet_bound_script(script: &TariScript) -> bool {
    matches!(
        script.as_slice(),
        [Opcode::PushPubKey(_)] | [Opcode::PushPubKey(_), Opcode::Drop, Opcode::PushPubKey(_)]
    )
}

/// `true` if the script checks signatures from several signers anywhere.
fn has_multi_signer_opcode(script: &TariScript) -> bool {
    script.as_slice().iter().any(|op| {
        matches!(
            op,
            Opcode::CheckMultiSig(..)
                | Opcode::CheckMultiSigVerify(..)
                | Opcode::CheckMultiSigVerifyAggregatePubKey(..)
        )
    })
}

/// The types a received output may have. Validator node deposits are paid one-sided to the wallet's own address, so
/// they are opened with the Diffie-Hellman key too.
fn receives_funds_in(output_type: OutputType) -> bool {
    matches!(
        output_type,
        OutputType::Standard
            | OutputType::Coinbase
            | OutputType::ValidatorNodeRegistration
            | OutputType::ValidatorNodeExit
    )
}

/// `Ok` if an output with this type, script and covenant, opened with `provenance`, can be spent by this wallet alone.
/// A received output whose sender knows its mask (a `Nop` script), whose type can never be spent, or whose covenant
/// restricts it, would otherwise be credited as funds the sender can take back or that cannot be spent.
pub fn exclusively_spendable(
    output_type: OutputType,
    script: &TariScript,
    covenant: &Covenant,
    provenance: SpendProvenance,
) -> Result<(), NotExclusive> {
    // No wallet flow builds covenants
    if !covenant.is_empty() {
        return Err(NotExclusive::Covenant);
    }
    let nop = matches!(script.as_slice(), [Opcode::Nop]);
    match provenance {
        // A holder of the view key (a view-only wallet, an auditor) can build an output of any type; only the types the
        // wallet receives funds in, and its own burns, are taken
        SpendProvenance::OwnViewKey if !receives_funds_in(output_type) && output_type != OutputType::Burn => {
            Err(NotExclusive::OutputType(output_type))
        },
        // The wallet's own outputs include burns, which still have to be recognised as its own and keep a Nop script.
        // Nothing else it builds does.
        SpendProvenance::OwnViewKey if nop && output_type != OutputType::Burn => {
            Err(NotExclusive::ScriptNotBoundToWallet)
        },
        SpendProvenance::OwnViewKey => Ok(()),
        SpendProvenance::DiffieHellman if !receives_funds_in(output_type) => Err(NotExclusive::OutputType(output_type)),
        SpendProvenance::DiffieHellman if !is_wallet_bound_script(script) => Err(NotExclusive::ScriptNotBoundToWallet),
        SpendProvenance::DiffieHellman => Ok(()),
        SpendProvenance::UserImport if !matches!(output_type, OutputType::Standard | OutputType::Coinbase) => {
            Err(NotExclusive::OutputType(output_type))
        },
        // A script that checks several signers' signatures needs other signers, so an imported one cannot be spent
        // alone
        SpendProvenance::UserImport if has_multi_signer_opcode(script) => Err(NotExclusive::ScriptNotBoundToWallet),
        SpendProvenance::UserImport => Ok(()),
    }
}

/// As [`exclusively_spendable`] for an output that is already stored, whose provenance was not recorded. It is
/// checked as a received output, and only if it fails that is it checked as the wallet's own, when its encrypted data
/// opens with the private view key. `Err` if the view key check itself fails.
pub fn stored_output_exclusively_spendable<KM: TransactionKeyManagerInterface>(
    key_manager: &KM,
    output: &WalletOutput,
) -> Result<Result<(), NotExclusive>, KeyManagerError> {
    let check = |provenance| {
        exclusively_spendable(
            output.features().output_type,
            output.script(),
            output.covenant(),
            provenance,
        )
    };
    let received = check(SpendProvenance::DiffieHellman);
    if received.is_err() && key_manager.is_this_output_ours(output.commitment(), output.encrypted_data(), None)? {
        return Ok(check(SpendProvenance::OwnViewKey));
    }
    Ok(received)
}

#[cfg(test)]
mod test {
    use tari_script::script;
    use tari_transaction_components::covenant;

    use super::*;

    const ALL_TYPES: [OutputType; 8] = [
        OutputType::Standard,
        OutputType::Coinbase,
        OutputType::Burn,
        OutputType::ValidatorNodeRegistration,
        OutputType::CodeTemplateRegistration,
        OutputType::SidechainCheckpoint,
        OutputType::SidechainProof,
        OutputType::ValidatorNodeExit,
    ];

    fn expected(
        output_type: OutputType,
        nop: bool,
        has_covenant: bool,
        provenance: SpendProvenance,
    ) -> Result<(), NotExclusive> {
        if has_covenant {
            return Err(NotExclusive::Covenant);
        }
        let receives_funds = matches!(
            output_type,
            OutputType::Standard
                | OutputType::Coinbase
                | OutputType::ValidatorNodeRegistration
                | OutputType::ValidatorNodeExit
        );
        match provenance {
            SpendProvenance::OwnViewKey if !receives_funds && output_type != OutputType::Burn => {
                Err(NotExclusive::OutputType(output_type))
            },
            SpendProvenance::OwnViewKey if nop && output_type != OutputType::Burn => {
                Err(NotExclusive::ScriptNotBoundToWallet)
            },
            SpendProvenance::OwnViewKey => Ok(()),
            SpendProvenance::UserImport if !matches!(output_type, OutputType::Standard | OutputType::Coinbase) => {
                Err(NotExclusive::OutputType(output_type))
            },
            SpendProvenance::UserImport => Ok(()),
            _ if !receives_funds => Err(NotExclusive::OutputType(output_type)),
            _ if nop => Err(NotExclusive::ScriptNotBoundToWallet),
            _ => Ok(()),
        }
    }

    #[test]
    fn provenance_script_type_and_covenant_matrix() {
        let nop = script!(Nop).unwrap();
        let push_pub_key = script!(PushPubKey(Box::default())).unwrap();
        let empty = Covenant::default();
        let locking = covenant!(identity()).unwrap();
        for provenance in [
            SpendProvenance::OwnViewKey,
            SpendProvenance::DiffieHellman,
            SpendProvenance::UserImport,
        ] {
            for output_type in ALL_TYPES {
                for (script, is_nop) in [(&nop, true), (&push_pub_key, false)] {
                    for (covenant, has_covenant) in [(&empty, false), (&locking, true)] {
                        assert_eq!(
                            exclusively_spendable(output_type, script, covenant, provenance),
                            expected(output_type, is_nop, has_covenant, provenance),
                            "{provenance:?} {output_type} nop={is_nop} covenant={has_covenant}"
                        );
                    }
                }
            }
        }
    }

    #[test]
    fn a_received_output_must_end_in_a_wallet_key() {
        let empty = Covenant::default();
        let dh = SpendProvenance::DiffieHellman;
        for shape in [
            script!(Nop).unwrap(),
            TariScript::new(vec![]).unwrap(),
            script!(Nop Nop).unwrap(),
            script!(PushPubKey(Box::default()) PushPubKey(Box::default())).unwrap(),
            // A multisig deposit needs other signers
            TariScript::new(vec![
                Opcode::CheckMultiSigVerify(1, 1, vec![Default::default()], Box::new([0u8; 32])),
                Opcode::PushPubKey(Box::default()),
            ])
            .unwrap(),
        ] {
            assert_eq!(
                exclusively_spendable(OutputType::Standard, &shape, &empty, dh),
                Err(NotExclusive::ScriptNotBoundToWallet),
                "{shape}"
            );
        }
        let legacy_stealth = script!(PushPubKey(Box::default()) Drop PushPubKey(Box::default())).unwrap();
        assert!(exclusively_spendable(OutputType::Standard, &legacy_stealth, &empty, dh).is_ok());
    }

    #[test]
    fn recovery_provenance_maps_across() {
        assert_eq!(
            SpendProvenance::from(RecoveryProvenance::OwnViewKey),
            SpendProvenance::OwnViewKey
        );
        assert_eq!(
            SpendProvenance::from(RecoveryProvenance::DiffieHellman),
            SpendProvenance::DiffieHellman
        );
    }

    #[test]
    fn a_user_import_may_keep_a_nop_script_but_not_need_other_signers() {
        let empty = Covenant::default();
        let import = SpendProvenance::UserImport;
        assert!(exclusively_spendable(OutputType::Standard, &script!(Nop).unwrap(), &empty, import).is_ok());
        let signers = || vec![Default::default()];
        for script in [
            TariScript::new(vec![Opcode::CheckMultiSig(1, 1, signers(), Box::new([0u8; 32]))]).unwrap(),
            TariScript::new(vec![
                Opcode::PushPubKey(Box::default()),
                Opcode::Drop,
                Opcode::CheckMultiSigVerify(1, 1, signers(), Box::new([0u8; 32])),
                Opcode::PushPubKey(Box::default()),
            ])
            .unwrap(),
            TariScript::new(vec![Opcode::CheckMultiSigVerifyAggregatePubKey(
                1,
                1,
                signers(),
                Box::new([0u8; 32]),
            )])
            .unwrap(),
        ] {
            assert_eq!(
                exclusively_spendable(OutputType::Standard, &script, &empty, import),
                Err(NotExclusive::ScriptNotBoundToWallet),
                "{script}"
            );
        }
    }

    #[test]
    fn a_view_key_holder_cannot_give_the_wallet_an_output_of_another_type() {
        let push_pub_key = script!(PushPubKey(Box::default())).unwrap();
        for output_type in [OutputType::SidechainCheckpoint, OutputType::SidechainProof] {
            assert_eq!(
                exclusively_spendable(
                    output_type,
                    &push_pub_key,
                    &Covenant::default(),
                    SpendProvenance::OwnViewKey
                ),
                Err(NotExclusive::OutputType(output_type))
            );
        }
    }
}
