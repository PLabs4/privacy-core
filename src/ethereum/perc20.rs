//! Calldata encoders for the pERC20 standard family — `PERC20` (issuer-minted) and
//! `WrappedPERC20` (backed shield/unshield).
//!
//! These mirror the on-chain ABI exactly (see the PERC20 repo's `privacybtc-ethereum`):
//! every entrypoint takes a `PrivacyCall` tuple `(bytes actions)` where
//! `actions == abi.encode(IEndpointCore.CairoSpendCall)`.
//! `updateRoot`'s `proof` is `abi.encode(bytes32 proofHash, uint256 signerIndex, bytes signature)`.

use super::BundleActionArgs;
use ethabi::{encode, Token, Uint};
#[cfg(test)]
use ethabi::{decode, ParamType};
use sha3::{Digest, Keccak256};

/// A `PrivacyCall` — an already-proved bundle ready for submission.
#[derive(Debug, Clone)]
pub struct PrivacyCallArgs {
    pub actions: Vec<BundleActionArgs>,
    /// Independent Binding Groth16 proof in Solidity verifier word order.
    pub binding_proof: [[u8; 32]; 8],
}

fn selector(signature: &[u8]) -> [u8; 4] {
    Keccak256::digest(signature)[..4]
        .try_into()
        .expect("selector is 4 bytes")
}

/// `IEndpointCore.BundleAction[]` as an ethabi token.
/// The current PERC20 ABI has eight action fields; the removed `spendAuthSig`
/// is not part of the nested `PrivacyCall.actions` bytes.
fn bundle_actions_token(actions: &[BundleActionArgs]) -> Token {
    Token::Array(
        actions
            .iter()
            .map(|a| {
                let pub_fields_token = Token::FixedArray(
                    a.pub_fields
                        .iter()
                        .map(|b| Token::Uint(Uint::from_big_endian(b)))
                        .collect(),
                );
                Token::Tuple(vec![
                    Token::FixedBytes(a.cmx.to_vec()),
                    Token::Bytes(a.enc_ciphertext.clone()),
                    Token::Bytes(a.out_ciphertext.clone()),
                    Token::FixedBytes(a.epk.to_vec()),
                    Token::FixedBytes(a.nf_old.to_vec()),
                    Token::FixedBytes(a.anchor.to_vec()),
                    Token::FixedBytes(a.recipient_tag.to_vec()),
                    Token::Bytes(a.proof.clone()),
                    pub_fields_token,
                ])
            })
            .collect(),
    )
}

/// The `PrivacyCall` tuple token: `(bytes abi.encode(BundleAction[]), uint256[8] bindingProof)`.
fn privacy_call_token(call: &PrivacyCallArgs) -> Token {
    let actions_bytes = encode(&[bundle_actions_token(&call.actions)]);
    let binding_proof_token = Token::FixedArray(
        call.binding_proof
            .iter()
            .map(|b| Token::Uint(Uint::from_big_endian(b)))
            .collect(),
    );
    Token::Tuple(vec![Token::Bytes(actions_bytes), binding_proof_token])
}

/// `keccak256(abi.encode(PrivacyCall))`. Must match `keccak256(abi.encode(call))` on-chain.
pub fn privacy_call_commit(call: &PrivacyCallArgs) -> [u8; 32] {
    let encoded = encode(&[privacy_call_token(call)]);
    Keccak256::digest(&encoded).into()
}

fn with_selector(sel: [u8; 4], body: Vec<u8>) -> Vec<u8> {
    let mut out = Vec::with_capacity(4 + body.len());
    out.extend_from_slice(&sel);
    out.extend_from_slice(&body);
    out
}

// ── PERC20 mint / burn (issuer mint ≡ BTC shield; burn ≡ BTC unshield) ───────

/// `mint(uint256,(bytes,uint256[8]))` — issuer-only note creation. Used by cairo
/// spend pub_in (wrapped shield) against a v3 `PERC20` pool.
pub fn encode_perc20_mint_calldata(amount: u64, call: &PrivacyCallArgs) -> Vec<u8> {
    let tokens = vec![Token::Uint(Uint::from(amount)), privacy_call_token(call)];
    let body = encode(&tokens);
    with_selector(perc20_mint_selector(), body)
}

pub fn perc20_mint_selector() -> [u8; 4] {
    selector(b"mint(uint256,(bytes,uint256[8]))")
}

/// `burn(uint256,(bytes,uint256[8]))` — spend notes and reduce public supply.
/// On-chain `recipientMeta` is always `bytes32(0)` (see `PERC20.burn`); BTC payout
/// address binding is enforced off-chain by the federation relayer.
pub fn encode_perc20_burn_calldata(amount: u64, call: &PrivacyCallArgs) -> Vec<u8> {
    let tokens = vec![Token::Uint(Uint::from(amount)), privacy_call_token(call)];
    let body = encode(&tokens);
    with_selector(perc20_burn_selector(), body)
}

pub fn perc20_burn_selector() -> [u8; 4] {
    selector(b"burn(uint256,(bytes,uint256[8]))")
}

// ── PERC20 transfer (permissionless + executor-gated) ────────────────────────

/// `transfer((bytes,uint256[8]))` — permissionless value-neutral transfer. Selector `0xb2d4797b`.
pub fn encode_perc20_transfer_calldata(call: &PrivacyCallArgs) -> Vec<u8> {
    let body = encode(&[privacy_call_token(call)]);
    with_selector(perc20_transfer_selector(), body)
}

pub fn perc20_transfer_selector() -> [u8; 4] {
    selector(b"transfer((bytes,uint256[8]))")
}

/// `transfer(address,(bytes,uint256[8]))` — executor-gated transfer.
/// Selector `0x5e09e2b1`. `executor` MUST equal the bound `executor` in the v3 sighash.
pub fn encode_perc20_transfer_executor_calldata(
    executor: &[u8; 20],
    call: &PrivacyCallArgs,
) -> Vec<u8> {
    let tokens = vec![
        Token::Address(ethabi::Address::from(*executor)),
        privacy_call_token(call),
    ];
    let body = encode(&tokens);
    with_selector(perc20_transfer_executor_selector(), body)
}

pub fn perc20_transfer_executor_selector() -> [u8; 4] {
    selector(b"transfer(address,(bytes,uint256[8]))")
}

// ── WrappedPERC20 shield / unshield ──────────────────────────────────────────

/// `shield(uint256,(bytes,uint256[8]))` — deposit underlying → mint shielded note.
/// Selector `0x33b854b0`. `amount_units` is in NOTE UNITS (the contract pulls
/// `amount_units * scale` of the underlying from `msg.sender`).
pub fn encode_wrapped_shield_calldata(amount_units: u64, call: &PrivacyCallArgs) -> Vec<u8> {
    let tokens = vec![Token::Uint(Uint::from(amount_units)), privacy_call_token(call)];
    let body = encode(&tokens);
    with_selector(wrapped_shield_selector(), body)
}

pub fn wrapped_shield_selector() -> [u8; 4] {
    selector(b"shield(uint256,(bytes,uint256[8]))")
}

/// `unshield(uint256,address,(bytes,uint256[8]))` — spend note → release underlying to
/// `recipient`. Selector `0x1952ce65`. The recipient is bound into the Binding sighash
/// on-chain (`recipientMeta = uint160(recipient)`), so it must match the proved bundle.
pub fn encode_wrapped_unshield_calldata(
    amount_units: u64,
    recipient: &[u8; 20],
    call: &PrivacyCallArgs,
) -> Vec<u8> {
    let tokens = vec![
        Token::Uint(Uint::from(amount_units)),
        Token::Address(ethabi::Address::from(*recipient)),
        privacy_call_token(call),
    ];
    let body = encode(&tokens);
    with_selector(wrapped_unshield_selector(), body)
}

pub fn wrapped_unshield_selector() -> [u8; 4] {
    selector(b"unshield(uint256,address,(bytes,uint256[8]))")
}

// ── updateRoot (permissionless batch confirm crank) ──────────────────────────

/// `updateRoot(bytes32,bytes32,uint256,bytes)` — fold the next `j` queued cmx into the
/// confirmed Merkle root. Permissionless. `proof` is
/// `abi.encode(bytes32 proofHash, uint256 signerIndex, bytes signature)`.
pub fn encode_update_root_calldata(
    new_root: &[u8; 32],
    new_frontier_commit: &[u8; 32],
    j: u64,
    proof: &[u8],
) -> Vec<u8> {
    let tokens = vec![
        Token::FixedBytes(new_root.to_vec()),
        Token::FixedBytes(new_frontier_commit.to_vec()),
        Token::Uint(Uint::from(j)),
        Token::Bytes(proof.to_vec()),
    ];
    let body = encode(&tokens);
    with_selector(update_root_selector(), body)
}

pub fn update_root_selector() -> [u8; 4] {
    selector(b"updateRoot(bytes32,bytes32,uint256,bytes)")
}

/// One unchanged `cmxconfirm_evm` proof and its public post-state arguments
/// inside `OrchardVerifier.updateRoots`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RootUpdateArgs {
    pub new_root: [u8; 32],
    pub new_frontier_commit: [u8; 32],
    pub j: u64,
    pub proof: Vec<u8>,
}

/// `updateRoots((bytes32,bytes32,uint256,bytes)[])` — atomically verify and
/// apply 1..=4 consecutive CmxConfirm proofs with one RLC pairing check.
pub fn encode_update_roots_calldata(updates: &[RootUpdateArgs]) -> Vec<u8> {
    assert!(
        !updates.is_empty() && updates.len() <= 4,
        "updateRoots requires 1..=4 proofs"
    );
    let update_tokens = updates
        .iter()
        .map(|update| {
            Token::Tuple(vec![
                Token::FixedBytes(update.new_root.to_vec()),
                Token::FixedBytes(update.new_frontier_commit.to_vec()),
                Token::Uint(Uint::from(update.j)),
                Token::Bytes(update.proof.clone()),
            ])
        })
        .collect();
    let body = encode(&[Token::Array(update_tokens)]);
    with_selector(update_roots_selector(), body)
}

pub fn update_roots_selector() -> [u8; 4] {
    selector(b"updateRoots((bytes32,bytes32,uint256,bytes)[])")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dummy_action() -> BundleActionArgs {
        BundleActionArgs {
            cmx: [1u8; 32],
            enc_ciphertext: vec![0u8; 580],
            out_ciphertext: vec![0u8; 80],
            epk: [2u8; 32],
            nf_old: [3u8; 32],
            anchor: [4u8; 32],
            recipient_tag: [6u8; 32],
            proof: vec![0xabu8; 256],
            pub_fields: [[5u8; 32]; 8],
        }
    }

    fn dummy_call() -> PrivacyCallArgs {
        PrivacyCallArgs { actions: vec![dummy_action()], binding_proof: [[7u8; 32]; 8] }
    }

    #[test]
    fn selectors_match_onchain() {
        assert_eq!(perc20_transfer_selector(), [0xb2, 0xd4, 0x79, 0x7b]);
        assert_eq!(perc20_transfer_executor_selector(), [0x5e, 0x09, 0xe2, 0xb1]);
        assert_eq!(wrapped_shield_selector(), [0x33, 0xb8, 0x54, 0xb0]);
        assert_eq!(wrapped_unshield_selector(), [0x19, 0x52, 0xce, 0x65]);
        assert_eq!(update_root_selector(), [0xe3, 0x39, 0x05, 0xc2]);
        assert_eq!(update_roots_selector(), [0xcb, 0xbd, 0xb3, 0x1a]);
    }

    #[test]
    fn update_roots_calldata_encodes_exact_tuple_array() {
        let updates = vec![
            RootUpdateArgs {
                new_root: [0x11; 32],
                new_frontier_commit: [0x22; 32],
                j: 8,
                proof: vec![0x33; 256],
            },
            RootUpdateArgs {
                new_root: [0x44; 32],
                new_frontier_commit: [0x55; 32],
                j: 3,
                proof: vec![0x66; 256],
            },
        ];
        let calldata = encode_update_roots_calldata(&updates);
        assert_eq!(&calldata[..4], &update_roots_selector());

        let decoded = decode(
            &[ParamType::Array(Box::new(ParamType::Tuple(vec![
                ParamType::FixedBytes(32),
                ParamType::FixedBytes(32),
                ParamType::Uint(256),
                ParamType::Bytes,
            ])))],
            &calldata[4..],
        )
        .expect("decode updateRoots tuple array");
        let Token::Array(items) = &decoded[0] else {
            panic!("expected tuple array")
        };
        assert_eq!(items.len(), 2);
        let Token::Tuple(first) = &items[0] else {
            panic!("expected first tuple")
        };
        assert_eq!(first[0], Token::FixedBytes(updates[0].new_root.to_vec()));
        assert_eq!(
            first[1],
            Token::FixedBytes(updates[0].new_frontier_commit.to_vec())
        );
        assert_eq!(first[2], Token::Uint(Uint::from(8)));
        assert_eq!(first[3], Token::Bytes(updates[0].proof.clone()));
        let Token::Tuple(second) = &items[1] else {
            panic!("expected second tuple")
        };
        assert_eq!(second[2], Token::Uint(Uint::from(3)));
        assert_eq!(second[3], Token::Bytes(updates[1].proof.clone()));
    }

    #[test]
    #[should_panic(expected = "updateRoots requires 1..=4 proofs")]
    fn update_roots_calldata_rejects_empty_plan() {
        encode_update_roots_calldata(&[]);
    }

    #[test]
    fn calldata_prefixes_correct_selector() {
        let call = dummy_call();
        assert_eq!(&encode_perc20_transfer_calldata(&call)[..4], &perc20_transfer_selector());
        assert_eq!(
            &encode_perc20_transfer_executor_calldata(&[0xEFu8; 20], &call)[..4],
            &perc20_transfer_executor_selector()
        );
        assert_eq!(&encode_perc20_mint_calldata(1000, &call)[..4], &perc20_mint_selector());
        assert_eq!(&encode_perc20_burn_calldata(1000, &call)[..4], &perc20_burn_selector());
        assert_eq!(&encode_wrapped_shield_calldata(1000, &call)[..4], &wrapped_shield_selector());
        assert_eq!(
            &encode_wrapped_unshield_calldata(1000, &[0xDEu8; 20], &call)[..4],
            &wrapped_unshield_selector()
        );
    }

    #[test]
    fn shield_and_transfer_share_privacy_call_tail() {
        // shield(amount, call) body = uint256 amount ‖ <same PrivacyCall tail as transfer>.
        let call = dummy_call();
        let transfer = encode_perc20_transfer_calldata(&call);
        let shield = encode_wrapped_shield_calldata(1000, &call);
        // transfer body (after selector) is the offset-encoded PrivacyCall starting at word 0;
        // shield body has the amount in word 0 then the PrivacyCall offset at word 1. The
        // encoded PrivacyCall dynamic tail (actions bytes + Binding proof) must be byte-identical.
        let t_tail = &transfer[4 + 32..]; // skip selector + head offset word
        let s_tail = &shield[4 + 64..]; // skip selector + amount + offset word
        assert_eq!(t_tail, s_tail, "PrivacyCall encoding must be reused verbatim");
    }

    #[test]
    fn commit_is_deterministic_keccak() {
        let call = dummy_call();
        let c1 = privacy_call_commit(&call);
        let c2 = privacy_call_commit(&call);
        assert_eq!(c1, c2);
        // A different Binding proof changes the commitment.
        let mut other = call.clone();
        other.binding_proof[7] = [0x9u8; 32];
        assert_ne!(privacy_call_commit(&other), c1);
    }

}
