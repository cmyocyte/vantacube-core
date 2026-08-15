// FHE Match Circuit
// Circuit for proving correct FHE order matching
//
// This circuit uses arkworks R1CS gadgets (not the custom r1cs module)
// for compatibility with ark-groth16
//
// PUBLIC INPUTS (4 field elements):
// 1. bid_commitment - Fr from 32 bytes via from_le_bytes_mod_order
// 2. ask_commitment - Fr from 32 bytes via from_le_bytes_mod_order
// 3. decrypted_amount - Fr from u64
// 4. decrypted_price - Fr from u64
//
// This matches the on-chain verifier format in execute_match.rs

use ark_bn254::Fr;
use ark_ff::{BigInteger, Field, PrimeField};
use ark_relations::r1cs::{ConstraintSynthesizer, ConstraintSystemRef, SynthesisError};
use ark_r1cs_std::prelude::*;
use ark_r1cs_std::fields::fp::FpVar;
use sha2::{Sha256, Digest};

// ============================================================================
// MiMC Sponge — SNARK-friendly hash for commitment verification (H30)
// ============================================================================
//
// MiMC is a standard SNARK-friendly hash using x^7 permutation rounds.
// We use it instead of SHA256 (~27,000 constraints per invocation) because
// MiMC costs only ~4 constraints per round * 91 rounds = ~364 constraints.
//
// Security: 128-bit against algebraic attacks with ceil(log_7(p)) = 91 rounds
// over the BN254 scalar field.

/// Number of MiMC rounds for 128-bit security over BN254 Fr.
const MIMC_ROUNDS: usize = 91;

/// Generate MiMC round constants via nothing-up-my-sleeve derivation.
/// Each constant = Fr::from_le_bytes_mod_order(SHA256("fhe-dex-mimc-v1-round-" || i_le32))
fn mimc_round_constants() -> Vec<Fr> {
    let mut constants = Vec::with_capacity(MIMC_ROUNDS);
    for i in 0..MIMC_ROUNDS {
        let mut hasher = Sha256::new();
        hasher.update(b"fhe-dex-mimc-v1-round-");
        hasher.update((i as u32).to_le_bytes());
        let hash = hasher.finalize();
        constants.push(Fr::from_le_bytes_mod_order(&hash));
    }
    constants
}

/// MiMC permutation in-circuit: state <- (state + key + c_i)^7 per round.
/// x^7 is a permutation over Fr since gcd(7, |Fr|-1) = 1.
fn mimc_encrypt_var(
    x: &FpVar<Fr>,
    key: &FpVar<Fr>,
    round_constants: &[FpVar<Fr>],
) -> Result<FpVar<Fr>, SynthesisError> {
    let mut state = x.clone();
    for c in round_constants {
        let t = &state + key + c;
        // t^7 = ((t^2)^2 * t^2) * t — 4 R1CS multiplications
        let t2 = &t * &t;
        let t4 = &t2 * &t2;
        let t6 = &t4 * &t2;
        let t7 = &t6 * &t;
        state = t7;
    }
    Ok(&state + key)
}

/// MiMC sponge in-circuit: absorb multiple field elements, squeeze one.
fn mimc_sponge_var(
    inputs: &[FpVar<Fr>],
    round_constants: &[FpVar<Fr>],
) -> Result<FpVar<Fr>, SynthesisError> {
    let key = FpVar::<Fr>::zero();
    let mut state = FpVar::<Fr>::zero();
    for input in inputs {
        state = &state + input;
        state = mimc_encrypt_var(&state, &key, round_constants)?;
    }
    Ok(state)
}

/// MiMC permutation native (off-chain companion for commitment creation).
fn mimc_encrypt_native(x: &Fr, key: &Fr, round_constants: &[Fr]) -> Fr {
    let mut state = *x;
    for c in round_constants {
        let t = state + key + c;
        let t2 = t * t;
        let t4 = t2 * t2;
        let t6 = t4 * t2;
        let t7 = t6 * t;
        state = t7;
    }
    state + key
}

/// MiMC sponge native (off-chain).
fn mimc_sponge_native(inputs: &[Fr], round_constants: &[Fr]) -> Fr {
    let key = Fr::from(0u64);
    let mut state = Fr::from(0u64);
    for input in inputs {
        state = state + input;
        state = mimc_encrypt_native(&state, &key, round_constants);
    }
    state
}

/// Compute a MiMC commitment for an order (off-chain helper).
/// This MUST match the in-circuit computation for proofs to verify.
///
/// Input layout: (is_buy_field, price, amount, min_output, nonce_as_field)
///
/// Returns 32-byte LE representation of the Fr commitment value.
pub fn mimc_commitment(
    is_buy: bool,
    price: u64,
    amount: u64,
    min_output: u64,
    nonce: &[u8; 32],
) -> [u8; 32] {
    let inputs = [
        Fr::from(if is_buy { 1u64 } else { 0u64 }),
        Fr::from(price),
        Fr::from(amount),
        Fr::from(min_output),
        Fr::from_le_bytes_mod_order(nonce),
    ];
    let rc = mimc_round_constants();
    let result = mimc_sponge_native(&inputs, &rc);
    let repr = result.into_bigint();
    let mut bytes = [0u8; 32];
    for (i, limb) in repr.0.iter().enumerate() {
        bytes[i * 8..(i + 1) * 8].copy_from_slice(&limb.to_le_bytes());
    }
    bytes
}

// ============================================================================
// Range Proof via Bit Decomposition (H31)
// ============================================================================

/// Enforce that a field element is in [0, 2^bits) via bit decomposition.
/// Each bit is constrained to be boolean; the reconstructed sum must equal value.
/// Cost: `bits` boolean constraints + 1 equality constraint.
fn enforce_range(
    cs: ConstraintSystemRef<Fr>,
    value: &FpVar<Fr>,
    native_value: u64,
    bits: usize,
) -> Result<(), SynthesisError> {
    let mut reconstructed = FpVar::<Fr>::zero();
    let mut coeff = Fr::from(1u64);

    for i in 0..bits {
        let bit_val = (native_value >> i) & 1 == 1;
        let bit = Boolean::<Fr>::new_witness(cs.clone(), || Ok(bit_val))?;
        let bit_fp = FpVar::<Fr>::from(bit);
        reconstructed = reconstructed + &bit_fp * FpVar::constant(coeff);
        coeff.double_in_place(); // coeff *= 2
    }

    value.enforce_equal(&reconstructed)?;
    Ok(())
}

// ============================================================================
// Circuit Data Structures
// ============================================================================

/// Order plaintext data (private witness)
#[derive(Clone, Debug)]
pub struct OrderPlaintext {
    /// Is this a buy order (true) or sell order (false)
    pub is_buy: bool,
    /// Limit price
    pub price: u64,
    /// Trade amount
    pub amount: u64,
    /// Minimum output (slippage protection)
    pub min_output: u64,
    /// Secret nonce for commitment
    pub nonce: [u8; 32],
}

impl Default for OrderPlaintext {
    fn default() -> Self {
        Self {
            is_buy: true,
            price: 0,
            amount: 0,
            min_output: 0,
            nonce: [0u8; 32],
        }
    }
}

/// Circuit proving correct FHE match computation
///
/// Public inputs (4 field elements — MUST match on-chain verifier):
/// 1. bid_commitment: Fr from 32-byte hash via from_le_bytes_mod_order
/// 2. ask_commitment: Fr from 32-byte hash via from_le_bytes_mod_order
/// 3. decrypted_amount: Fr from u64
/// 4. decrypted_price: Fr from u64
///
/// Private witness:
/// - bid_plaintext: Decrypted bid order data
/// - ask_plaintext: Decrypted ask order data
///
/// Constraints verified:
/// 1. bid_commitment == MiMC(bid_plaintext || nonce)  [H30]
/// 2. ask_commitment == MiMC(ask_plaintext || nonce)  [H30]
/// 3. bid.is_buy == true
/// 4. ask.is_buy == false
/// 5. bid.price >= ask.price — via witness diff + 64-bit range proof [H31]
/// 6. decrypted_amount == min(bid.amount, ask.amount) — via diff + range proof [H31]
/// 7. decrypted_price == (bid.price + ask.price) / 2 (integer division)
/// 8. decrypted_amount >= bid.min_output — via diff + range proof [H31]
/// 9. decrypted_amount >= ask.min_output — via diff + range proof [H31]
#[derive(Clone)]
pub struct FheMatchCircuit {
    // Public inputs
    pub bid_commitment: Option<[u8; 32]>,
    pub ask_commitment: Option<[u8; 32]>,
    pub decrypted_amount: Option<u64>,
    pub decrypted_price: Option<u64>,

    // Private witness
    pub bid_plaintext: Option<OrderPlaintext>,
    pub ask_plaintext: Option<OrderPlaintext>,
}

impl FheMatchCircuit {
    /// Create an empty circuit for setup (no witness values)
    pub fn empty() -> Self {
        Self {
            bid_commitment: None,
            ask_commitment: None,
            decrypted_amount: None,
            decrypted_price: None,
            bid_plaintext: None,
            ask_plaintext: None,
        }
    }

    /// Create a circuit with full witness for proving
    pub fn new(
        bid_commitment: [u8; 32],
        ask_commitment: [u8; 32],
        decrypted_amount: u64,
        decrypted_price: u64,
        bid_plaintext: OrderPlaintext,
        ask_plaintext: OrderPlaintext,
    ) -> Self {
        Self {
            bid_commitment: Some(bid_commitment),
            ask_commitment: Some(ask_commitment),
            decrypted_amount: Some(decrypted_amount),
            decrypted_price: Some(decrypted_price),
            bid_plaintext: Some(bid_plaintext),
            ask_plaintext: Some(ask_plaintext),
        }
    }
}

impl ConstraintSynthesizer<Fr> for FheMatchCircuit {
    fn generate_constraints(self, cs: ConstraintSystemRef<Fr>) -> Result<(), SynthesisError> {
        // === Allocate public inputs (4 field elements) ===
        // Order MUST match on-chain verifier: bid_commitment, ask_commitment, amount, price

        let bid_commitment_var = FpVar::<Fr>::new_input(
            cs.clone(),
            || {
                let bytes = self.bid_commitment.unwrap_or([0u8; 32]);
                Ok(Fr::from_le_bytes_mod_order(&bytes))
            },
        )?;

        let ask_commitment_var = FpVar::<Fr>::new_input(
            cs.clone(),
            || {
                let bytes = self.ask_commitment.unwrap_or([0u8; 32]);
                Ok(Fr::from_le_bytes_mod_order(&bytes))
            },
        )?;

        let decrypted_amount_var = FpVar::<Fr>::new_input(
            cs.clone(),
            || Ok(Fr::from(self.decrypted_amount.unwrap_or(0))),
        )?;

        let decrypted_price_var = FpVar::<Fr>::new_input(
            cs.clone(),
            || Ok(Fr::from(self.decrypted_price.unwrap_or(0))),
        )?;

        // === Allocate private witness ===

        let bid = self.bid_plaintext.clone().unwrap_or_default();
        let ask = self.ask_plaintext.clone().unwrap_or_default();

        // Bid order fields
        let bid_is_buy = Boolean::new_witness(cs.clone(), || Ok(bid.is_buy))?;
        let bid_price = FpVar::<Fr>::new_witness(cs.clone(), || Ok(Fr::from(bid.price)))?;
        let bid_amount = FpVar::<Fr>::new_witness(cs.clone(), || Ok(Fr::from(bid.amount)))?;
        let bid_min_output = FpVar::<Fr>::new_witness(cs.clone(), || Ok(Fr::from(bid.min_output)))?;
        let bid_nonce = FpVar::<Fr>::new_witness(cs.clone(), || {
            Ok(Fr::from_le_bytes_mod_order(&bid.nonce))
        })?;

        // Ask order fields
        let ask_is_buy = Boolean::new_witness(cs.clone(), || Ok(ask.is_buy))?;
        let ask_price = FpVar::<Fr>::new_witness(cs.clone(), || Ok(Fr::from(ask.price)))?;
        let ask_amount = FpVar::<Fr>::new_witness(cs.clone(), || Ok(Fr::from(ask.amount)))?;
        let ask_min_output = FpVar::<Fr>::new_witness(cs.clone(), || Ok(Fr::from(ask.min_output)))?;
        let ask_nonce = FpVar::<Fr>::new_witness(cs.clone(), || {
            Ok(Fr::from_le_bytes_mod_order(&ask.nonce))
        })?;

        // === MiMC round constants (allocated once as circuit constants) ===
        let rc_native = mimc_round_constants();
        let rc_vars: Vec<FpVar<Fr>> = rc_native.iter()
            .map(|c| FpVar::constant(*c))
            .collect();

        // === Constraint 1 (H30): bid_commitment == MiMC(bid_plaintext) ===
        {
            let bid_is_buy_fp = FpVar::<Fr>::from(bid_is_buy.clone());
            let bid_inputs = [
                bid_is_buy_fp,
                bid_price.clone(),
                bid_amount.clone(),
                bid_min_output.clone(),
                bid_nonce,
            ];
            let computed_bid_commitment = mimc_sponge_var(&bid_inputs, &rc_vars)?;
            bid_commitment_var.enforce_equal(&computed_bid_commitment)?;
        }

        // === Constraint 2 (H30): ask_commitment == MiMC(ask_plaintext) ===
        {
            let ask_is_buy_fp = FpVar::<Fr>::from(ask_is_buy.clone());
            let ask_inputs = [
                ask_is_buy_fp,
                ask_price.clone(),
                ask_amount.clone(),
                ask_min_output.clone(),
                ask_nonce,
            ];
            let computed_ask_commitment = mimc_sponge_var(&ask_inputs, &rc_vars)?;
            ask_commitment_var.enforce_equal(&computed_ask_commitment)?;
        }

        // === Constraint 3: bid.is_buy == true ===
        bid_is_buy.enforce_equal(&Boolean::TRUE)?;

        // === Constraint 4: ask.is_buy == false ===
        ask_is_buy.enforce_equal(&Boolean::FALSE)?;

        // === Constraint 5: bid.price >= ask.price (prices cross) ===
        let price_diff_native = bid.price.saturating_sub(ask.price);
        let price_diff = FpVar::<Fr>::new_witness(cs.clone(), || {
            if bid.price >= ask.price {
                Ok(Fr::from(bid.price - ask.price))
            } else {
                Ok(Fr::from(0u64))
            }
        })?;
        let reconstructed_bid = &ask_price + &price_diff;
        bid_price.enforce_equal(&reconstructed_bid)?;
        // H31: Range proof — price_diff must be in [0, 2^64)
        enforce_range(cs.clone(), &price_diff, price_diff_native, 64)?;

        // === Constraint 6: decrypted_amount == min(bid.amount, ask.amount) ===
        let bid_is_smaller = Boolean::new_witness(cs.clone(), || {
            Ok(bid.amount <= ask.amount)
        })?;
        let expected_amount = bid_is_smaller.select(&bid_amount, &ask_amount)?;
        decrypted_amount_var.enforce_equal(&expected_amount)?;

        let amount_diff_native = if bid.amount <= ask.amount {
            ask.amount - bid.amount
        } else {
            bid.amount - ask.amount
        };
        let amount_diff = FpVar::<Fr>::new_witness(cs.clone(), || {
            Ok(Fr::from(amount_diff_native))
        })?;
        let reconstructed_larger = bid_is_smaller.select(
            &(&bid_amount + &amount_diff),  // ask = bid + diff
            &(&ask_amount + &amount_diff),  // bid = ask + diff
        )?;
        let actual_larger = bid_is_smaller.select(&ask_amount, &bid_amount)?;
        reconstructed_larger.enforce_equal(&actual_larger)?;
        // H31: Range proof — amount_diff must be in [0, 2^64)
        enforce_range(cs.clone(), &amount_diff, amount_diff_native, 64)?;

        // === Constraint 7: decrypted_price == (bid.price + ask.price) / 2 ===
        let price_sum = &bid_price + &ask_price;
        let two = FpVar::<Fr>::constant(Fr::from(2u64));
        let doubled_price = &decrypted_price_var * &two;
        let remainder = &price_sum - &doubled_price;

        // remainder must be 0 or 1 (integer division rounding)
        let remainder_is_zero = remainder.is_eq(&FpVar::zero())?;
        let one = FpVar::<Fr>::constant(Fr::from(1u64));
        let remainder_is_one = remainder.is_eq(&one)?;
        let valid_remainder = remainder_is_zero.or(&remainder_is_one)?;
        valid_remainder.enforce_equal(&Boolean::TRUE)?;

        // === Constraint 8: decrypted_amount >= bid.min_output ===
        let bid_slippage_native = self.decrypted_amount.unwrap_or(0)
            .saturating_sub(bid.min_output);
        let bid_slippage_diff = FpVar::<Fr>::new_witness(cs.clone(), || {
            let amt = self.decrypted_amount.unwrap_or(0);
            let min = bid.min_output;
            if amt >= min {
                Ok(Fr::from(amt - min))
            } else {
                Ok(Fr::from(0u64))
            }
        })?;
        let reconstructed_amount_8 = &bid_min_output + &bid_slippage_diff;
        decrypted_amount_var.enforce_equal(&reconstructed_amount_8)?;
        // H31: Range proof — bid_slippage_diff must be in [0, 2^64)
        enforce_range(cs.clone(), &bid_slippage_diff, bid_slippage_native, 64)?;

        // === Constraint 9: decrypted_amount >= ask.min_output ===
        let ask_slippage_native = self.decrypted_amount.unwrap_or(0)
            .saturating_sub(ask.min_output);
        let ask_slippage_diff = FpVar::<Fr>::new_witness(cs.clone(), || {
            let amt = self.decrypted_amount.unwrap_or(0);
            let min = ask.min_output;
            if amt >= min {
                Ok(Fr::from(amt - min))
            } else {
                Ok(Fr::from(0u64))
            }
        })?;
        let reconstructed_amount_9 = &ask_min_output + &ask_slippage_diff;
        decrypted_amount_var.enforce_equal(&reconstructed_amount_9)?;
        // H31: Range proof — ask_slippage_diff must be in [0, 2^64)
        enforce_range(cs.clone(), &ask_slippage_diff, ask_slippage_native, 64)?;

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ark_relations::r1cs::ConstraintSystem;

    /// Helper: create a valid match scenario and return (bid, ask, bid_comm, ask_comm, amount, price)
    fn valid_match_fixture() -> (OrderPlaintext, OrderPlaintext, [u8; 32], [u8; 32], u64, u64) {
        let bid = OrderPlaintext {
            is_buy: true,
            price: 100,
            amount: 50,
            min_output: 40,
            nonce: [1u8; 32],
        };
        let ask = OrderPlaintext {
            is_buy: false,
            price: 95,
            amount: 60,
            min_output: 45,
            nonce: [2u8; 32],
        };
        let bid_comm = mimc_commitment(bid.is_buy, bid.price, bid.amount, bid.min_output, &bid.nonce);
        let ask_comm = mimc_commitment(ask.is_buy, ask.price, ask.amount, ask.min_output, &ask.nonce);
        // amount = min(50, 60) = 50, price = (100 + 95) / 2 = 97
        (bid, ask, bid_comm, ask_comm, 50, 97)
    }

    #[test]
    fn test_empty_circuit_setup() {
        let circuit = FheMatchCircuit::empty();
        let cs = ConstraintSystem::<Fr>::new_ref();

        // Empty circuit for key generation — constraints are generated, satisfaction not required
        circuit.generate_constraints(cs.clone()).unwrap();
        assert!(cs.num_constraints() > 0);
        println!("Empty circuit constraints: {}", cs.num_constraints());
    }

    #[test]
    fn test_valid_match_circuit() {
        let (bid, ask, bid_comm, ask_comm, amount, price) = valid_match_fixture();

        let circuit = FheMatchCircuit::new(bid_comm, ask_comm, amount, price, bid, ask);
        let cs = ConstraintSystem::<Fr>::new_ref();
        circuit.generate_constraints(cs.clone()).unwrap();

        println!("Valid circuit constraints: {}", cs.num_constraints());
        assert!(cs.is_satisfied().unwrap(), "Valid match should satisfy constraints");
    }

    #[test]
    fn test_valid_match_with_equal_prices() {
        let bid = OrderPlaintext {
            is_buy: true,
            price: 100,
            amount: 50,
            min_output: 40,
            nonce: [1u8; 32],
        };
        let ask = OrderPlaintext {
            is_buy: false,
            price: 100,
            amount: 60,
            min_output: 45,
            nonce: [2u8; 32],
        };
        let bid_comm = mimc_commitment(bid.is_buy, bid.price, bid.amount, bid.min_output, &bid.nonce);
        let ask_comm = mimc_commitment(ask.is_buy, ask.price, ask.amount, ask.min_output, &ask.nonce);

        let circuit = FheMatchCircuit::new(bid_comm, ask_comm, 50, 100, bid, ask);
        let cs = ConstraintSystem::<Fr>::new_ref();
        circuit.generate_constraints(cs.clone()).unwrap();
        assert!(cs.is_satisfied().unwrap(), "Equal prices should satisfy");
    }

    #[test]
    fn test_invalid_match_bid_not_buy() {
        let bid = OrderPlaintext {
            is_buy: false, // Should be true
            price: 100,
            amount: 50,
            min_output: 40,
            nonce: [1u8; 32],
        };
        let ask = OrderPlaintext {
            is_buy: false,
            price: 95,
            amount: 60,
            min_output: 45,
            nonce: [2u8; 32],
        };
        let bid_comm = mimc_commitment(bid.is_buy, bid.price, bid.amount, bid.min_output, &bid.nonce);
        let ask_comm = mimc_commitment(ask.is_buy, ask.price, ask.amount, ask.min_output, &ask.nonce);

        let circuit = FheMatchCircuit::new(bid_comm, ask_comm, 50, 97, bid, ask);
        let cs = ConstraintSystem::<Fr>::new_ref();
        circuit.generate_constraints(cs.clone()).unwrap();

        assert!(!cs.is_satisfied().unwrap(), "Bid not being buy should fail");
    }

    #[test]
    fn test_invalid_match_slippage_violation() {
        let bid = OrderPlaintext {
            is_buy: true,
            price: 100,
            amount: 50,
            min_output: 60, // Higher than possible match amount
            nonce: [1u8; 32],
        };
        let ask = OrderPlaintext {
            is_buy: false,
            price: 95,
            amount: 50,
            min_output: 45,
            nonce: [2u8; 32],
        };
        let bid_comm = mimc_commitment(bid.is_buy, bid.price, bid.amount, bid.min_output, &bid.nonce);
        let ask_comm = mimc_commitment(ask.is_buy, ask.price, ask.amount, ask.min_output, &ask.nonce);

        // amount = 50, but bid.min_output = 60, so slippage check fails
        let circuit = FheMatchCircuit::new(bid_comm, ask_comm, 50, 97, bid, ask);
        let cs = ConstraintSystem::<Fr>::new_ref();
        circuit.generate_constraints(cs.clone()).unwrap();

        assert!(!cs.is_satisfied().unwrap(), "Slippage violation should fail");
    }

    #[test]
    fn test_h30_wrong_commitment_rejected() {
        // H30 test: using a wrong commitment must fail
        let bid = OrderPlaintext {
            is_buy: true,
            price: 100,
            amount: 50,
            min_output: 40,
            nonce: [1u8; 32],
        };
        let ask = OrderPlaintext {
            is_buy: false,
            price: 95,
            amount: 60,
            min_output: 45,
            nonce: [2u8; 32],
        };
        // Compute correct ask commitment but use a WRONG bid commitment
        let wrong_bid_comm = [0xABu8; 32];
        let ask_comm = mimc_commitment(ask.is_buy, ask.price, ask.amount, ask.min_output, &ask.nonce);

        let circuit = FheMatchCircuit::new(wrong_bid_comm, ask_comm, 50, 97, bid, ask);
        let cs = ConstraintSystem::<Fr>::new_ref();
        circuit.generate_constraints(cs.clone()).unwrap();

        assert!(!cs.is_satisfied().unwrap(), "Wrong bid commitment should fail (H30)");
    }

    #[test]
    fn test_h30_different_nonces_different_commitments() {
        // Same order data with different nonces must produce different commitments
        let comm1 = mimc_commitment(true, 100, 50, 40, &[1u8; 32]);
        let comm2 = mimc_commitment(true, 100, 50, 40, &[2u8; 32]);
        assert_ne!(comm1, comm2, "Different nonces should produce different commitments");
    }

    #[test]
    fn test_h31_range_proofs_present() {
        // Verify that range proofs add significant constraints
        // A circuit without range proofs would have fewer constraints
        let (bid, ask, bid_comm, ask_comm, amount, price) = valid_match_fixture();

        let circuit = FheMatchCircuit::new(bid_comm, ask_comm, amount, price, bid, ask);
        let cs = ConstraintSystem::<Fr>::new_ref();
        circuit.generate_constraints(cs.clone()).unwrap();

        // 4 range proofs * 64 bits each = 256 boolean constraints + 4 equality constraints
        // Plus MiMC sponge constraints. Total should be substantially more than
        // the ~20 constraints the original circuit had.
        let num_constraints = cs.num_constraints();
        println!("Total constraints with H30+H31: {}", num_constraints);
        assert!(num_constraints > 500, "Circuit should have significant constraints from range proofs + MiMC");
        assert!(cs.is_satisfied().unwrap(), "Valid circuit should still be satisfied");
    }

    #[test]
    fn test_mimc_commitment_deterministic() {
        let comm1 = mimc_commitment(true, 100, 50, 40, &[1u8; 32]);
        let comm2 = mimc_commitment(true, 100, 50, 40, &[1u8; 32]);
        assert_eq!(comm1, comm2, "Same inputs should produce same commitment");
    }

    #[test]
    fn test_valid_match_ask_smaller_amount() {
        // Test where ask has the smaller amount
        let bid = OrderPlaintext {
            is_buy: true,
            price: 100,
            amount: 60,
            min_output: 40,
            nonce: [1u8; 32],
        };
        let ask = OrderPlaintext {
            is_buy: false,
            price: 95,
            amount: 50, // ask is smaller
            min_output: 45,
            nonce: [2u8; 32],
        };
        let bid_comm = mimc_commitment(bid.is_buy, bid.price, bid.amount, bid.min_output, &bid.nonce);
        let ask_comm = mimc_commitment(ask.is_buy, ask.price, ask.amount, ask.min_output, &ask.nonce);

        // amount = min(60, 50) = 50, price = (100 + 95) / 2 = 97
        let circuit = FheMatchCircuit::new(bid_comm, ask_comm, 50, 97, bid, ask);
        let cs = ConstraintSystem::<Fr>::new_ref();
        circuit.generate_constraints(cs.clone()).unwrap();
        assert!(cs.is_satisfied().unwrap(), "Ask smaller amount should satisfy");
    }
}
