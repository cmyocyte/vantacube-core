//! FHE Comparators
//!
//! Homomorphic comparison operations on encrypted values using tfhe-rs.
//! These operations are the building blocks for encrypted order matching.

use tfhe::{FheBool, FheUint64};
use tfhe::prelude::*;

/// Encrypted comparison operations for order matching
///
/// All operations work on FHE ciphertexts without revealing the underlying values.
pub struct EncryptedComparators;

impl EncryptedComparators {
    /// Check if bid price >= ask price (prices cross)
    ///
    /// Returns an encrypted boolean that is true if the bid price is
    /// greater than or equal to the ask price.
    pub fn prices_cross(bid_price: &FheUint64, ask_price: &FheUint64) -> FheBool {
        bid_price.ge(ask_price)
    }

    /// Compute encrypted minimum of two values
    ///
    /// Returns the smaller of the two encrypted values.
    pub fn min(a: &FheUint64, b: &FheUint64) -> FheUint64 {
        a.min(b)
    }

    /// Compute encrypted maximum of two values
    ///
    /// Returns the larger of the two encrypted values.
    pub fn max(a: &FheUint64, b: &FheUint64) -> FheUint64 {
        a.max(b)
    }

    /// Compute encrypted average of two values (clearing price)
    ///
    /// Returns (a + b) / 2 using bit shift for efficiency.
    pub fn avg(a: &FheUint64, b: &FheUint64) -> FheUint64 {
        (a + b) >> 1u8
    }

    /// Conditional select: if condition then a else b
    ///
    /// Returns an encrypted value that equals `if_true` when condition is true,
    /// or `if_false` when condition is false. The condition itself is encrypted.
    pub fn select(condition: &FheBool, if_true: &FheUint64, if_false: &FheUint64) -> FheUint64 {
        condition.if_then_else(if_true, if_false)
    }

    /// Boolean conditional select
    ///
    /// Returns an encrypted boolean that equals `if_true` when condition is true,
    /// or `if_false` when condition is false.
    pub fn select_bool(condition: &FheBool, if_true: &FheBool, if_false: &FheBool) -> FheBool {
        condition.if_then_else(if_true, if_false)
    }

    /// Check if value >= threshold (for slippage check)
    ///
    /// Returns an encrypted boolean that is true if value >= threshold.
    pub fn meets_threshold(value: &FheUint64, threshold: &FheUint64) -> FheBool {
        value.ge(threshold)
    }

    /// Check if value > 0
    ///
    /// Returns an encrypted boolean that is true if value is greater than zero.
    pub fn is_positive(value: &FheUint64) -> FheBool {
        value.gt(&FheUint64::encrypt_trivial(0u64))
    }

    /// Encrypted AND of two conditions
    ///
    /// Returns true only if both conditions are true.
    pub fn and(a: &FheBool, b: &FheBool) -> FheBool {
        a & b
    }

    /// Encrypted OR of two conditions
    ///
    /// Returns true if either condition is true.
    pub fn or(a: &FheBool, b: &FheBool) -> FheBool {
        a | b
    }

    /// Encrypted NOT
    ///
    /// Returns the logical negation of the condition.
    pub fn not(a: &FheBool) -> FheBool {
        !a
    }

    /// Create an encrypted zero value
    ///
    /// Returns a trivially encrypted zero (public knowledge that it's zero).
    pub fn zero() -> FheUint64 {
        FheUint64::encrypt_trivial(0u64)
    }

    /// Create a trivially encrypted value
    ///
    /// The value is known publicly but can participate in FHE operations.
    pub fn trivial(value: u64) -> FheUint64 {
        FheUint64::encrypt_trivial(value)
    }

    /// Create a trivially encrypted boolean
    ///
    /// The value is known publicly but can participate in FHE operations.
    pub fn trivial_bool(value: bool) -> FheBool {
        FheBool::encrypt_trivial(value)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::encryption::KeyManager;

    fn setup_keys() -> KeyManager {
        let mut km = KeyManager::new().unwrap();
        km.generate_keys().unwrap();
        km.set_server_key_global().unwrap();
        km
    }

    #[test]
    fn test_prices_cross() {
        let km = setup_keys();
        let pk = km.get_client_key().unwrap();
        let ck = km.get_client_key().unwrap();

        let bid = FheUint64::encrypt(100u64, &*pk);
        let ask = FheUint64::encrypt(95u64, &*pk);

        let crosses = EncryptedComparators::prices_cross(&bid, &ask);
        let result: bool = crosses.decrypt(&*ck);

        assert!(result, "Bid 100 should cross Ask 95");

        // Test non-crossing
        let bid2 = FheUint64::encrypt(90u64, &*pk);
        let crosses2 = EncryptedComparators::prices_cross(&bid2, &ask);
        let result2: bool = crosses2.decrypt(&*ck);

        assert!(!result2, "Bid 90 should not cross Ask 95");
    }

    #[test]
    fn test_min() {
        let km = setup_keys();
        let pk = km.get_client_key().unwrap();
        let ck = km.get_client_key().unwrap();

        let a = FheUint64::encrypt(50u64, &*pk);
        let b = FheUint64::encrypt(30u64, &*pk);

        let min_val = EncryptedComparators::min(&a, &b);
        let result: u64 = min_val.decrypt(&*ck);

        assert_eq!(result, 30);
    }

    #[test]
    fn test_max() {
        let km = setup_keys();
        let pk = km.get_client_key().unwrap();
        let ck = km.get_client_key().unwrap();

        let a = FheUint64::encrypt(50u64, &*pk);
        let b = FheUint64::encrypt(30u64, &*pk);

        let max_val = EncryptedComparators::max(&a, &b);
        let result: u64 = max_val.decrypt(&*ck);

        assert_eq!(result, 50);
    }

    #[test]
    fn test_avg() {
        let km = setup_keys();
        let pk = km.get_client_key().unwrap();
        let ck = km.get_client_key().unwrap();

        let a = FheUint64::encrypt(100u64, &*pk);
        let b = FheUint64::encrypt(90u64, &*pk);

        let avg = EncryptedComparators::avg(&a, &b);
        let result: u64 = avg.decrypt(&*ck);

        assert_eq!(result, 95);
    }

    #[test]
    fn test_select() {
        let km = setup_keys();
        let pk = km.get_client_key().unwrap();
        let ck = km.get_client_key().unwrap();

        let condition_true = FheBool::encrypt(true, &*pk);
        let condition_false = FheBool::encrypt(false, &*pk);
        let val_a = FheUint64::encrypt(100u64, &*pk);
        let val_b = FheUint64::encrypt(50u64, &*pk);

        // When condition is true, should return val_a
        let result_true = EncryptedComparators::select(&condition_true, &val_a, &val_b);
        let decrypted: u64 = result_true.decrypt(&*ck);
        assert_eq!(decrypted, 100);

        // When condition is false, should return val_b
        let result_false = EncryptedComparators::select(&condition_false, &val_a, &val_b);
        let decrypted: u64 = result_false.decrypt(&*ck);
        assert_eq!(decrypted, 50);
    }

    #[test]
    fn test_meets_threshold() {
        let km = setup_keys();
        let pk = km.get_client_key().unwrap();
        let ck = km.get_client_key().unwrap();

        let value = FheUint64::encrypt(100u64, &*pk);
        let threshold = FheUint64::encrypt(90u64, &*pk);

        let meets = EncryptedComparators::meets_threshold(&value, &threshold);
        let result: bool = meets.decrypt(&*ck);

        assert!(result, "100 should meet threshold 90");

        // Test failing threshold
        let high_threshold = FheUint64::encrypt(110u64, &*pk);
        let meets2 = EncryptedComparators::meets_threshold(&value, &high_threshold);
        let result2: bool = meets2.decrypt(&*ck);

        assert!(!result2, "100 should not meet threshold 110");
    }

    #[test]
    fn test_logical_ops() {
        let km = setup_keys();
        let pk = km.get_client_key().unwrap();
        let ck = km.get_client_key().unwrap();

        let t = FheBool::encrypt(true, &*pk);
        let f = FheBool::encrypt(false, &*pk);

        // Test AND
        let and_tt: bool = EncryptedComparators::and(&t, &t).decrypt(&*ck);
        let and_tf: bool = EncryptedComparators::and(&t, &f).decrypt(&*ck);
        let and_ff: bool = EncryptedComparators::and(&f, &f).decrypt(&*ck);

        assert!(and_tt);
        assert!(!and_tf);
        assert!(!and_ff);

        // Test OR
        let or_tt: bool = EncryptedComparators::or(&t, &t).decrypt(&*ck);
        let or_tf: bool = EncryptedComparators::or(&t, &f).decrypt(&*ck);
        let or_ff: bool = EncryptedComparators::or(&f, &f).decrypt(&*ck);

        assert!(or_tt);
        assert!(or_tf);
        assert!(!or_ff);

        // Test NOT
        let not_t: bool = EncryptedComparators::not(&t).decrypt(&*ck);
        let not_f: bool = EncryptedComparators::not(&f).decrypt(&*ck);

        assert!(!not_t);
        assert!(not_f);
    }
}
