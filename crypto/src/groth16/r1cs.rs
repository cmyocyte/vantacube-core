// R1CS (Rank-1 Constraint System) Implementation
// Foundation for zkSNARKs including Groth16
//
// R1CS represents computations as constraints of the form:
// (A·z) ⊙ (B·z) = (C·z)
// where z is the witness vector and ⊙ is element-wise multiplication
//
// This implementation uses arkworks for real finite field arithmetic
// on the BN254 scalar field.

use ark_bn254::Fr;
use ark_ff::{Field, PrimeField, Zero, One};
use ark_serialize::{CanonicalSerialize, CanonicalDeserialize};
use std::collections::HashMap;

// Use explicit std Result to avoid conflict with anchor's Result type alias
type StdResult<T, E> = std::result::Result<T, E>;

#[cfg(feature = "anchor")]
use anchor_lang::prelude::*;

/// Maximum number of constraints in a circuit
pub const MAX_CONSTRAINTS: usize = 1000;

/// Maximum number of variables (wires) in a circuit
pub const MAX_VARIABLES: usize = 1000;

/// Represents a variable in the constraint system
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Variable {
    /// Public input variable (index into public inputs)
    Input(usize),
    /// Witness variable (private, index into witness)
    Witness(usize),
    /// Constant one (always equals 1)
    One,
}

impl Variable {
    /// Get the wire index for this variable in the witness vector
    /// Wire 0 is always the constant 1
    /// Wires 1..n_public are public inputs
    /// Wires n_public..n are witnesses
    pub fn wire_index(&self, n_public: usize) -> usize {
        match self {
            Variable::One => 0,
            Variable::Input(i) => 1 + i,
            Variable::Witness(i) => 1 + n_public + i,
        }
    }
}

/// Wrapper for Fr that can serialize to/from bytes for on-chain use
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Scalar(pub Fr);

impl Scalar {
    /// Create a new scalar from a field element
    pub fn new(value: Fr) -> Self {
        Self(value)
    }

    /// Create zero scalar
    pub fn zero() -> Self {
        Self(Fr::zero())
    }

    /// Create one scalar
    pub fn one() -> Self {
        Self(Fr::one())
    }

    /// Create from u64
    pub fn from_u64(value: u64) -> Self {
        Self(Fr::from(value))
    }

    /// Create from bytes (little-endian, reduced mod field order)
    pub fn from_bytes(bytes: &[u8; 32]) -> Self {
        Self(Fr::from_le_bytes_mod_order(bytes))
    }

    /// Convert to bytes (little-endian)
    pub fn to_bytes(&self) -> [u8; 32] {
        let mut bytes = [0u8; 32];
        self.0.serialize_compressed(&mut bytes[..]).unwrap_or_default();
        bytes
    }

    /// Get the inner field element
    pub fn inner(&self) -> &Fr {
        &self.0
    }

    /// Add two scalars
    pub fn add(&self, other: &Self) -> Self {
        Self(self.0 + other.0)
    }

    /// Subtract two scalars
    pub fn sub(&self, other: &Self) -> Self {
        Self(self.0 - other.0)
    }

    /// Multiply two scalars
    pub fn mul(&self, other: &Self) -> Self {
        Self(self.0 * other.0)
    }

    /// Negate a scalar
    pub fn neg(&self) -> Self {
        Self(-self.0)
    }

    /// Compute multiplicative inverse (1/self)
    pub fn inverse(&self) -> Option<Self> {
        self.0.inverse().map(Self)
    }

    /// Check if zero
    pub fn is_zero(&self) -> bool {
        self.0.is_zero()
    }
}

impl Default for Scalar {
    fn default() -> Self {
        Self::zero()
    }
}

impl From<u64> for Scalar {
    fn from(value: u64) -> Self {
        Self::from_u64(value)
    }
}

impl From<Fr> for Scalar {
    fn from(value: Fr) -> Self {
        Self::new(value)
    }
}

impl From<[u8; 32]> for Scalar {
    fn from(bytes: [u8; 32]) -> Self {
        Self::from_bytes(&bytes)
    }
}

// Anchor serialization support
#[cfg(feature = "anchor")]
impl anchor_lang::AnchorSerialize for Scalar {
    fn serialize<W: std::io::Write>(&self, writer: &mut W) -> std::io::Result<()> {
        let bytes = self.to_bytes();
        writer.write_all(&bytes)
    }
}

#[cfg(feature = "anchor")]
impl anchor_lang::AnchorDeserialize for Scalar {
    fn deserialize(buf: &mut &[u8]) -> std::io::Result<Self> {
        if buf.len() < 32 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "Buffer too small for Scalar",
            ));
        }
        let mut bytes = [0u8; 32];
        bytes.copy_from_slice(&buf[..32]);
        *buf = &buf[32..];
        Ok(Self::from_bytes(&bytes))
    }

    fn deserialize_reader<R: std::io::Read>(reader: &mut R) -> std::io::Result<Self> {
        let mut bytes = [0u8; 32];
        reader.read_exact(&mut bytes)?;
        Ok(Self::from_bytes(&bytes))
    }
}

/// Linear combination of variables
/// Represents sum of (coefficient * variable) terms
#[derive(Clone, Debug)]
pub struct LinearCombination {
    /// Terms: (coefficient, variable)
    pub terms: Vec<(Scalar, Variable)>,
}

impl LinearCombination {
    /// Create an empty linear combination (zero)
    pub fn zero() -> Self {
        Self { terms: Vec::new() }
    }

    /// Create a linear combination with a single term (1 * var)
    pub fn from_variable(var: Variable) -> Self {
        Self {
            terms: vec![(Scalar::one(), var)],
        }
    }

    /// Create a linear combination for a constant value
    pub fn from_constant(value: Scalar) -> Self {
        Self {
            terms: vec![(value, Variable::One)],
        }
    }

    /// Create from bytes (legacy compatibility)
    pub fn from_constant_bytes(value: [u8; 32]) -> Self {
        Self::from_constant(Scalar::from_bytes(&value))
    }

    /// Add a term to this linear combination
    pub fn add_term(&mut self, coeff: Scalar, var: Variable) {
        self.terms.push((coeff, var));
    }

    /// Add a term with byte coefficient (legacy compatibility)
    pub fn add_term_bytes(&mut self, coeff: [u8; 32], var: Variable) {
        self.add_term(Scalar::from_bytes(&coeff), var);
    }

    /// Add two linear combinations
    pub fn add(&self, other: &LinearCombination) -> LinearCombination {
        let mut result = self.clone();
        result.terms.extend(other.terms.iter().cloned());
        result
    }

    /// Multiply by a scalar
    pub fn mul_scalar(&self, scalar: &Scalar) -> LinearCombination {
        let terms = self.terms.iter().map(|(coeff, var)| {
            (coeff.mul(scalar), *var)
        }).collect();

        LinearCombination { terms }
    }

    /// Evaluate this linear combination given a witness
    pub fn evaluate(&self, witness: &[(Variable, Scalar)]) -> Scalar {
        let mut result = Scalar::zero();

        for (coeff, var) in &self.terms {
            let var_value = get_variable_value(var, witness);
            let term = coeff.mul(&var_value);
            result = result.add(&term);
        }

        result
    }

    /// Simplify by combining like terms
    pub fn simplify(&self) -> LinearCombination {
        let mut map: HashMap<Variable, Scalar> = HashMap::new();

        for (coeff, var) in &self.terms {
            let entry = map.entry(*var).or_insert_with(Scalar::zero);
            *entry = entry.add(coeff);
        }

        let terms: Vec<_> = map.into_iter()
            .filter(|(_, coeff)| !coeff.is_zero())
            .map(|(var, coeff)| (coeff, var))
            .collect();

        LinearCombination { terms }
    }
}

/// A single R1CS constraint: (A·z) * (B·z) = (C·z)
#[derive(Clone, Debug)]
pub struct Constraint {
    /// A linear combination (left side)
    pub a: LinearCombination,
    /// B linear combination (right side)
    pub b: LinearCombination,
    /// C linear combination (output)
    pub c: LinearCombination,
}

impl Constraint {
    /// Create a new constraint
    pub fn new(
        a: LinearCombination,
        b: LinearCombination,
        c: LinearCombination,
    ) -> Self {
        Self { a, b, c }
    }

    /// Check if this constraint is satisfied by a witness
    pub fn is_satisfied(&self, witness: &[(Variable, Scalar)]) -> bool {
        let a_val = self.a.evaluate(witness);
        let b_val = self.b.evaluate(witness);
        let c_val = self.c.evaluate(witness);

        let ab = a_val.mul(&b_val);
        ab.0 == c_val.0
    }
}

/// R1CS Constraint System
/// Represents an arithmetic circuit as a system of rank-1 constraints
pub struct R1CS {
    /// Number of public input variables
    pub n_public: usize,
    /// Number of witness variables (private)
    pub n_witness: usize,
    /// List of constraints
    pub constraints: Vec<Constraint>,
    /// Variable metadata (names for debugging)
    pub variable_names: HashMap<Variable, String>,
}

impl R1CS {
    /// Create a new empty R1CS
    pub fn new() -> Self {
        Self {
            n_public: 0,
            n_witness: 0,
            constraints: Vec::new(),
            variable_names: HashMap::new(),
        }
    }

    /// Total number of variables (including constant one)
    pub fn n_variables(&self) -> usize {
        1 + self.n_public + self.n_witness
    }

    /// Allocate a new public input variable
    pub fn alloc_input(&mut self, name: &str) -> Variable {
        let var = Variable::Input(self.n_public);
        self.n_public += 1;
        self.variable_names.insert(var, name.to_string());
        var
    }

    /// Allocate a new witness variable
    pub fn alloc_witness(&mut self, name: &str) -> Variable {
        let var = Variable::Witness(self.n_witness);
        self.n_witness += 1;
        self.variable_names.insert(var, name.to_string());
        var
    }

    /// Add a constraint to the system
    pub fn add_constraint(&mut self, constraint: Constraint) -> StdResult<(), R1CSError> {
        if self.constraints.len() >= MAX_CONSTRAINTS {
            return Err(R1CSError::TooManyConstraints);
        }
        self.constraints.push(constraint);
        Ok(())
    }

    /// Enforce that two linear combinations are equal
    /// Creates constraint: a * 1 = b
    pub fn enforce_equal(
        &mut self,
        a: &LinearCombination,
        b: &LinearCombination,
    ) -> StdResult<(), R1CSError> {
        let one = LinearCombination::from_variable(Variable::One);
        let constraint = Constraint::new(a.clone(), one, b.clone());
        self.add_constraint(constraint)
    }

    /// Enforce multiplication constraint: a * b = c
    pub fn enforce_mul(
        &mut self,
        a: &LinearCombination,
        b: &LinearCombination,
        c: &LinearCombination,
    ) -> StdResult<(), R1CSError> {
        let constraint = Constraint::new(a.clone(), b.clone(), c.clone());
        self.add_constraint(constraint)
    }

    /// Enforce that a variable is boolean (0 or 1)
    /// Creates constraint: x * x = x
    pub fn enforce_boolean(&mut self, var: Variable) -> StdResult<(), R1CSError> {
        let lc = LinearCombination::from_variable(var);
        self.enforce_mul(&lc, &lc, &lc)
    }

    /// Enforce that a variable is zero
    /// Creates constraint: x * 1 = 0
    pub fn enforce_zero(&mut self, var: Variable) -> StdResult<(), R1CSError> {
        let x = LinearCombination::from_variable(var);
        let zero = LinearCombination::zero();
        self.enforce_equal(&x, &zero)
    }

    /// Verify that all constraints are satisfied by a witness
    pub fn verify(&self, witness: &[(Variable, Scalar)]) -> bool {
        for constraint in &self.constraints {
            if !constraint.is_satisfied(witness) {
                return false;
            }
        }
        true
    }

    /// Get statistics about this R1CS
    pub fn stats(&self) -> R1CSStats {
        R1CSStats {
            n_public: self.n_public,
            n_witness: self.n_witness,
            n_variables: self.n_variables(),
            n_constraints: self.constraints.len(),
        }
    }
}

impl Default for R1CS {
    fn default() -> Self {
        Self::new()
    }
}

/// Statistics about an R1CS
#[derive(Debug, Clone)]
pub struct R1CSStats {
    pub n_public: usize,
    pub n_witness: usize,
    pub n_variables: usize,
    pub n_constraints: usize,
}

/// Circuit builder - high-level API for constructing R1CS circuits
pub struct CircuitBuilder {
    r1cs: R1CS,
}

impl CircuitBuilder {
    /// Create a new circuit builder
    pub fn new() -> Self {
        Self {
            r1cs: R1CS::new(),
        }
    }

    /// Allocate a public input
    pub fn public_input(&mut self, name: &str) -> Variable {
        self.r1cs.alloc_input(name)
    }

    /// Allocate a witness variable
    pub fn witness(&mut self, name: &str) -> Variable {
        self.r1cs.alloc_witness(name)
    }

    /// Add two variables: c = a + b
    pub fn add(
        &mut self,
        a: Variable,
        b: Variable,
        name: &str,
    ) -> StdResult<Variable, R1CSError> {
        let c = self.r1cs.alloc_witness(name);

        // Create linear combination: a + b
        let lc_a = LinearCombination::from_variable(a);
        let lc_b = LinearCombination::from_variable(b);
        let lc_sum = lc_a.add(&lc_b);

        let lc_c = LinearCombination::from_variable(c);

        // Enforce: (a + b) * 1 = c
        self.r1cs.enforce_equal(&lc_sum, &lc_c)?;

        Ok(c)
    }

    /// Multiply two variables: c = a * b
    pub fn mul(
        &mut self,
        a: Variable,
        b: Variable,
        name: &str,
    ) -> StdResult<Variable, R1CSError> {
        let c = self.r1cs.alloc_witness(name);

        let lc_a = LinearCombination::from_variable(a);
        let lc_b = LinearCombination::from_variable(b);
        let lc_c = LinearCombination::from_variable(c);

        // Enforce: a * b = c
        self.r1cs.enforce_mul(&lc_a, &lc_b, &lc_c)?;

        Ok(c)
    }

    /// Assert that a variable equals a constant
    pub fn assert_equal_constant(
        &mut self,
        var: Variable,
        constant: Scalar,
    ) -> StdResult<(), R1CSError> {
        let lc_var = LinearCombination::from_variable(var);
        let lc_const = LinearCombination::from_constant(constant);

        self.r1cs.enforce_equal(&lc_var, &lc_const)
    }

    /// Assert that a variable is boolean
    pub fn assert_boolean(&mut self, var: Variable) -> StdResult<(), R1CSError> {
        self.r1cs.enforce_boolean(var)
    }

    /// Assert that two variables are equal
    pub fn assert_equal(&mut self, a: Variable, b: Variable) -> StdResult<(), R1CSError> {
        let lc_a = LinearCombination::from_variable(a);
        let lc_b = LinearCombination::from_variable(b);
        self.r1cs.enforce_equal(&lc_a, &lc_b)
    }

    /// Assert that two linear combinations are equal
    pub fn assert_equal_lc(&mut self, a: &LinearCombination, b: &LinearCombination) -> StdResult<(), R1CSError> {
        self.r1cs.enforce_equal(a, b)
    }

    /// Conditionally select: out = condition ? if_true : if_false
    /// condition must be boolean (0 or 1)
    pub fn conditional_select(
        &mut self,
        condition: Variable,
        if_true: Variable,
        if_false: Variable,
        name: &str,
    ) -> StdResult<Variable, R1CSError> {
        // out = condition * if_true + (1 - condition) * if_false
        // out = condition * (if_true - if_false) + if_false

        // First ensure condition is boolean
        self.assert_boolean(condition)?;

        // diff = if_true - if_false (witness)
        let diff = self.r1cs.alloc_witness("cond_diff");

        // product = condition * diff
        let product = self.r1cs.alloc_witness("cond_product");
        let lc_cond = LinearCombination::from_variable(condition);
        let lc_diff = LinearCombination::from_variable(diff);
        let lc_product = LinearCombination::from_variable(product);
        self.r1cs.enforce_mul(&lc_cond, &lc_diff, &lc_product)?;

        // out = product + if_false
        let out = self.r1cs.alloc_witness(name);
        let lc_false = LinearCombination::from_variable(if_false);
        let lc_out_calc = lc_product.add(&lc_false);
        let lc_out = LinearCombination::from_variable(out);
        self.r1cs.enforce_equal(&lc_out_calc, &lc_out)?;

        Ok(out)
    }

    /// Build the final R1CS
    pub fn build(self) -> R1CS {
        self.r1cs
    }

    /// Get reference to the R1CS (for inspection)
    pub fn r1cs(&self) -> &R1CS {
        &self.r1cs
    }
}

impl Default for CircuitBuilder {
    fn default() -> Self {
        Self::new()
    }
}

// === Helper Functions ===

/// Get the value of a variable from a witness
fn get_variable_value(var: &Variable, witness: &[(Variable, Scalar)]) -> Scalar {
    match var {
        Variable::One => Scalar::one(),
        _ => {
            for (w_var, value) in witness {
                if w_var == var {
                    return value.clone();
                }
            }
            Scalar::zero() // Default to zero if not found
        }
    }
}

/// Error types for R1CS operations
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum R1CSError {
    TooManyConstraints,
    TooManyVariables,
    ConstraintNotSatisfied,
}

impl std::fmt::Display for R1CSError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            R1CSError::TooManyConstraints => write!(f, "Too many constraints in circuit"),
            R1CSError::TooManyVariables => write!(f, "Too many variables in circuit"),
            R1CSError::ConstraintNotSatisfied => write!(f, "Constraint not satisfied"),
        }
    }
}

impl std::error::Error for R1CSError {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_scalar_arithmetic() {
        let a = Scalar::from_u64(10);
        let b = Scalar::from_u64(5);

        // Addition
        let sum = a.add(&b);
        assert_eq!(sum.0, Fr::from(15u64));

        // Subtraction
        let diff = a.sub(&b);
        assert_eq!(diff.0, Fr::from(5u64));

        // Multiplication
        let product = a.mul(&b);
        assert_eq!(product.0, Fr::from(50u64));
    }

    #[test]
    fn test_scalar_bytes_roundtrip() {
        let original = Scalar::from_u64(12345);
        let bytes = original.to_bytes();
        let recovered = Scalar::from_bytes(&bytes);

        assert_eq!(original.0, recovered.0);
    }

    #[test]
    fn test_simple_circuit() {
        // Build circuit: c = a * b
        let mut builder = CircuitBuilder::new();

        let a = builder.public_input("a");
        let b = builder.witness("b");
        let c = builder.mul(a, b, "c").unwrap();

        let r1cs = builder.build();

        assert_eq!(r1cs.n_public, 1);
        assert_eq!(r1cs.n_witness, 2); // b and c
        assert_eq!(r1cs.constraints.len(), 1);

        // Verify with witness: a=3, b=4, c=12
        let witness = vec![
            (a, Scalar::from_u64(3)),
            (b, Scalar::from_u64(4)),
            (c, Scalar::from_u64(12)),
        ];

        assert!(r1cs.verify(&witness));

        // Invalid witness should fail: a=3, b=4, c=10 (wrong!)
        let invalid_witness = vec![
            (a, Scalar::from_u64(3)),
            (b, Scalar::from_u64(4)),
            (c, Scalar::from_u64(10)),
        ];

        assert!(!r1cs.verify(&invalid_witness));
    }

    #[test]
    fn test_addition_circuit() {
        // Build circuit: c = a + b
        let mut builder = CircuitBuilder::new();

        let a = builder.public_input("a");
        let b = builder.public_input("b");
        let c = builder.add(a, b, "c").unwrap();

        let r1cs = builder.build();

        assert_eq!(r1cs.n_public, 2);
        assert_eq!(r1cs.n_witness, 1);

        // Verify: a=5, b=7, c=12
        let witness = vec![
            (a, Scalar::from_u64(5)),
            (b, Scalar::from_u64(7)),
            (c, Scalar::from_u64(12)),
        ];

        assert!(r1cs.verify(&witness));
    }

    #[test]
    fn test_boolean_constraint() {
        // Build circuit with boolean constraint
        let mut builder = CircuitBuilder::new();

        let x = builder.witness("x");
        builder.assert_boolean(x).unwrap();

        let r1cs = builder.build();

        // Should have one constraint: x * x = x
        assert_eq!(r1cs.constraints.len(), 1);

        // x=0 should satisfy
        let witness_zero = vec![(x, Scalar::zero())];
        assert!(r1cs.verify(&witness_zero));

        // x=1 should satisfy
        let witness_one = vec![(x, Scalar::one())];
        assert!(r1cs.verify(&witness_one));

        // x=2 should NOT satisfy
        let witness_two = vec![(x, Scalar::from_u64(2))];
        assert!(!r1cs.verify(&witness_two));
    }

    #[test]
    fn test_linear_combination_simplify() {
        // Create LC: 2*x + 3*x + 5*y
        let mut lc = LinearCombination::zero();
        lc.add_term(Scalar::from_u64(2), Variable::Input(0));
        lc.add_term(Scalar::from_u64(3), Variable::Input(0));
        lc.add_term(Scalar::from_u64(5), Variable::Input(1));

        let simplified = lc.simplify();

        // Should have 2 terms: 5*x and 5*y
        assert_eq!(simplified.terms.len(), 2);
    }
}
