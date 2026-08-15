// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

/// @title Groth16Verifier - On-chain BN254 Groth16 proof verification
/// @notice Verifies Groth16 proofs using EVM precompiles for BN254 (alt_bn128)
/// @dev Uses EIP-196 (ecAdd, ecMul) and EIP-197 (ecPairing) precompiles
contract Groth16Verifier {
    // ============================================================
    // BN254 PRECOMPILE ADDRESSES
    // ============================================================

    uint256 constant PRECOMPILE_ADD = 0x06;
    uint256 constant PRECOMPILE_MUL = 0x07;
    uint256 constant PRECOMPILE_PAIRING = 0x08;

    // BN254 curve order
    uint256 constant Q = 21888242871839275222246405745257275088696311157297823662689037894645226208583;

    // ============================================================
    // VERIFICATION KEY (set at deployment)
    // ============================================================

    // VK points (G1 in affine: x, y; G2 in affine: x0, x1, y0, y1)
    uint256 immutable vk_alpha_x;
    uint256 immutable vk_alpha_y;

    uint256 immutable vk_beta_x0;
    uint256 immutable vk_beta_x1;
    uint256 immutable vk_beta_y0;
    uint256 immutable vk_beta_y1;

    uint256 immutable vk_gamma_x0;
    uint256 immutable vk_gamma_x1;
    uint256 immutable vk_gamma_y0;
    uint256 immutable vk_gamma_y1;

    uint256 immutable vk_delta_x0;
    uint256 immutable vk_delta_x1;
    uint256 immutable vk_delta_y0;
    uint256 immutable vk_delta_y1;

    /// @notice Number of public inputs expected by the circuit
    uint256 public immutable numPublicInputs;

    /// @notice IC points (G1) — one per public input + 1
    /// IC[0] is the base, IC[1..n] correspond to each public input
    uint256[] public ic_x;
    uint256[] public ic_y;

    // ============================================================
    // ERRORS
    // ============================================================

    error InvalidProofLength();
    error InvalidPublicInputCount();
    error PublicInputTooLarge();
    error PairingFailed();
    error EcAddFailed();
    error EcMulFailed();
    error InvalidICLength();

    // ============================================================
    // CONSTRUCTOR
    // ============================================================

    /// @notice Deploy with verification key parameters
    /// @param _alpha G1 point [x, y]
    /// @param _beta G2 point [x0, x1, y0, y1]
    /// @param _gamma G2 point [x0, x1, y0, y1]
    /// @param _delta G2 point [x0, x1, y0, y1]
    /// @param _ic_x Array of IC point x-coordinates (length = numPublicInputs + 1)
    /// @param _ic_y Array of IC point y-coordinates (length = numPublicInputs + 1)
    constructor(
        uint256[2] memory _alpha,
        uint256[4] memory _beta,
        uint256[4] memory _gamma,
        uint256[4] memory _delta,
        uint256[] memory _ic_x,
        uint256[] memory _ic_y
    ) {
        if (_ic_x.length != _ic_y.length || _ic_x.length < 2) revert InvalidICLength();

        vk_alpha_x = _alpha[0];
        vk_alpha_y = _alpha[1];

        vk_beta_x0 = _beta[0];
        vk_beta_x1 = _beta[1];
        vk_beta_y0 = _beta[2];
        vk_beta_y1 = _beta[3];

        vk_gamma_x0 = _gamma[0];
        vk_gamma_x1 = _gamma[1];
        vk_gamma_y0 = _gamma[2];
        vk_gamma_y1 = _gamma[3];

        vk_delta_x0 = _delta[0];
        vk_delta_x1 = _delta[1];
        vk_delta_y0 = _delta[2];
        vk_delta_y1 = _delta[3];

        numPublicInputs = _ic_x.length - 1;

        // Store IC points in storage arrays
        for (uint256 i = 0; i < _ic_x.length; i++) {
            ic_x.push(_ic_x[i]);
            ic_y.push(_ic_y[i]);
        }
    }

    // ============================================================
    // VERIFICATION
    // ============================================================

    /// @notice Verify a Groth16 proof
    /// @param a Proof point A (G1): [x, y]
    /// @param b Proof point B (G2): [x0, x1, y0, y1]
    /// @param c Proof point C (G1): [x, y]
    /// @param publicInputs Array of public input scalars
    /// @return True if the proof is valid
    function verifyProof(
        uint256[2] calldata a,
        uint256[4] calldata b,
        uint256[2] calldata c,
        uint256[] calldata publicInputs
    ) external view returns (bool) {
        if (publicInputs.length != numPublicInputs) revert InvalidPublicInputCount();

        // Validate all public inputs are in the scalar field
        for (uint256 i = 0; i < publicInputs.length; i++) {
            if (publicInputs[i] >= Q) revert PublicInputTooLarge();
        }

        // Compute vk_x = IC[0] + sum(IC[i+1] * publicInputs[i])
        uint256 vk_x_x = ic_x[0];
        uint256 vk_x_y = ic_y[0];

        for (uint256 i = 0; i < publicInputs.length; i++) {
            // IC[i+1] * publicInputs[i]
            (uint256 mul_x, uint256 mul_y) = ecMul(
                ic_x[i + 1], ic_y[i + 1],
                publicInputs[i]
            );
            // vk_x += mul result
            (vk_x_x, vk_x_y) = ecAdd(vk_x_x, vk_x_y, mul_x, mul_y);
        }

        // Pairing check:
        // e(A, B) = e(alpha, beta) * e(vk_x, gamma) * e(C, delta)
        //
        // Rearranged for the pairing precompile (checks product of pairings == 1):
        // e(-A, B) * e(alpha, beta) * e(vk_x, gamma) * e(C, delta) == 1
        return pairingCheck(
            a[0], a[1],
            b[0], b[1], b[2], b[3],
            vk_x_x, vk_x_y,
            c[0], c[1]
        );
    }

    // ============================================================
    // BN254 PRECOMPILE WRAPPERS
    // ============================================================

    /// @dev BN254 point addition using precompile at 0x06
    function ecAdd(
        uint256 x1, uint256 y1,
        uint256 x2, uint256 y2
    ) internal view returns (uint256 x, uint256 y) {
        uint256[4] memory input;
        input[0] = x1;
        input[1] = y1;
        input[2] = x2;
        input[3] = y2;

        bool success;
        uint256[2] memory result;
        assembly {
            success := staticcall(gas(), PRECOMPILE_ADD, input, 128, result, 64)
        }
        if (!success) revert EcAddFailed();
        return (result[0], result[1]);
    }

    /// @dev BN254 scalar multiplication using precompile at 0x07
    function ecMul(
        uint256 x1, uint256 y1,
        uint256 scalar
    ) internal view returns (uint256 x, uint256 y) {
        uint256[3] memory input;
        input[0] = x1;
        input[1] = y1;
        input[2] = scalar;

        bool success;
        uint256[2] memory result;
        assembly {
            success := staticcall(gas(), PRECOMPILE_MUL, input, 96, result, 64)
        }
        if (!success) revert EcMulFailed();
        return (result[0], result[1]);
    }

    /// @dev BN254 pairing check using precompile at 0x08
    /// Checks: e(-A, B) * e(alpha, beta) * e(vk_x, gamma) * e(C, delta) == 1
    function pairingCheck(
        uint256 a_x, uint256 a_y,
        uint256 b_x0, uint256 b_x1, uint256 b_y0, uint256 b_y1,
        uint256 vk_x_x, uint256 vk_x_y,
        uint256 c_x, uint256 c_y
    ) internal view returns (bool) {
        // Negate A: -A = (a_x, Q - a_y) for y != 0, or (0, 0) for point at infinity
        uint256 neg_a_y = a_y == 0 ? 0 : Q - a_y;

        // Build pairing input: 4 pairs of (G1, G2) points
        // Each pair: G1.x, G1.y, G2.x0, G2.x1, G2.y0, G2.y1 (6 * 32 bytes)
        uint256[24] memory input;

        // Pair 1: e(-A, B)
        input[0]  = a_x;
        input[1]  = neg_a_y;
        input[2]  = b_x0;
        input[3]  = b_x1;
        input[4]  = b_y0;
        input[5]  = b_y1;

        // Pair 2: e(alpha, beta)
        input[6]  = vk_alpha_x;
        input[7]  = vk_alpha_y;
        input[8]  = vk_beta_x0;
        input[9]  = vk_beta_x1;
        input[10] = vk_beta_y0;
        input[11] = vk_beta_y1;

        // Pair 3: e(vk_x, gamma)
        input[12] = vk_x_x;
        input[13] = vk_x_y;
        input[14] = vk_gamma_x0;
        input[15] = vk_gamma_x1;
        input[16] = vk_gamma_y0;
        input[17] = vk_gamma_y1;

        // Pair 4: e(C, delta)
        input[18] = c_x;
        input[19] = c_y;
        input[20] = vk_delta_x0;
        input[21] = vk_delta_x1;
        input[22] = vk_delta_y0;
        input[23] = vk_delta_y1;

        bool success;
        uint256[1] memory result;
        assembly {
            success := staticcall(gas(), PRECOMPILE_PAIRING, input, 768, result, 32)
        }
        if (!success) revert PairingFailed();
        return result[0] == 1;
    }
}
