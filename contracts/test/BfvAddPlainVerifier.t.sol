// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

import "forge-std/Test.sol";
import "../src/Groth16Verifier.sol";

/// @title BfvAddPlainVerifier Test
/// @notice Tests on-chain verification of ZK-FHE proofs for BFV add_plain
/// @dev The Groth16Verifier is VK-agnostic — same contract verifies both
///      FheMatch proofs (V1) and BfvAddPlain proofs (ZK-FHE).
///
/// Integration flow:
///   1. Rust: BfvAddPlainCircuit generates Groth16 proof (128 bytes)
///   2. Rust: Extract VK points (alpha, beta, gamma, delta, IC)
///   3. Solidity: Deploy Groth16Verifier with BfvAddPlain VK
///   4. Solidity: Call verifyProof(A, B, C, [commitment_in, commitment_out, plaintext])
///
/// This test validates:
///   - Groth16Verifier deploys correctly with 3-public-input VK
///   - Public input count validation works
///   - Proof format is accepted (structure, not cryptographic validity)
///
/// NOTE: Cryptographic end-to-end test requires hardcoded proof bytes from Rust.
/// Run `cargo test bfv_add_plain::tests::test_groth16_prove_and_verify` to generate
/// proof bytes, then update PROOF_A/B/C and VK constants below.
contract BfvAddPlainVerifierTest is Test {
    // ============================================================
    // Test: Deploy with 3-public-input VK
    // ============================================================

    /// @notice Test that Groth16Verifier deploys with a VK configured for
    ///         3 public inputs (commitment_in, commitment_out, plaintext).
    function test_DeployWithThreePublicInputs() public {
        // Use generator points as placeholder VK (not cryptographically valid)
        uint256[2] memory alpha = [uint256(1), uint256(2)];
        uint256[4] memory beta = [
            uint256(10857046999023057135944570762232829481370756359578518086990519993285655852781),
            uint256(11559732032986387107991004021392285783925812861821192530917403151452391805634),
            uint256(8495653923123431417604973247489272438418190587263600148770280649306958101930),
            uint256(4082367875863433681332203403145435568316851327593401208105741076214120093531)
        ];
        uint256[4] memory gamma = beta; // placeholder
        uint256[4] memory delta = beta; // placeholder

        // IC array: 4 points for 3 public inputs (IC[0] + IC[1..3])
        uint256[] memory ic_x = new uint256[](4);
        uint256[] memory ic_y = new uint256[](4);
        ic_x[0] = 1; ic_y[0] = 2;
        ic_x[1] = 1; ic_y[1] = 2;
        ic_x[2] = 1; ic_y[2] = 2;
        ic_x[3] = 1; ic_y[3] = 2;

        Groth16Verifier verifier = new Groth16Verifier(
            alpha, beta, gamma, delta, ic_x, ic_y
        );

        assertEq(verifier.numPublicInputs(), 3, "Should expect 3 public inputs");
    }

    /// @notice Test that wrong public input count is rejected.
    function test_RevertWrongPublicInputCount() public {
        uint256[2] memory alpha = [uint256(1), uint256(2)];
        uint256[4] memory beta = [
            uint256(10857046999023057135944570762232829481370756359578518086990519993285655852781),
            uint256(11559732032986387107991004021392285783925812861821192530917403151452391805634),
            uint256(8495653923123431417604973247489272438418190587263600148770280649306958101930),
            uint256(4082367875863433681332203403145435568316851327593401208105741076214120093531)
        ];
        uint256[4] memory gamma = beta;
        uint256[4] memory delta = beta;

        uint256[] memory ic_x = new uint256[](4);
        uint256[] memory ic_y = new uint256[](4);
        ic_x[0] = 1; ic_y[0] = 2;
        ic_x[1] = 1; ic_y[1] = 2;
        ic_x[2] = 1; ic_y[2] = 2;
        ic_x[3] = 1; ic_y[3] = 2;

        Groth16Verifier verifier = new Groth16Verifier(
            alpha, beta, gamma, delta, ic_x, ic_y
        );

        // Prepare a proof (placeholder values)
        uint256[2] memory a = [uint256(1), uint256(2)];
        uint256[4] memory b = beta;
        uint256[2] memory c = [uint256(1), uint256(2)];

        // Wrong number of public inputs (2 instead of 3)
        uint256[] memory wrongInputs = new uint256[](2);
        wrongInputs[0] = 42;
        wrongInputs[1] = 99;

        vm.expectRevert(Groth16Verifier.InvalidPublicInputCount.selector);
        verifier.verifyProof(a, b, c, wrongInputs);
    }

    /// @notice Test that public inputs >= field order are rejected.
    function test_RevertPublicInputTooLarge() public {
        uint256[2] memory alpha = [uint256(1), uint256(2)];
        uint256[4] memory beta = [
            uint256(10857046999023057135944570762232829481370756359578518086990519993285655852781),
            uint256(11559732032986387107991004021392285783925812861821192530917403151452391805634),
            uint256(8495653923123431417604973247489272438418190587263600148770280649306958101930),
            uint256(4082367875863433681332203403145435568316851327593401208105741076214120093531)
        ];
        uint256[4] memory gamma = beta;
        uint256[4] memory delta = beta;

        uint256[] memory ic_x = new uint256[](4);
        uint256[] memory ic_y = new uint256[](4);
        ic_x[0] = 1; ic_y[0] = 2;
        ic_x[1] = 1; ic_y[1] = 2;
        ic_x[2] = 1; ic_y[2] = 2;
        ic_x[3] = 1; ic_y[3] = 2;

        Groth16Verifier verifier = new Groth16Verifier(
            alpha, beta, gamma, delta, ic_x, ic_y
        );

        uint256[2] memory a = [uint256(1), uint256(2)];
        uint256[4] memory b = beta;
        uint256[2] memory c = [uint256(1), uint256(2)];

        // Public input exceeds BN254 scalar field order
        uint256 Q = 21888242871839275222246405745257275088696311157297823662689037894645226208583;
        uint256[] memory inputs = new uint256[](3);
        inputs[0] = 42;
        inputs[1] = Q; // Too large!
        inputs[2] = 7;

        vm.expectRevert(Groth16Verifier.PublicInputTooLarge.selector);
        verifier.verifyProof(a, b, c, inputs);
    }

    /// @notice Test that IC array must have minimum length.
    function test_RevertInvalidICLength() public {
        uint256[2] memory alpha = [uint256(1), uint256(2)];
        uint256[4] memory beta = [
            uint256(10857046999023057135944570762232829481370756359578518086990519993285655852781),
            uint256(11559732032986387107991004021392285783925812861821192530917403151452391805634),
            uint256(8495653923123431417604973247489272438418190587263600148770280649306958101930),
            uint256(4082367875863433681332203403145435568316851327593401208105741076214120093531)
        ];
        uint256[4] memory gamma = beta;
        uint256[4] memory delta = beta;

        // IC with only 1 element (needs at least 2)
        uint256[] memory ic_x = new uint256[](1);
        uint256[] memory ic_y = new uint256[](1);
        ic_x[0] = 1;
        ic_y[0] = 2;

        vm.expectRevert(Groth16Verifier.InvalidICLength.selector);
        new Groth16Verifier(alpha, beta, gamma, delta, ic_x, ic_y);
    }

    /// @notice Verify IC storage works for 3-input circuit.
    function test_ICStorageForThreeInputs() public {
        uint256[2] memory alpha = [uint256(1), uint256(2)];
        uint256[4] memory beta = [
            uint256(10857046999023057135944570762232829481370756359578518086990519993285655852781),
            uint256(11559732032986387107991004021392285783925812861821192530917403151452391805634),
            uint256(8495653923123431417604973247489272438418190587263600148770280649306958101930),
            uint256(4082367875863433681332203403145435568316851327593401208105741076214120093531)
        ];
        uint256[4] memory gamma = beta;
        uint256[4] memory delta = beta;

        uint256[] memory ic_x = new uint256[](4);
        uint256[] memory ic_y = new uint256[](4);
        ic_x[0] = 100; ic_y[0] = 200;
        ic_x[1] = 101; ic_y[1] = 201;
        ic_x[2] = 102; ic_y[2] = 202;
        ic_x[3] = 103; ic_y[3] = 203;

        Groth16Verifier verifier = new Groth16Verifier(
            alpha, beta, gamma, delta, ic_x, ic_y
        );

        // Verify IC points stored correctly
        assertEq(verifier.ic_x(0), 100);
        assertEq(verifier.ic_y(0), 200);
        assertEq(verifier.ic_x(3), 103);
        assertEq(verifier.ic_y(3), 203);
        assertEq(verifier.numPublicInputs(), 3);
    }

    // ============================================================
    // INTEGRATION PLACEHOLDER
    // ============================================================
    //
    // To complete the full pipeline test:
    //
    // 1. Run Rust tests to generate actual proof + VK:
    //    cargo test -p fhe-dex-crypto bfv_add_plain::tests::test_groth16_prove_and_verify -- --nocapture
    //
    // 2. Extract from Rust output:
    //    - VK points (alpha, beta, gamma, delta, IC[0..3])
    //    - Proof points (A, B, C)
    //    - Public inputs (commitment_in, commitment_out, plaintext)
    //
    // 3. Hardcode values in test below and uncomment.
    //
    // This proves: GPU operation → ZK proof → on-chain verification.
    //
    // function test_FullPipelineVerification() public {
    //     // Deploy with real VK from Rust
    //     // Groth16Verifier verifier = new Groth16Verifier(...);
    //     //
    //     // Verify real proof
    //     // bool valid = verifier.verifyProof(A, B, C, publicInputs);
    //     // assertTrue(valid, "Real BfvAddPlain proof should verify on-chain");
    // }
}
