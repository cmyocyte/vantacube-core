// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

import "forge-std/Test.sol";
import "../src/VantaVault.sol";
import "../src/Groth16Verifier.sol";
import "@openzeppelin/contracts/token/ERC20/ERC20.sol";

/// @notice Mock ERC20 token for testing
contract MockToken is ERC20 {
    constructor(string memory name, string memory symbol) ERC20(name, symbol) {}

    function mint(address to, uint256 amount) external {
        _mint(to, amount);
    }
}

contract VantaVaultTest is Test {
    VantaVault public vault;
    MockToken public usdc;
    MockToken public hype;

    address public owner = address(1);
    address public coprocessor = address(2);
    address public alice = address(3);
    address public bob = address(4);

    uint256 constant USDC_BALANCE = 100_000e6; // 100k USDC (6 decimals)
    uint256 constant HYPE_BALANCE = 10_000e18; // 10k HYPE (18 decimals)

    function setUp() public {
        vm.startPrank(owner);
        vault = new VantaVault(coprocessor);
        vm.stopPrank();

        usdc = new MockToken("USD Coin", "USDC");
        hype = new MockToken("Hyperliquid", "HYPE");

        // Mint tokens to users
        usdc.mint(alice, USDC_BALANCE);
        usdc.mint(bob, USDC_BALANCE);
        hype.mint(alice, HYPE_BALANCE);
        hype.mint(bob, HYPE_BALANCE);

        // Approve vault
        vm.prank(alice);
        usdc.approve(address(vault), type(uint256).max);
        vm.prank(alice);
        hype.approve(address(vault), type(uint256).max);
        vm.prank(bob);
        usdc.approve(address(vault), type(uint256).max);
        vm.prank(bob);
        hype.approve(address(vault), type(uint256).max);
    }

    // ============================================================
    // DEPOSIT TESTS
    // ============================================================

    function test_Deposit() public {
        vm.prank(alice);
        vault.deposit(address(usdc), 10_000e6);

        assertEq(vault.getBalance(alice, address(usdc)), 10_000e6);
        assertEq(usdc.balanceOf(alice), USDC_BALANCE - 10_000e6);
        assertEq(usdc.balanceOf(address(vault)), 10_000e6);
    }

    event Deposited(address indexed user, address indexed token, uint256 amount);
    event OrderCommitted(bytes32 indexed orderHash, address indexed user, uint256 nonce);

    function test_Deposit_EmitsEvent() public {
        vm.prank(alice);
        vm.expectEmit(true, true, false, true);
        emit Deposited(alice, address(usdc), 10_000e6);
        vault.deposit(address(usdc), 10_000e6);
    }

    function test_Deposit_RevertOnZeroAmount() public {
        vm.prank(alice);
        vm.expectRevert(VantaVault.ZeroAmount.selector);
        vault.deposit(address(usdc), 0);
    }

    // ============================================================
    // WITHDRAW TESTS
    // ============================================================

    function test_Withdraw() public {
        vm.startPrank(alice);
        vault.deposit(address(usdc), 10_000e6);
        vault.withdraw(address(usdc), 5_000e6);
        vm.stopPrank();

        assertEq(vault.getBalance(alice, address(usdc)), 5_000e6);
        assertEq(usdc.balanceOf(alice), USDC_BALANCE - 5_000e6);
    }

    function test_Withdraw_RevertOnInsufficientBalance() public {
        vm.prank(alice);
        vault.deposit(address(usdc), 10_000e6);

        vm.prank(alice);
        vm.expectRevert(VantaVault.InsufficientBalance.selector);
        vault.withdraw(address(usdc), 20_000e6);
    }

    // ============================================================
    // ORDER COMMITMENT TESTS
    // ============================================================

    function test_CommitOrder() public {
        bytes32 orderHash = keccak256("encrypted_order_data");

        vm.prank(alice);
        vm.expectEmit(true, true, false, true);
        emit OrderCommitted(orderHash, alice, 0);
        vault.commitOrder(orderHash);

        assertTrue(vault.orderCommitments(orderHash));
        assertEq(vault.userNonces(alice), 1);
    }

    function test_CommitOrder_RevertOnDuplicate() public {
        bytes32 orderHash = keccak256("encrypted_order_data");

        vm.prank(alice);
        vault.commitOrder(orderHash);

        vm.prank(alice);
        vm.expectRevert(VantaVault.OrderAlreadyCommitted.selector);
        vault.commitOrder(orderHash);
    }

    // ============================================================
    // SETTLEMENT TESTS
    // ============================================================

    function test_SettleMatch() public {
        // Setup: Alice deposits USDC, Bob deposits HYPE
        vm.prank(alice);
        vault.deposit(address(usdc), 10_000e6);
        vm.prank(bob);
        vault.deposit(address(hype), 500e18);

        // Coprocessor settles: Alice buys 100 HYPE for 2000 USDC
        bytes32 settlementId = keccak256("settlement_1");

        vm.prank(coprocessor);
        vault.settleMatch(
            settlementId,
            alice,      // userA (buyer)
            bob,        // userB (seller)
            address(usdc),   // tokenA (what Alice pays)
            address(hype),   // tokenB (what Bob pays)
            2_000e6,    // amountA (USDC)
            100e18      // amountB (HYPE)
        );

        // Verify balances
        assertEq(vault.getBalance(alice, address(usdc)), 8_000e6);  // 10k - 2k
        assertEq(vault.getBalance(alice, address(hype)), 100e18);   // +100
        assertEq(vault.getBalance(bob, address(usdc)), 2_000e6);    // +2k
        assertEq(vault.getBalance(bob, address(hype)), 400e18);     // 500 - 100
    }

    function test_SettleMatch_RevertOnUnauthorized() public {
        vm.prank(alice);
        vault.deposit(address(usdc), 10_000e6);
        vm.prank(bob);
        vault.deposit(address(hype), 500e18);

        bytes32 settlementId = keccak256("settlement_1");

        // Try to settle from non-coprocessor address
        vm.prank(alice);
        vm.expectRevert(VantaVault.UnauthorizedCoprocessor.selector);
        vault.settleMatch(
            settlementId, alice, bob,
            address(usdc), address(hype),
            2_000e6, 100e18
        );
    }

    function test_SettleMatch_RevertOnDuplicate() public {
        vm.prank(alice);
        vault.deposit(address(usdc), 10_000e6);
        vm.prank(bob);
        vault.deposit(address(hype), 500e18);

        bytes32 settlementId = keccak256("settlement_1");

        vm.prank(coprocessor);
        vault.settleMatch(
            settlementId, alice, bob,
            address(usdc), address(hype),
            2_000e6, 100e18
        );

        // Try to process same settlement again
        vm.prank(coprocessor);
        vm.expectRevert(VantaVault.SettlementAlreadyProcessed.selector);
        vault.settleMatch(
            settlementId, alice, bob,
            address(usdc), address(hype),
            2_000e6, 100e18
        );
    }

    function test_SettleMatch_RevertOnInsufficientBalance() public {
        vm.prank(alice);
        vault.deposit(address(usdc), 1_000e6); // Only 1k
        vm.prank(bob);
        vault.deposit(address(hype), 500e18);

        bytes32 settlementId = keccak256("settlement_1");

        vm.prank(coprocessor);
        vm.expectRevert(VantaVault.InsufficientBalance.selector);
        vault.settleMatch(
            settlementId, alice, bob,
            address(usdc), address(hype),
            2_000e6, 100e18  // Alice doesn't have 2k
        );
    }

    // ============================================================
    // BATCH SETTLEMENT TESTS
    // ============================================================

    function test_BatchSettleMatches() public {
        // Setup
        vm.prank(alice);
        vault.deposit(address(usdc), 50_000e6);
        vm.prank(bob);
        vault.deposit(address(hype), 2_500e18);

        // Prepare batch data
        bytes32[] memory ids = new bytes32[](3);
        address[] memory usersA = new address[](3);
        address[] memory usersB = new address[](3);
        address[] memory tokensA = new address[](3);
        address[] memory tokensB = new address[](3);
        uint256[] memory amountsA = new uint256[](3);
        uint256[] memory amountsB = new uint256[](3);

        for (uint i = 0; i < 3; i++) {
            ids[i] = keccak256(abi.encodePacked("batch_", i));
            usersA[i] = alice;
            usersB[i] = bob;
            tokensA[i] = address(usdc);
            tokensB[i] = address(hype);
            amountsA[i] = 2_000e6;
            amountsB[i] = 100e18;
        }

        vm.prank(coprocessor);
        vault.batchSettleMatches(ids, usersA, usersB, tokensA, tokensB, amountsA, amountsB);

        // Verify: 3 swaps of 2k USDC <-> 100 HYPE each
        assertEq(vault.getBalance(alice, address(usdc)), 44_000e6);  // 50k - 6k
        assertEq(vault.getBalance(alice, address(hype)), 300e18);    // +300
        assertEq(vault.getBalance(bob, address(usdc)), 6_000e6);     // +6k
        assertEq(vault.getBalance(bob, address(hype)), 2_200e18);    // 2500 - 300
    }

    // ============================================================
    // SOVEREIGN WITHDRAWAL TESTS
    // ============================================================

    function test_SovereignWithdrawal() public {
        vm.prank(alice);
        vault.deposit(address(usdc), 10_000e6);

        // Request withdrawal
        vm.prank(alice);
        vault.requestSovereignWithdrawal(address(usdc));

        // Cannot execute immediately
        vm.prank(alice);
        vm.expectRevert(VantaVault.SovereignWithdrawalNotReady.selector);
        vault.executeSovereignWithdrawal(address(usdc));

        // Fast forward past delay
        vm.warp(block.timestamp + 25 hours);

        // Now can execute
        vm.prank(alice);
        vault.executeSovereignWithdrawal(address(usdc));

        assertEq(vault.getBalance(alice, address(usdc)), 0);
        assertEq(usdc.balanceOf(alice), USDC_BALANCE); // Got all back
    }

    function test_SovereignWithdrawal_TimeRemaining() public {
        vm.prank(alice);
        vault.deposit(address(usdc), 10_000e6);

        vm.prank(alice);
        vault.requestSovereignWithdrawal(address(usdc));

        uint256 remaining = vault.sovereignWithdrawalTimeRemaining(alice, address(usdc));
        assertEq(remaining, 24 hours);

        vm.warp(block.timestamp + 12 hours);
        remaining = vault.sovereignWithdrawalTimeRemaining(alice, address(usdc));
        assertEq(remaining, 12 hours);

        vm.warp(block.timestamp + 13 hours);
        remaining = vault.sovereignWithdrawalTimeRemaining(alice, address(usdc));
        assertEq(remaining, 0);
    }

    function test_CancelSovereignWithdrawal() public {
        vm.prank(alice);
        vault.deposit(address(usdc), 10_000e6);

        vm.prank(alice);
        vault.requestSovereignWithdrawal(address(usdc));

        vm.prank(alice);
        vault.cancelSovereignWithdrawal(address(usdc));

        // Request should be cleared
        assertEq(vault.sovereignWithdrawalRequests(alice, address(usdc)), 0);
    }

    // ============================================================
    // ADMIN TESTS
    // ============================================================

    function test_SetCoprocessorAuthority() public {
        address newCoprocessor = address(99);

        vm.prank(owner);
        vault.setCoprocessorAuthority(newCoprocessor);

        assertEq(vault.coprocessorAuthority(), newCoprocessor);
    }

    function test_SetCoprocessorAuthority_RevertOnNonOwner() public {
        vm.prank(alice);
        vm.expectRevert();
        vault.setCoprocessorAuthority(address(99));
    }

    function test_Pause() public {
        vm.prank(owner);
        vault.pause();

        vm.prank(alice);
        vm.expectRevert();
        vault.deposit(address(usdc), 10_000e6);
    }

    function test_Unpause() public {
        vm.prank(owner);
        vault.pause();

        vm.prank(owner);
        vault.unpause();

        vm.prank(alice);
        vault.deposit(address(usdc), 10_000e6);
        assertEq(vault.getBalance(alice, address(usdc)), 10_000e6);
    }

    // ============================================================
    // FRONTIER 4: VERIFIABLE FHE (ZHE) TESTS
    // ============================================================

    function test_SetVerifier() public {
        // Deploy a dummy verifier with minimal params
        uint256[2] memory alpha = [uint256(1), uint256(2)];
        uint256[4] memory beta = [uint256(1), uint256(2), uint256(3), uint256(4)];
        uint256[4] memory gamma = [uint256(1), uint256(2), uint256(3), uint256(4)];
        uint256[4] memory delta = [uint256(1), uint256(2), uint256(3), uint256(4)];

        uint256[] memory icX = new uint256[](2);
        uint256[] memory icY = new uint256[](2);
        icX[0] = 1; icY[0] = 2;
        icX[1] = 3; icY[1] = 4;

        Groth16Verifier verifier = new Groth16Verifier(alpha, beta, gamma, delta, icX, icY);

        vm.prank(owner);
        vault.setVerifier(address(verifier));

        assertEq(address(vault.verifier()), address(verifier));
    }

    function test_SetProofRequired() public {
        assertFalse(vault.proofRequired());

        vm.prank(owner);
        vault.setProofRequired(true);
        assertTrue(vault.proofRequired());

        vm.prank(owner);
        vault.setProofRequired(false);
        assertFalse(vault.proofRequired());
    }

    function test_SettleMatch_RevertWhenProofRequired() public {
        vm.prank(alice);
        vault.deposit(address(usdc), 10_000e6);
        vm.prank(bob);
        vault.deposit(address(hype), 500e18);

        // Enable proof requirement
        vm.prank(owner);
        vault.setProofRequired(true);

        // Regular settleMatch should revert when proof required
        bytes32 settlementId = keccak256("settlement_proof_required");
        vm.prank(coprocessor);
        vm.expectRevert(VantaVault.ProofRequiredButNotProvided.selector);
        vault.settleMatch(
            settlementId, alice, bob,
            address(usdc), address(hype),
            2_000e6, 100e18
        );
    }

    function test_SettleMatchWithProof_RevertWhenNoVerifier() public {
        vm.prank(alice);
        vault.deposit(address(usdc), 10_000e6);
        vm.prank(bob);
        vault.deposit(address(hype), 500e18);

        bytes32 settlementId = keccak256("settlement_no_verifier");
        uint256[2] memory proof_a = [uint256(0), uint256(0)];
        uint256[4] memory proof_b = [uint256(0), uint256(0), uint256(0), uint256(0)];
        uint256[2] memory proof_c = [uint256(0), uint256(0)];
        uint256[] memory publicInputs = new uint256[](1);

        vm.prank(coprocessor);
        vm.expectRevert(VantaVault.VerifierNotSet.selector);
        vault.settleMatchWithProof(
            settlementId, alice, bob,
            address(usdc), address(hype),
            2_000e6, 100e18,
            proof_a, proof_b, proof_c, publicInputs
        );
    }

    function test_SettleMatchWithProof_RevertUnauthorized() public {
        bytes32 settlementId = keccak256("settlement_unauth");
        uint256[2] memory proof_a;
        uint256[4] memory proof_b;
        uint256[2] memory proof_c;
        uint256[] memory publicInputs = new uint256[](0);

        vm.prank(alice);
        vm.expectRevert(VantaVault.UnauthorizedCoprocessor.selector);
        vault.settleMatchWithProof(
            settlementId, alice, bob,
            address(usdc), address(hype),
            2_000e6, 100e18,
            proof_a, proof_b, proof_c, publicInputs
        );
    }

    function test_SetVerifier_RevertOnNonOwner() public {
        vm.prank(alice);
        vm.expectRevert();
        vault.setVerifier(address(1));
    }

    function test_SetProofRequired_RevertOnNonOwner() public {
        vm.prank(alice);
        vm.expectRevert();
        vault.setProofRequired(true);
    }

    function test_Groth16Verifier_NumPublicInputs() public {
        uint256[2] memory alpha = [uint256(1), uint256(2)];
        uint256[4] memory beta = [uint256(1), uint256(2), uint256(3), uint256(4)];
        uint256[4] memory gamma = [uint256(1), uint256(2), uint256(3), uint256(4)];
        uint256[4] memory delta = [uint256(1), uint256(2), uint256(3), uint256(4)];

        // 5 IC points = 4 public inputs
        uint256[] memory icX = new uint256[](5);
        uint256[] memory icY = new uint256[](5);
        for (uint i = 0; i < 5; i++) {
            icX[i] = i + 1;
            icY[i] = i + 2;
        }

        Groth16Verifier verifier = new Groth16Verifier(alpha, beta, gamma, delta, icX, icY);
        assertEq(verifier.numPublicInputs(), 4);
    }

    // ============================================================
    // SETTLEMENT PRIVACY TESTS
    // ============================================================

    event BatchSettled(bytes32 indexed batchId, uint256 count, uint256 timestamp);

    function test_SettleMatch_EmitsBatchSettled() public {
        vm.prank(alice);
        vault.deposit(address(usdc), 10_000e6);
        vm.prank(bob);
        vault.deposit(address(hype), 500e18);

        bytes32 settlementId = keccak256("settlement_privacy_test");

        vm.prank(coprocessor);
        vm.recordLogs();
        vault.settleMatch(
            settlementId, alice, bob,
            address(usdc), address(hype),
            2_000e6, 100e18
        );

        // Verify BatchSettled was emitted with count=1
        Vm.Log[] memory logs = vm.getRecordedLogs();
        bool foundBatchSettled = false;
        for (uint i = 0; i < logs.length; i++) {
            if (logs[i].topics[0] == keccak256("BatchSettled(bytes32,uint256,uint256)")) {
                foundBatchSettled = true;
                (uint256 count, uint256 ts) = abi.decode(logs[i].data, (uint256, uint256));
                assertEq(count, 1);
                assertGt(ts, 0);
            }
        }
        assertTrue(foundBatchSettled, "BatchSettled event not found");
    }

    function test_BatchSettle_EmitsSingleBatchSettledEvent() public {
        vm.prank(alice);
        vault.deposit(address(usdc), 50_000e6);
        vm.prank(bob);
        vault.deposit(address(hype), 2_500e18);

        bytes32[] memory ids = new bytes32[](3);
        address[] memory usersA = new address[](3);
        address[] memory usersB = new address[](3);
        address[] memory tokensA = new address[](3);
        address[] memory tokensB = new address[](3);
        uint256[] memory amountsA = new uint256[](3);
        uint256[] memory amountsB = new uint256[](3);

        for (uint i = 0; i < 3; i++) {
            ids[i] = keccak256(abi.encodePacked("privacy_batch_", i));
            usersA[i] = alice;
            usersB[i] = bob;
            tokensA[i] = address(usdc);
            tokensB[i] = address(hype);
            amountsA[i] = 2_000e6;
            amountsB[i] = 100e18;
        }

        vm.prank(coprocessor);
        vm.recordLogs();
        vault.batchSettleMatches(ids, usersA, usersB, tokensA, tokensB, amountsA, amountsB);

        // Count BatchSettled events — should be exactly 1
        Vm.Log[] memory logs = vm.getRecordedLogs();
        uint batchSettledCount = 0;
        uint matchSettledCount = 0;
        bytes32 matchSettledTopic = keccak256("MatchSettled(bytes32,address,address,address,address,uint256,uint256)");
        bytes32 batchSettledTopic = keccak256("BatchSettled(bytes32,uint256,uint256)");

        for (uint i = 0; i < logs.length; i++) {
            if (logs[i].topics[0] == batchSettledTopic) {
                batchSettledCount++;
                (uint256 count, ) = abi.decode(logs[i].data, (uint256, uint256));
                assertEq(count, 3, "BatchSettled count should be 3");
            }
            if (logs[i].topics[0] == matchSettledTopic) {
                matchSettledCount++;
            }
        }

        assertEq(batchSettledCount, 1, "Should emit exactly 1 BatchSettled event");
        assertEq(matchSettledCount, 0, "Should NOT emit any MatchSettled events");
    }

    // ============================================================
    // DELTA SETTLEMENT TESTS (Level 1 Privacy)
    // ============================================================

    function test_ApplyBalanceDeltas_Basic() public {
        // Setup: Alice deposits USDC, Bob deposits HYPE
        vm.prank(alice);
        vault.deposit(address(usdc), 10_000e6);
        vm.prank(bob);
        vault.deposit(address(hype), 500e18);

        // Simulate: Alice buys 100 HYPE for 2000 USDC from Bob
        // Net deltas: Alice USDC -2000, Alice HYPE +100, Bob USDC +2000, Bob HYPE -100
        bytes32 batchId = keccak256("delta_batch_1");
        address[] memory users = new address[](4);
        address[] memory tokens = new address[](4);
        uint256[] memory amounts = new uint256[](4);
        bool[] memory isPos = new bool[](4);

        users[0] = alice; tokens[0] = address(usdc); amounts[0] = 2_000e6; isPos[0] = false;   // Alice -2000 USDC
        users[1] = alice; tokens[1] = address(hype); amounts[1] = 100e18;  isPos[1] = true;    // Alice +100 HYPE
        users[2] = bob;   tokens[2] = address(usdc); amounts[2] = 2_000e6; isPos[2] = true;    // Bob +2000 USDC
        users[3] = bob;   tokens[3] = address(hype); amounts[3] = 100e18;  isPos[3] = false;   // Bob -100 HYPE

        vm.prank(coprocessor);
        vault.applyBalanceDeltas(batchId, users, tokens, amounts, isPos);

        assertEq(vault.getBalance(alice, address(usdc)), 8_000e6);
        assertEq(vault.getBalance(alice, address(hype)), 100e18);
        assertEq(vault.getBalance(bob, address(usdc)), 2_000e6);
        assertEq(vault.getBalance(bob, address(hype)), 400e18);
    }

    function test_ApplyBalanceDeltas_RevertUnauthorized() public {
        bytes32 batchId = keccak256("unauth_batch");
        address[] memory users = new address[](1);
        address[] memory tokens = new address[](1);
        uint256[] memory amounts = new uint256[](1);
        bool[] memory isPos = new bool[](1);

        users[0] = alice; tokens[0] = address(usdc); amounts[0] = 100; isPos[0] = true;

        vm.prank(alice);
        vm.expectRevert(VantaVault.UnauthorizedCoprocessor.selector);
        vault.applyBalanceDeltas(batchId, users, tokens, amounts, isPos);
    }

    function test_ApplyBalanceDeltas_RevertDuplicateBatch() public {
        vm.prank(alice);
        vault.deposit(address(usdc), 10_000e6);

        bytes32 batchId = keccak256("dup_batch");
        address[] memory users = new address[](1);
        address[] memory tokens = new address[](1);
        uint256[] memory amounts = new uint256[](1);
        bool[] memory isPos = new bool[](1);

        users[0] = alice; tokens[0] = address(usdc); amounts[0] = 100e6; isPos[0] = true;

        vm.prank(coprocessor);
        vault.applyBalanceDeltas(batchId, users, tokens, amounts, isPos);

        vm.prank(coprocessor);
        vm.expectRevert(VantaVault.BatchAlreadyProcessed.selector);
        vault.applyBalanceDeltas(batchId, users, tokens, amounts, isPos);
    }

    function test_ApplyBalanceDeltas_ZeroDeltaSkip() public {
        vm.prank(alice);
        vault.deposit(address(usdc), 10_000e6);

        bytes32 batchId = keccak256("zero_batch");
        address[] memory users = new address[](3);
        address[] memory tokens = new address[](3);
        uint256[] memory amounts = new uint256[](3);
        bool[] memory isPos = new bool[](3);

        users[0] = alice; tokens[0] = address(usdc); amounts[0] = 0;      isPos[0] = true;   // Zero — skipped
        users[1] = alice; tokens[1] = address(usdc); amounts[1] = 1_000e6; isPos[1] = true;   // Real credit
        users[2] = alice; tokens[2] = address(usdc); amounts[2] = 0;      isPos[2] = false;  // Zero — skipped

        vm.prank(coprocessor);
        vault.applyBalanceDeltas(batchId, users, tokens, amounts, isPos);

        // Only the +1000 should have applied
        assertEq(vault.getBalance(alice, address(usdc)), 11_000e6);
    }

    function test_ApplyBalanceDeltas_InsufficientBalanceSkip() public {
        vm.prank(alice);
        vault.deposit(address(usdc), 1_000e6); // Only 1000

        bytes32 batchId = keccak256("insuf_batch");
        address[] memory users = new address[](2);
        address[] memory tokens = new address[](2);
        uint256[] memory amounts = new uint256[](2);
        bool[] memory isPos = new bool[](2);

        users[0] = alice; tokens[0] = address(usdc); amounts[0] = 5_000e6; isPos[0] = false;  // Debit 5000 — exceeds balance, skipped
        users[1] = alice; tokens[1] = address(hype); amounts[1] = 100e18;  isPos[1] = true;   // Credit — applied

        vm.prank(coprocessor);
        vault.applyBalanceDeltas(batchId, users, tokens, amounts, isPos);

        // USDC unchanged (debit skipped), HYPE credited
        assertEq(vault.getBalance(alice, address(usdc)), 1_000e6);
        assertEq(vault.getBalance(alice, address(hype)), 100e18);
    }

    function test_ApplyBalanceDeltas_MultiUserMultiToken() public {
        address charlie = address(5);
        address dave = address(6);
        MockToken weth = new MockToken("Wrapped ETH", "WETH");

        // Setup deposits
        vm.prank(alice); vault.deposit(address(usdc), 50_000e6);
        vm.prank(bob);   vault.deposit(address(hype), 1_000e18);
        weth.mint(charlie, 10e18);
        usdc.mint(dave, 20_000e6);
        vm.prank(charlie); weth.approve(address(vault), type(uint256).max);
        vm.prank(charlie); vault.deposit(address(weth), 5e18);
        vm.prank(dave);    usdc.approve(address(vault), type(uint256).max);
        vm.prank(dave);    vault.deposit(address(usdc), 20_000e6);

        // 4 users, 3 tokens — complex multi-trade batch
        bytes32 batchId = keccak256("multi_batch");
        address[] memory users = new address[](8);
        address[] memory tokens = new address[](8);
        uint256[] memory amounts = new uint256[](8);
        bool[] memory isPos = new bool[](8);

        // Alice: -10000 USDC, +200 HYPE
        users[0] = alice; tokens[0] = address(usdc); amounts[0] = 10_000e6; isPos[0] = false;
        users[1] = alice; tokens[1] = address(hype); amounts[1] = 200e18;   isPos[1] = true;
        // Bob: +5000 USDC, -200 HYPE
        users[2] = bob;   tokens[2] = address(usdc); amounts[2] = 5_000e6;  isPos[2] = true;
        users[3] = bob;   tokens[3] = address(hype); amounts[3] = 200e18;   isPos[3] = false;
        // Charlie: -2 WETH, +5000 USDC
        users[4] = charlie; tokens[4] = address(weth); amounts[4] = 2e18;     isPos[4] = false;
        users[5] = charlie; tokens[5] = address(usdc); amounts[5] = 5_000e6;  isPos[5] = true;
        // Dave: -5000 USDC, +2 WETH (Dave and Charlie traded WETH/USDC)
        users[6] = dave; tokens[6] = address(usdc); amounts[6] = 5_000e6;  isPos[6] = false;
        users[7] = dave; tokens[7] = address(weth); amounts[7] = 2e18;     isPos[7] = true;

        vm.prank(coprocessor);
        vault.applyBalanceDeltas(batchId, users, tokens, amounts, isPos);

        assertEq(vault.getBalance(alice, address(usdc)), 40_000e6);
        assertEq(vault.getBalance(alice, address(hype)), 200e18);
        assertEq(vault.getBalance(bob, address(usdc)), 5_000e6);
        assertEq(vault.getBalance(bob, address(hype)), 800e18);
        assertEq(vault.getBalance(charlie, address(weth)), 3e18);
        assertEq(vault.getBalance(charlie, address(usdc)), 5_000e6);
        assertEq(vault.getBalance(dave, address(usdc)), 15_000e6);
        assertEq(vault.getBalance(dave, address(weth)), 2e18);
    }

    function test_ApplyBalanceDeltas_EmitsBatchSettled() public {
        vm.prank(alice);
        vault.deposit(address(usdc), 10_000e6);

        bytes32 batchId = keccak256("emit_batch");
        address[] memory users = new address[](2);
        address[] memory tokens = new address[](2);
        uint256[] memory amounts = new uint256[](2);
        bool[] memory isPos = new bool[](2);

        users[0] = alice; tokens[0] = address(usdc); amounts[0] = 1_000e6; isPos[0] = false;
        users[1] = alice; tokens[1] = address(hype); amounts[1] = 50e18;   isPos[1] = true;

        vm.prank(coprocessor);
        vm.recordLogs();
        vault.applyBalanceDeltas(batchId, users, tokens, amounts, isPos);

        Vm.Log[] memory logs = vm.getRecordedLogs();
        bool found = false;
        for (uint i = 0; i < logs.length; i++) {
            if (logs[i].topics[0] == keccak256("BatchSettled(bytes32,uint256,uint256)")) {
                found = true;
                assertEq(logs[i].topics[1], batchId); // batchId is the first indexed param
                (uint256 count, uint256 ts) = abi.decode(logs[i].data, (uint256, uint256));
                assertEq(count, 2); // Both deltas applied
                assertGt(ts, 0);
            }
        }
        assertTrue(found, "BatchSettled event not emitted");
    }

    function test_ApplyBalanceDeltas_WithPadding() public {
        // Level 2 test: 64-entry batch with 4 real + 60 zero-padding entries
        vm.prank(alice);
        vault.deposit(address(usdc), 10_000e6);
        vm.prank(bob);
        vault.deposit(address(hype), 500e18);

        bytes32 batchId = keccak256("padded_batch");
        uint256 totalEntries = 64;
        address[] memory users = new address[](totalEntries);
        address[] memory tokens = new address[](totalEntries);
        uint256[] memory amounts = new uint256[](totalEntries);
        bool[] memory isPos = new bool[](totalEntries);

        // 4 real entries
        users[0] = alice; tokens[0] = address(usdc); amounts[0] = 2_000e6; isPos[0] = false;
        users[1] = alice; tokens[1] = address(hype); amounts[1] = 100e18;  isPos[1] = true;
        users[2] = bob;   tokens[2] = address(usdc); amounts[2] = 2_000e6; isPos[2] = true;
        users[3] = bob;   tokens[3] = address(hype); amounts[3] = 100e18;  isPos[3] = false;

        // 60 padding entries — zero amounts with random addresses
        for (uint i = 4; i < totalEntries; i++) {
            users[i] = address(uint160(uint256(keccak256(abi.encodePacked("pad_", i)))));
            tokens[i] = address(usdc);
            amounts[i] = 0;   // Zero = no-op
            isPos[i] = true;
        }

        vm.prank(coprocessor);
        vault.applyBalanceDeltas(batchId, users, tokens, amounts, isPos);

        // Only the 4 real deltas applied
        assertEq(vault.getBalance(alice, address(usdc)), 8_000e6);
        assertEq(vault.getBalance(alice, address(hype)), 100e18);
        assertEq(vault.getBalance(bob, address(usdc)), 2_000e6);
        assertEq(vault.getBalance(bob, address(hype)), 400e18);
    }

    function test_ApplyBalanceDeltas_ArrayLengthMismatch() public {
        bytes32 batchId = keccak256("mismatch_batch");
        address[] memory users = new address[](2);
        address[] memory tokens = new address[](1); // Wrong length
        uint256[] memory amounts = new uint256[](2);
        bool[] memory isPos = new bool[](2);

        users[0] = alice; users[1] = bob;
        tokens[0] = address(usdc);
        amounts[0] = 100; amounts[1] = 200;
        isPos[0] = true; isPos[1] = true;

        vm.prank(coprocessor);
        vm.expectRevert(VantaVault.ArrayLengthMismatch.selector);
        vault.applyBalanceDeltas(batchId, users, tokens, amounts, isPos);
    }

    // ============================================================
    // GROTH16 VERIFIER EDGE CASE TESTS
    // ============================================================

    function test_Groth16Verifier_InvalidICLength() public {
        uint256[2] memory alpha = [uint256(1), uint256(2)];
        uint256[4] memory beta = [uint256(1), uint256(2), uint256(3), uint256(4)];
        uint256[4] memory gamma = [uint256(1), uint256(2), uint256(3), uint256(4)];
        uint256[4] memory delta = [uint256(1), uint256(2), uint256(3), uint256(4)];

        // Only 1 IC point — should fail (need at least 2)
        uint256[] memory icX = new uint256[](1);
        uint256[] memory icY = new uint256[](1);
        icX[0] = 1; icY[0] = 2;

        vm.expectRevert(Groth16Verifier.InvalidICLength.selector);
        new Groth16Verifier(alpha, beta, gamma, delta, icX, icY);
    }
}
