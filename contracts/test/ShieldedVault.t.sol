// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

import "forge-std/Test.sol";
import "../src/ShieldedVault.sol";
import "@openzeppelin/contracts/token/ERC20/ERC20.sol";

/// @notice Mock ERC20 for ShieldedVault tests
contract ShieldedMockToken is ERC20 {
    constructor(string memory name, string memory symbol) ERC20(name, symbol) {}
    function mint(address to, uint256 amount) external {
        _mint(to, amount);
    }
}

contract ShieldedVaultTest is Test {
    ShieldedVault public vault;
    ShieldedMockToken public usdc;
    ShieldedMockToken public hype;

    address public owner = address(1);
    address public coprocessor = address(2);
    address public alice = address(3);
    address public bob = address(4);

    // Precomputed 8-leaf tree for verification tests
    // Leaf: keccak256(abi.encodePacked(user, token, balance))
    // We'll build a known tree and verify proofs against it

    function setUp() public {
        vm.startPrank(owner);
        vault = new ShieldedVault(coprocessor);
        vm.stopPrank();

        usdc = new ShieldedMockToken("USD Coin", "USDC");
        hype = new ShieldedMockToken("Hyperliquid", "HYPE");

        usdc.mint(alice, 100_000e6);
        usdc.mint(bob, 100_000e6);
        hype.mint(alice, 10_000e18);
        hype.mint(bob, 10_000e18);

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
    // DEPLOYMENT
    // ============================================================

    function test_Deploy() public view {
        // Verify initial empty root
        assertEq(vault.stateRoot(), vault.EMPTY_ROOT());
        assertEq(vault.coprocessorAuthority(), coprocessor);
        assertEq(vault.batchNonce(), 0);
    }

    function test_Deploy_RevertOnZeroCoprocessor() public {
        vm.prank(owner);
        vm.expectRevert(ShieldedVault.ZeroAddress.selector);
        new ShieldedVault(address(0));
    }

    // ============================================================
    // DEPOSITS
    // ============================================================

    function test_Deposit() public {
        vm.prank(alice);
        vault.deposit(address(usdc), 10_000e6);

        assertEq(vault.getPendingDeposit(alice, address(usdc)), 10_000e6);
        assertEq(usdc.balanceOf(alice), 90_000e6);
        assertEq(usdc.balanceOf(address(vault)), 10_000e6);
    }

    event DepositPending(address indexed user, address indexed token, uint256 amount);

    function test_Deposit_EmitsEvent() public {
        vm.prank(alice);
        vm.expectEmit(true, true, false, true);
        emit DepositPending(alice, address(usdc), 10_000e6);
        vault.deposit(address(usdc), 10_000e6);
    }

    function test_Deposit_AccumulatesPending() public {
        vm.startPrank(alice);
        vault.deposit(address(usdc), 5_000e6);
        vault.deposit(address(usdc), 3_000e6);
        vm.stopPrank();

        assertEq(vault.getPendingDeposit(alice, address(usdc)), 8_000e6);
    }

    // ============================================================
    // STATE ROOT UPDATE
    // ============================================================

    event StateRootUpdated(bytes32 indexed batchId, bytes32 newRoot, uint256 batchNonce);

    function test_UpdateStateRoot() public {
        bytes32 batchId = keccak256("batch_1");
        bytes32 newRoot = keccak256("new_tree_root");

        vm.prank(coprocessor);
        vault.updateStateRoot(batchId, newRoot);

        assertEq(vault.stateRoot(), newRoot);
        assertEq(vault.batchNonce(), 1);
        assertTrue(vault.processedBatches(batchId));
    }

    function test_UpdateStateRoot_EmitsEvent() public {
        bytes32 batchId = keccak256("batch_event");
        bytes32 newRoot = keccak256("root_event");

        vm.prank(coprocessor);
        vm.expectEmit(true, false, false, true);
        emit StateRootUpdated(batchId, newRoot, 1);
        vault.updateStateRoot(batchId, newRoot);
    }

    function test_UpdateStateRoot_RevertUnauthorized() public {
        bytes32 batchId = keccak256("unauth_batch");
        bytes32 newRoot = keccak256("unauth_root");

        vm.prank(alice);
        vm.expectRevert(ShieldedVault.UnauthorizedCoprocessor.selector);
        vault.updateStateRoot(batchId, newRoot);
    }

    function test_UpdateStateRoot_RevertDuplicate() public {
        bytes32 batchId = keccak256("dup_batch");
        bytes32 newRoot = keccak256("dup_root");

        vm.prank(coprocessor);
        vault.updateStateRoot(batchId, newRoot);

        vm.prank(coprocessor);
        vm.expectRevert(ShieldedVault.BatchAlreadyProcessed.selector);
        vault.updateStateRoot(batchId, newRoot);
    }

    // ============================================================
    // WITHDRAWAL WITH PROOF
    // ============================================================

    function test_WithdrawWithProof() public {
        // Setup: Alice deposits, coprocessor updates tree, Alice withdraws with proof
        vm.prank(alice);
        vault.deposit(address(usdc), 10_000e6);

        // Build a known tree and compute proof
        // Leaf 0: keccak256(alice, usdc, 10000e6)
        uint256 balance = 10_000e6;
        bytes32 leaf = keccak256(abi.encodePacked(alice, address(usdc), balance));

        // Build minimal tree: only leaf 0 is populated, rest are empty
        bytes32 emptyLeaf = keccak256(abi.encodePacked(bytes32(0)));
        bytes32[] memory proof = new bytes32[](20);

        // Compute empty subtree hashes for sibling path
        bytes32 emptyHash = emptyLeaf;
        for (uint256 i = 0; i < 20; i++) {
            proof[i] = emptyHash; // Sibling is empty at every level
            emptyHash = keccak256(abi.encodePacked(emptyHash, emptyHash));
        }

        // Compute expected root: leaf at index 0, all siblings are empty subtrees
        bytes32 computedRoot = leaf;
        emptyHash = emptyLeaf;
        for (uint256 i = 0; i < 20; i++) {
            computedRoot = keccak256(abi.encodePacked(computedRoot, emptyHash));
            emptyHash = keccak256(abi.encodePacked(emptyHash, emptyHash));
        }

        // Coprocessor sets the root
        bytes32 batchId = keccak256("deposit_batch");
        vm.prank(coprocessor);
        vault.updateStateRoot(batchId, computedRoot);

        // Alice withdraws 5000 of her 10000
        uint256 preBal = usdc.balanceOf(alice);
        vm.prank(alice);
        vault.withdrawWithProof(address(usdc), balance, 5_000e6, 0, proof);

        assertEq(usdc.balanceOf(alice), preBal + 5_000e6);
    }

    function test_WithdrawWithProof_InvalidProof() public {
        vm.prank(alice);
        vault.deposit(address(usdc), 10_000e6);

        // Set some root
        bytes32 batchId = keccak256("some_batch");
        bytes32 someRoot = keccak256("some_root");
        vm.prank(coprocessor);
        vault.updateStateRoot(batchId, someRoot);

        // Bad proof
        bytes32[] memory badProof = new bytes32[](20);
        for (uint256 i = 0; i < 20; i++) {
            badProof[i] = bytes32(uint256(i + 1));
        }

        vm.prank(alice);
        vm.expectRevert(ShieldedVault.InvalidProof.selector);
        vault.withdrawWithProof(address(usdc), 10_000e6, 5_000e6, 0, badProof);
    }

    function test_WithdrawWithProof_ExceedsBalance() public {
        bytes32[] memory proof = new bytes32[](20);

        vm.prank(alice);
        vm.expectRevert(ShieldedVault.WithdrawExceedsBalance.selector);
        vault.withdrawWithProof(address(usdc), 10_000e6, 20_000e6, 0, proof);
    }

    // ============================================================
    // SOVEREIGN WITHDRAWAL
    // ============================================================

    function test_SovereignWithdrawal_FullFlow() public {
        vm.prank(alice);
        vault.deposit(address(usdc), 10_000e6);

        // Build tree with Alice's balance
        uint256 balance = 10_000e6;
        bytes32 leaf = keccak256(abi.encodePacked(alice, address(usdc), balance));
        bytes32 emptyLeaf = keccak256(abi.encodePacked(bytes32(0)));
        bytes32[] memory proof = new bytes32[](20);

        bytes32 emptyHash = emptyLeaf;
        for (uint256 i = 0; i < 20; i++) {
            proof[i] = emptyHash;
            emptyHash = keccak256(abi.encodePacked(emptyHash, emptyHash));
        }

        bytes32 computedRoot = leaf;
        emptyHash = emptyLeaf;
        for (uint256 i = 0; i < 20; i++) {
            computedRoot = keccak256(abi.encodePacked(computedRoot, emptyHash));
            emptyHash = keccak256(abi.encodePacked(emptyHash, emptyHash));
        }

        vm.prank(coprocessor);
        vault.updateStateRoot(keccak256("sov_batch"), computedRoot);

        // Request sovereign withdrawal
        vm.prank(alice);
        vault.requestSovereignWithdrawal(address(usdc), balance, 0, proof);

        // Cannot execute immediately
        vm.prank(alice);
        vm.expectRevert(ShieldedVault.SovereignWithdrawalNotReady.selector);
        vault.executeSovereignWithdrawal(address(usdc));

        // Wait 24 hours
        vm.warp(block.timestamp + 25 hours);

        // Execute
        uint256 preBal = usdc.balanceOf(alice);
        vm.prank(alice);
        vault.executeSovereignWithdrawal(address(usdc));

        assertEq(usdc.balanceOf(alice), preBal + balance);
    }

    function test_SovereignWithdrawal_TooEarly() public {
        vm.prank(alice);
        vault.deposit(address(usdc), 10_000e6);

        uint256 balance = 10_000e6;
        bytes32 leaf = keccak256(abi.encodePacked(alice, address(usdc), balance));
        bytes32 emptyLeaf = keccak256(abi.encodePacked(bytes32(0)));
        bytes32[] memory proof = new bytes32[](20);

        bytes32 emptyHash = emptyLeaf;
        for (uint256 i = 0; i < 20; i++) {
            proof[i] = emptyHash;
            emptyHash = keccak256(abi.encodePacked(emptyHash, emptyHash));
        }

        bytes32 computedRoot = leaf;
        emptyHash = emptyLeaf;
        for (uint256 i = 0; i < 20; i++) {
            computedRoot = keccak256(abi.encodePacked(computedRoot, emptyHash));
            emptyHash = keccak256(abi.encodePacked(emptyHash, emptyHash));
        }

        vm.prank(coprocessor);
        vault.updateStateRoot(keccak256("sov_batch_2"), computedRoot);

        vm.prank(alice);
        vault.requestSovereignWithdrawal(address(usdc), balance, 0, proof);

        // Only 12 hours — too early
        vm.warp(block.timestamp + 12 hours);

        vm.prank(alice);
        vm.expectRevert(ShieldedVault.SovereignWithdrawalNotReady.selector);
        vault.executeSovereignWithdrawal(address(usdc));
    }

    // ============================================================
    // PAUSE
    // ============================================================

    function test_Pause() public {
        vm.prank(owner);
        vault.pause();

        vm.prank(alice);
        vm.expectRevert();
        vault.deposit(address(usdc), 10_000e6);

        vm.prank(coprocessor);
        vm.expectRevert();
        vault.updateStateRoot(keccak256("paused_batch"), keccak256("paused_root"));
    }

    // ============================================================
    // MERKLE VERIFICATION
    // ============================================================

    function test_MerkleVerification_KnownTree() public {
        // Build a known 8-leaf tree and verify one proof
        // This validates the _verifyProof implementation with a non-trivial tree

        // Create 8 leaves
        bytes32[8] memory leaves;
        leaves[0] = keccak256(abi.encodePacked(alice, address(usdc), uint256(1000)));
        leaves[1] = keccak256(abi.encodePacked(alice, address(hype), uint256(500)));
        leaves[2] = keccak256(abi.encodePacked(bob, address(usdc), uint256(2000)));
        leaves[3] = keccak256(abi.encodePacked(bob, address(hype), uint256(750)));
        // Leaves 4-7: empty
        bytes32 emptyLeaf = keccak256(abi.encodePacked(bytes32(0)));
        leaves[4] = emptyLeaf;
        leaves[5] = emptyLeaf;
        leaves[6] = emptyLeaf;
        leaves[7] = emptyLeaf;

        // Build tree bottom-up (depth 3 for 8 leaves, then pad to depth 20)
        bytes32[4] memory level1;
        level1[0] = keccak256(abi.encodePacked(leaves[0], leaves[1]));
        level1[1] = keccak256(abi.encodePacked(leaves[2], leaves[3]));
        level1[2] = keccak256(abi.encodePacked(leaves[4], leaves[5]));
        level1[3] = keccak256(abi.encodePacked(leaves[6], leaves[7]));

        bytes32[2] memory level2;
        level2[0] = keccak256(abi.encodePacked(level1[0], level1[1]));
        level2[1] = keccak256(abi.encodePacked(level1[2], level1[3]));

        bytes32 level3 = keccak256(abi.encodePacked(level2[0], level2[1]));

        // Now pad to depth 20 by hashing with empty subtree hashes
        // Empty subtree at depth 3 = emptyHash^3
        bytes32 emptyH = emptyLeaf;
        emptyH = keccak256(abi.encodePacked(emptyH, emptyH)); // depth 1
        emptyH = keccak256(abi.encodePacked(emptyH, emptyH)); // depth 2
        emptyH = keccak256(abi.encodePacked(emptyH, emptyH)); // depth 3

        bytes32 root = level3;
        bytes32 emptySubtree = emptyH;
        for (uint256 i = 3; i < 20; i++) {
            root = keccak256(abi.encodePacked(root, emptySubtree));
            emptySubtree = keccak256(abi.encodePacked(emptySubtree, emptySubtree));
        }

        // Set the root
        vm.prank(coprocessor);
        vault.updateStateRoot(keccak256("known_tree"), root);

        // Generate proof for leaf[2] (bob, usdc, 2000) at index 2
        // Path: index 2 = binary 010 (right at level 0, left at level 1, left at level 2)
        // Wait — index 2 in binary is 10, so:
        //   Level 0: index 2 is even → left child, sibling = leaves[3]
        //   Level 1: index 1 is odd → right child, sibling = level1[0]
        //   Level 2: index 0 is even → left child, sibling = level2[1]
        //   Levels 3-19: index 0 is even → left child, sibling = empty subtree at that depth
        bytes32[] memory proof = new bytes32[](20);
        proof[0] = leaves[3];      // Sibling of leaf[2] at level 0
        proof[1] = level1[0];      // Sibling of level1[1] at level 1
        proof[2] = level2[1];      // Sibling of level2[0] at level 2

        // Fill remaining with empty subtree hashes
        emptyH = emptyLeaf;
        emptyH = keccak256(abi.encodePacked(emptyH, emptyH)); // depth 1
        emptyH = keccak256(abi.encodePacked(emptyH, emptyH)); // depth 2
        emptyH = keccak256(abi.encodePacked(emptyH, emptyH)); // depth 3

        emptySubtree = emptyH;
        for (uint256 i = 3; i < 20; i++) {
            proof[i] = emptySubtree;
            emptySubtree = keccak256(abi.encodePacked(emptySubtree, emptySubtree));
        }

        // Alice deposits 2000 USDC for bob so the vault has funds
        usdc.mint(address(vault), 2000);

        // Verify: bob can withdraw with proof of leaf[2]
        vm.prank(bob);
        vault.withdrawWithProof(address(usdc), 2000, 1000, 2, proof);
        assertEq(usdc.balanceOf(bob) - 100_000e6, 1000);
    }
}
