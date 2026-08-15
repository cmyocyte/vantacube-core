// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

import "forge-std/Test.sol";
import "../src/PerpVault.sol";
import "@openzeppelin/contracts/token/ERC20/ERC20.sol";

/// @notice Mock ERC20 token for testing
contract MockUSDC is ERC20 {
    constructor() ERC20("USD Coin", "USDC") {}

    function mint(address to, uint256 amount) external {
        _mint(to, amount);
    }
}

contract PerpVaultTest is Test {
    PerpVault public vault;
    MockUSDC public usdc;

    address public owner = address(1);
    address public coprocessor = address(2);
    address public alice = address(3);
    address public bob = address(4);
    address public liquidator = address(5);

    uint256 constant COLLATERAL = 10_000e6; // 10k USDC
    uint256 constant INSURANCE_SEED = 100_000e6; // 100k USDC
    uint256 constant LIQUIDATION_BPS = 250; // 2.5%

    bytes32 constant POS_1 = keccak256("position-1");
    bytes32 constant POS_2 = keccak256("position-2");
    bytes32 constant POS_3 = keccak256("position-3");

    function setUp() public {
        usdc = new MockUSDC();

        vm.prank(owner);
        vault = new PerpVault(address(usdc), coprocessor, LIQUIDATION_BPS);

        // Mint USDC to users
        usdc.mint(alice, 1_000_000e6);
        usdc.mint(bob, 1_000_000e6);

        // Approve vault
        vm.prank(alice);
        usdc.approve(address(vault), type(uint256).max);
        vm.prank(bob);
        usdc.approve(address(vault), type(uint256).max);

        // Seed insurance fund
        usdc.mint(owner, INSURANCE_SEED);
        vm.startPrank(owner);
        usdc.approve(address(vault), type(uint256).max);
        vault.depositInsuranceFund(INSURANCE_SEED);
        vm.stopPrank();
    }

    // ============================================================
    // LOCK COLLATERAL TESTS
    // ============================================================

    function test_LockCollateral() public {
        uint256 balBefore = usdc.balanceOf(alice);

        vm.prank(coprocessor);
        vault.lockCollateral(POS_1, alice, COLLATERAL);

        assertEq(vault.positionCollateral(POS_1), COLLATERAL);
        assertEq(vault.positionOwner(POS_1), alice);
        assertTrue(vault.positionActive(POS_1));
        assertEq(usdc.balanceOf(alice), balBefore - COLLATERAL);
    }

    function test_LockCollateral_RevertDuplicate() public {
        vm.prank(coprocessor);
        vault.lockCollateral(POS_1, alice, COLLATERAL);

        vm.prank(coprocessor);
        vm.expectRevert(PerpVault.PositionAlreadyExists.selector);
        vault.lockCollateral(POS_1, alice, COLLATERAL);
    }

    function test_LockCollateral_RevertUnauthorized() public {
        vm.prank(alice);
        vm.expectRevert(PerpVault.UnauthorizedCoprocessor.selector);
        vault.lockCollateral(POS_1, alice, COLLATERAL);
    }

    function test_LockCollateral_RevertZeroAmount() public {
        vm.prank(coprocessor);
        vm.expectRevert(PerpVault.ZeroAmount.selector);
        vault.lockCollateral(POS_1, alice, 0);
    }

    // ============================================================
    // SETTLE POSITION TESTS
    // ============================================================

    function test_SettleWithProfit() public {
        // Open position with 10k collateral
        vm.prank(coprocessor);
        vault.lockCollateral(POS_1, alice, COLLATERAL);

        uint256 pnl = 2_000e6; // $2k profit
        uint256 balBefore = usdc.balanceOf(alice);

        vm.prank(coprocessor);
        vault.settlePosition(POS_1, pnl, true);

        // Alice gets collateral + profit
        assertEq(usdc.balanceOf(alice), balBefore + COLLATERAL + pnl);
        assertFalse(vault.positionActive(POS_1));
        assertEq(vault.positionCollateral(POS_1), 0);
    }

    function test_SettleWithLoss() public {
        vm.prank(coprocessor);
        vault.lockCollateral(POS_1, alice, COLLATERAL);

        uint256 pnl = 3_000e6; // $3k loss
        uint256 balBefore = usdc.balanceOf(alice);
        uint256 insuranceBefore = vault.insuranceFund();

        vm.prank(coprocessor);
        vault.settlePosition(POS_1, pnl, false);

        // Alice gets collateral - loss
        assertEq(usdc.balanceOf(alice), balBefore + COLLATERAL - pnl);
        assertFalse(vault.positionActive(POS_1));
        // Insurance fund absorbs loss
        assertEq(vault.insuranceFund(), insuranceBefore + pnl);
    }

    function test_SettleWithTotalLoss() public {
        vm.prank(coprocessor);
        vault.lockCollateral(POS_1, alice, COLLATERAL);

        uint256 pnl = COLLATERAL + 1_000e6; // Loss exceeds collateral
        uint256 balBefore = usdc.balanceOf(alice);
        uint256 insuranceBefore = vault.insuranceFund();

        vm.prank(coprocessor);
        vault.settlePosition(POS_1, pnl, false);

        // Alice gets nothing (loss > collateral)
        assertEq(usdc.balanceOf(alice), balBefore);
        // Insurance absorbs only what's available (the collateral)
        assertEq(vault.insuranceFund(), insuranceBefore + COLLATERAL);
    }

    function test_Settle_RevertNotActive() public {
        vm.prank(coprocessor);
        vm.expectRevert(PerpVault.PositionNotActive.selector);
        vault.settlePosition(POS_1, 1000, true);
    }

    function test_Settle_RevertUnauthorized() public {
        vm.prank(coprocessor);
        vault.lockCollateral(POS_1, alice, COLLATERAL);

        vm.prank(alice);
        vm.expectRevert(PerpVault.UnauthorizedCoprocessor.selector);
        vault.settlePosition(POS_1, 1000, true);
    }

    // ============================================================
    // LIQUIDATION TESTS
    // ============================================================

    function test_Liquidate() public {
        // No BLP vault set — all remainder goes to insurance (backwards compatible)
        vm.prank(coprocessor);
        vault.lockCollateral(POS_1, alice, COLLATERAL);

        uint256 insuranceBefore = vault.insuranceFund();
        uint256 expectedKeeperFee = (COLLATERAL * LIQUIDATION_BPS) / 10000; // 2.5% = 250 USDC
        uint256 toInsurance = COLLATERAL - expectedKeeperFee; // no BLP fee

        vm.prank(coprocessor);
        vault.liquidatePosition(POS_1, liquidator);

        assertFalse(vault.positionActive(POS_1));
        assertEq(vault.positionCollateral(POS_1), 0);
        assertEq(usdc.balanceOf(liquidator), expectedKeeperFee);
        assertEq(vault.insuranceFund(), insuranceBefore + toInsurance);
    }

    function test_Liquidate_RevertNotActive() public {
        vm.prank(coprocessor);
        vm.expectRevert(PerpVault.PositionNotActive.selector);
        vault.liquidatePosition(POS_1, liquidator);
    }

    function test_Liquidate_RevertUnauthorized() public {
        vm.prank(coprocessor);
        vault.lockCollateral(POS_1, alice, COLLATERAL);

        vm.prank(alice);
        vm.expectRevert(PerpVault.UnauthorizedCoprocessor.selector);
        vault.liquidatePosition(POS_1, liquidator);
    }

    // ============================================================
    // FUNDING TESTS
    // ============================================================

    function test_FundingPayment() public {
        vm.prank(coprocessor);
        vault.lockCollateral(POS_1, alice, COLLATERAL);

        uint256 fundingAmount = 100e6; // $100
        uint256 insuranceBefore = vault.insuranceFund();

        vm.prank(coprocessor);
        vault.applyFunding(POS_1, fundingAmount, true); // debit

        assertEq(vault.positionCollateral(POS_1), COLLATERAL - fundingAmount);
        assertEq(vault.insuranceFund(), insuranceBefore + fundingAmount);
    }

    function test_FundingReceipt() public {
        vm.prank(coprocessor);
        vault.lockCollateral(POS_1, alice, COLLATERAL);

        uint256 fundingAmount = 100e6;
        uint256 insuranceBefore = vault.insuranceFund();

        vm.prank(coprocessor);
        vault.applyFunding(POS_1, fundingAmount, false); // credit

        assertEq(vault.positionCollateral(POS_1), COLLATERAL + fundingAmount);
        assertEq(vault.insuranceFund(), insuranceBefore - fundingAmount);
    }

    function test_Funding_RevertInsufficientCollateral() public {
        vm.prank(coprocessor);
        vault.lockCollateral(POS_1, alice, COLLATERAL);

        vm.prank(coprocessor);
        vm.expectRevert(PerpVault.InsufficientCollateral.selector);
        vault.applyFunding(POS_1, COLLATERAL + 1, true); // debit more than collateral
    }

    function test_FundingZeroNoOp() public {
        vm.prank(coprocessor);
        vault.lockCollateral(POS_1, alice, COLLATERAL);

        vm.prank(coprocessor);
        vault.applyFunding(POS_1, 0, true); // no-op

        assertEq(vault.positionCollateral(POS_1), COLLATERAL); // unchanged
    }

    // ============================================================
    // ADD COLLATERAL TESTS
    // ============================================================

    function test_AddCollateral() public {
        vm.prank(coprocessor);
        vault.lockCollateral(POS_1, alice, COLLATERAL);

        uint256 addAmount = 5_000e6;
        uint256 balBefore = usdc.balanceOf(alice);

        vm.prank(alice);
        vault.addCollateral(POS_1, addAmount);

        assertEq(vault.positionCollateral(POS_1), COLLATERAL + addAmount);
        assertEq(usdc.balanceOf(alice), balBefore - addAmount);
    }

    function test_AddCollateral_RevertNotOwner() public {
        vm.prank(coprocessor);
        vault.lockCollateral(POS_1, alice, COLLATERAL);

        vm.prank(bob);
        vm.expectRevert(PerpVault.UnauthorizedCoprocessor.selector);
        vault.addCollateral(POS_1, 1_000e6);
    }

    // ============================================================
    // ADMIN TESTS
    // ============================================================

    function test_SetCoprocessorAuthority() public {
        address newCop = address(99);

        vm.prank(owner);
        vault.setCoprocessorAuthority(newCop);

        assertEq(vault.coprocessorAuthority(), newCop);
    }

    function test_SetLiquidationIncentive() public {
        vm.prank(owner);
        vault.setLiquidationIncentive(500); // 5%

        assertEq(vault.liquidationIncentiveBps(), 500);
    }

    function test_PauseUnpause() public {
        vm.prank(owner);
        vault.pause();

        vm.prank(coprocessor);
        vm.expectRevert();
        vault.lockCollateral(POS_1, alice, COLLATERAL);

        vm.prank(owner);
        vault.unpause();

        vm.prank(coprocessor);
        vault.lockCollateral(POS_1, alice, COLLATERAL);
        assertTrue(vault.positionActive(POS_1));
    }

    // ============================================================
    // VIEW FUNCTIONS TESTS
    // ============================================================

    function test_ViewFunctions() public {
        vm.prank(coprocessor);
        vault.lockCollateral(POS_1, alice, COLLATERAL);

        assertEq(vault.getCollateral(POS_1), COLLATERAL);
        assertTrue(vault.isPositionActive(POS_1));
        assertEq(vault.getPositionOwner(POS_1), alice);
    }

    // ============================================================
    // INSURANCE FUND TESTS
    // ============================================================

    function test_DepositInsuranceFund() public {
        uint256 amount = 50_000e6;
        uint256 fundBefore = vault.insuranceFund();

        usdc.mint(bob, amount);
        vm.startPrank(bob);
        usdc.approve(address(vault), amount);
        vault.depositInsuranceFund(amount);
        vm.stopPrank();

        assertEq(vault.insuranceFund(), fundBefore + amount);
    }

    // ============================================================
    // FULL LIFECYCLE TEST
    // ============================================================

    function test_FullLifecycle() public {
        // 1. Open position
        vm.prank(coprocessor);
        vault.lockCollateral(POS_1, alice, COLLATERAL);
        assertTrue(vault.positionActive(POS_1));

        // 2. Add collateral
        vm.prank(alice);
        vault.addCollateral(POS_1, 2_000e6);
        assertEq(vault.positionCollateral(POS_1), COLLATERAL + 2_000e6);

        // 3. Apply funding (debit)
        vm.prank(coprocessor);
        vault.applyFunding(POS_1, 500e6, true);
        assertEq(vault.positionCollateral(POS_1), COLLATERAL + 2_000e6 - 500e6);

        // 4. Settle with profit
        uint256 pnl = 1_000e6;
        uint256 finalCollateral = vault.positionCollateral(POS_1);
        uint256 balBefore = usdc.balanceOf(alice);

        vm.prank(coprocessor);
        vault.settlePosition(POS_1, pnl, true);

        assertFalse(vault.positionActive(POS_1));
        assertEq(usdc.balanceOf(alice), balBefore + finalCollateral + pnl);
    }

    // ============================================================
    // MULTI-POSITION TEST
    // ============================================================

    // ============================================================
    // BLP VAULT LIQUIDATION FEE TESTS
    // ============================================================

    function test_LiquidateWithBlpVault() public {
        address blp = address(10);
        uint256 blpBps = 500; // 5%

        // Set BLP vault
        vm.prank(owner);
        vault.setBlpVault(blp, blpBps);

        assertEq(vault.blpVault(), blp);
        assertEq(vault.blpFeeBps(), blpBps);

        // Open position
        vm.prank(coprocessor);
        vault.lockCollateral(POS_1, alice, COLLATERAL);

        uint256 insuranceBefore = vault.insuranceFund();
        uint256 expectedKeeperFee = (COLLATERAL * LIQUIDATION_BPS) / 10000; // 2.5% = 250 USDC
        uint256 expectedBlpFee = (COLLATERAL * blpBps) / 10000; // 5% = 500 USDC
        uint256 toInsurance = COLLATERAL - expectedKeeperFee - expectedBlpFee;

        vm.prank(coprocessor);
        vault.liquidatePosition(POS_1, liquidator);

        // 3-way split
        assertEq(usdc.balanceOf(liquidator), expectedKeeperFee);
        assertEq(usdc.balanceOf(blp), expectedBlpFee);
        assertEq(vault.insuranceFund(), insuranceBefore + toInsurance);
        assertFalse(vault.positionActive(POS_1));
    }

    function test_LiquidateBlpVaultZeroAddress() public {
        // BLP fee set but vault is address(0) — fee should NOT be taken
        vm.prank(owner);
        vault.setBlpVault(address(0), 500);

        vm.prank(coprocessor);
        vault.lockCollateral(POS_1, alice, COLLATERAL);

        uint256 insuranceBefore = vault.insuranceFund();
        uint256 expectedKeeperFee = (COLLATERAL * LIQUIDATION_BPS) / 10000;
        uint256 toInsurance = COLLATERAL - expectedKeeperFee; // no BLP fee

        vm.prank(coprocessor);
        vault.liquidatePosition(POS_1, liquidator);

        assertEq(usdc.balanceOf(liquidator), expectedKeeperFee);
        assertEq(vault.insuranceFund(), insuranceBefore + toInsurance);
    }

    function test_SetBlpVault() public {
        address blp = address(10);

        vm.prank(owner);
        vault.setBlpVault(blp, 750);

        assertEq(vault.blpVault(), blp);
        assertEq(vault.blpFeeBps(), 750);
    }

    function test_SetBlpVault_RevertNotOwner() public {
        vm.prank(alice);
        vm.expectRevert();
        vault.setBlpVault(address(10), 500);
    }

    // ============================================================
    // MULTI-POSITION TEST
    // ============================================================

    function test_MultiplePositions() public {
        // Open 3 positions
        vm.startPrank(coprocessor);
        vault.lockCollateral(POS_1, alice, 5_000e6);
        vault.lockCollateral(POS_2, bob, 8_000e6);
        vault.lockCollateral(POS_3, alice, 3_000e6);
        vm.stopPrank();

        assertTrue(vault.positionActive(POS_1));
        assertTrue(vault.positionActive(POS_2));
        assertTrue(vault.positionActive(POS_3));

        // Liquidate position 2
        vm.prank(coprocessor);
        vault.liquidatePosition(POS_2, liquidator);
        assertFalse(vault.positionActive(POS_2));

        // Settle position 1 with loss
        vm.prank(coprocessor);
        vault.settlePosition(POS_1, 2_000e6, false);
        assertFalse(vault.positionActive(POS_1));

        // Position 3 still active
        assertTrue(vault.positionActive(POS_3));

        // Settle position 3 with profit
        vm.prank(coprocessor);
        vault.settlePosition(POS_3, 500e6, true);
        assertFalse(vault.positionActive(POS_3));
    }
}
