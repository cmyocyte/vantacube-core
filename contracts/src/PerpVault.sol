// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

import {IERC20} from "@openzeppelin/contracts/token/ERC20/IERC20.sol";
import {SafeERC20} from "@openzeppelin/contracts/token/ERC20/utils/SafeERC20.sol";
import {Ownable} from "@openzeppelin/contracts/access/Ownable.sol";
import {ReentrancyGuard} from "@openzeppelin/contracts/utils/ReentrancyGuard.sol";
import {Pausable} from "@openzeppelin/contracts/utils/Pausable.sol";

/**
 * @title PerpVault
 * @notice Manages collateral for encrypted perpetual futures positions.
 *
 * Unlike VantaVault (bilateral atomic swaps), PerpVault handles unilateral PnL:
 * - Positions are opened by locking collateral
 * - Settlement returns collateral ± PnL
 * - Liquidation force-closes underwater positions with incentive
 * - Funding rates transfer between longs and shorts
 *
 * All position data stays encrypted in the FHE coprocessor.
 * Only the coprocessor authority can settle/liquidate.
 */
contract PerpVault is Ownable, ReentrancyGuard, Pausable {
    using SafeERC20 for IERC20;

    // ============================================================
    // State
    // ============================================================

    /// @notice Collateral token (e.g., USDC)
    IERC20 public immutable collateralToken;

    /// @notice FHE coprocessor authority address
    address public coprocessorAuthority;

    /// @notice Locked collateral per position (positionId => amount)
    mapping(bytes32 => uint256) public positionCollateral;

    /// @notice Position owner (positionId => owner address)
    mapping(bytes32 => address) public positionOwner;

    /// @notice Whether a position is currently active
    mapping(bytes32 => bool) public positionActive;

    /// @notice Insurance fund for socialized losses
    uint256 public insuranceFund;

    /// @notice Liquidation incentive in basis points (e.g., 250 = 2.5%)
    uint256 public liquidationIncentiveBps;

    /// @notice BLP vault address — receives a cut of liquidation proceeds
    address public blpVault;

    /// @notice BLP vault fee in basis points (e.g., 500 = 5%)
    uint256 public blpFeeBps;

    // ============================================================
    // Events
    // ============================================================

    event CollateralLocked(bytes32 indexed positionId, address indexed owner, uint256 amount);
    event PositionSettled(bytes32 indexed positionId, address indexed owner, uint256 pnlAmount, bool isProfit, uint256 returnedCollateral);
    event PositionLiquidated(bytes32 indexed positionId, address indexed owner, address indexed liquidator, uint256 collateral, uint256 keeperFee, uint256 blpFee);
    event FundingApplied(bytes32 indexed positionId, uint256 amount, bool isPayment);
    event BlpVaultUpdated(address indexed oldVault, address indexed newVault, uint256 oldBps, uint256 newBps);
    event CollateralAdded(bytes32 indexed positionId, address indexed owner, uint256 amount);
    event CollateralWithdrawn(bytes32 indexed positionId, address indexed owner, uint256 amount);
    event CoprocessorAuthorityUpdated(address indexed oldAuthority, address indexed newAuthority);
    event LiquidationIncentiveUpdated(uint256 oldBps, uint256 newBps);
    event InsuranceFundDeposited(address indexed depositor, uint256 amount);

    // ============================================================
    // Errors
    // ============================================================

    error UnauthorizedCoprocessor();
    error PositionAlreadyExists();
    error PositionNotFound();
    error PositionNotActive();
    error InsufficientCollateral();
    error ZeroAmount();
    error ZeroAddress();
    error InsufficientInsuranceFund();

    // ============================================================
    // Constructor
    // ============================================================

    /**
     * @param _collateralToken Address of the collateral token (e.g., USDC)
     * @param _coprocessor Address of the FHE coprocessor authority
     * @param _liquidationIncentiveBps Liquidation incentive in basis points
     */
    constructor(
        address _collateralToken,
        address _coprocessor,
        uint256 _liquidationIncentiveBps
    ) Ownable(msg.sender) {
        if (_collateralToken == address(0)) revert ZeroAddress();
        if (_coprocessor == address(0)) revert ZeroAddress();
        collateralToken = IERC20(_collateralToken);
        coprocessorAuthority = _coprocessor;
        liquidationIncentiveBps = _liquidationIncentiveBps;
    }

    // ============================================================
    // Modifiers
    // ============================================================

    modifier onlyCoprocessor() {
        if (msg.sender != coprocessorAuthority) revert UnauthorizedCoprocessor();
        _;
    }

    // ============================================================
    // Position Lifecycle (coprocessor only)
    // ============================================================

    /**
     * @notice Lock collateral when opening a new position.
     * @dev Transfers collateral from the position owner into the vault.
     *      The owner must have approved this contract to spend the collateral token.
     * @param positionId Unique position identifier
     * @param owner Position owner address
     * @param amount Collateral amount to lock
     */
    function lockCollateral(
        bytes32 positionId,
        address owner,
        uint256 amount
    ) external onlyCoprocessor nonReentrant whenNotPaused {
        if (amount == 0) revert ZeroAmount();
        if (owner == address(0)) revert ZeroAddress();
        if (positionActive[positionId]) revert PositionAlreadyExists();

        positionCollateral[positionId] = amount;
        positionOwner[positionId] = owner;
        positionActive[positionId] = true;

        collateralToken.safeTransferFrom(owner, address(this), amount);

        emit CollateralLocked(positionId, owner, amount);
    }

    /**
     * @notice Settle a position: return collateral ± PnL.
     * @param positionId Position to settle
     * @param pnlAmount Absolute PnL value
     * @param isProfit True if trader profited, false if lost
     */
    function settlePosition(
        bytes32 positionId,
        uint256 pnlAmount,
        bool isProfit
    ) external onlyCoprocessor nonReentrant whenNotPaused {
        if (!positionActive[positionId]) revert PositionNotActive();

        address owner = positionOwner[positionId];
        uint256 collateral = positionCollateral[positionId];

        // Deactivate position
        positionActive[positionId] = false;

        uint256 returnAmount;
        if (isProfit) {
            // Profit: return collateral + PnL
            // PnL comes from insurance fund or counterparty funding
            returnAmount = collateral + pnlAmount;
            if (pnlAmount > 0 && insuranceFund >= pnlAmount) {
                insuranceFund -= pnlAmount;
            }
        } else {
            // Loss: return collateral - PnL (min 0)
            if (pnlAmount >= collateral) {
                returnAmount = 0;
                // Remaining loss absorbed by insurance fund is the excess
                insuranceFund += collateral;
            } else {
                returnAmount = collateral - pnlAmount;
                // Loss goes to insurance fund
                insuranceFund += pnlAmount;
            }
        }

        // Clear position data
        positionCollateral[positionId] = 0;

        if (returnAmount > 0) {
            collateralToken.safeTransfer(owner, returnAmount);
        }

        emit PositionSettled(positionId, owner, pnlAmount, isProfit, returnAmount);
    }

    /**
     * @notice Liquidate an underwater position.
     * @dev Collateral is distributed: incentive to liquidator, remainder to insurance fund.
     * @param positionId Position to liquidate
     * @param liquidator Address receiving the liquidation incentive
     */
    function liquidatePosition(
        bytes32 positionId,
        address liquidator
    ) external onlyCoprocessor nonReentrant whenNotPaused {
        if (!positionActive[positionId]) revert PositionNotActive();
        if (liquidator == address(0)) revert ZeroAddress();

        address owner = positionOwner[positionId];
        uint256 collateral = positionCollateral[positionId];

        // Deactivate position
        positionActive[positionId] = false;
        positionCollateral[positionId] = 0;

        // 3-way split: keeper fee → BLP vault → insurance fund
        uint256 keeperFee = (collateral * liquidationIncentiveBps) / 10000;
        uint256 blpFee = (blpVault != address(0) && blpFeeBps > 0)
            ? (collateral * blpFeeBps) / 10000
            : 0;
        uint256 toInsurance = collateral - keeperFee - blpFee;

        // Insurance fund absorbs remainder
        insuranceFund += toInsurance;

        // Pay liquidator (keeper)
        if (keeperFee > 0) {
            collateralToken.safeTransfer(liquidator, keeperFee);
        }

        // Pay BLP vault
        if (blpFee > 0) {
            collateralToken.safeTransfer(blpVault, blpFee);
        }

        emit PositionLiquidated(positionId, owner, liquidator, collateral, keeperFee, blpFee);
    }

    /**
     * @notice Apply funding rate payment to a position.
     * @dev isPayment=true means position pays (debit), false means receives (credit).
     * @param positionId Position to apply funding to
     * @param amount Funding payment amount
     * @param isPayment True = debit from collateral, false = credit to collateral
     */
    function applyFunding(
        bytes32 positionId,
        uint256 amount,
        bool isPayment
    ) external onlyCoprocessor whenNotPaused {
        if (!positionActive[positionId]) revert PositionNotActive();
        if (amount == 0) return; // No-op for zero funding

        if (isPayment) {
            // Debit: reduce collateral (funding payment)
            if (positionCollateral[positionId] < amount) revert InsufficientCollateral();
            positionCollateral[positionId] -= amount;
            insuranceFund += amount;
        } else {
            // Credit: increase collateral (funding receipt)
            if (insuranceFund < amount) revert InsufficientInsuranceFund();
            insuranceFund -= amount;
            positionCollateral[positionId] += amount;
        }

        emit FundingApplied(positionId, amount, isPayment);
    }

    // ============================================================
    // User Functions
    // ============================================================

    /**
     * @notice Add collateral to an active position (user-initiated).
     * @param positionId Position to add collateral to
     * @param amount Additional collateral amount
     */
    function addCollateral(
        bytes32 positionId,
        uint256 amount
    ) external nonReentrant whenNotPaused {
        if (amount == 0) revert ZeroAmount();
        if (!positionActive[positionId]) revert PositionNotActive();
        if (positionOwner[positionId] != msg.sender) revert UnauthorizedCoprocessor();

        positionCollateral[positionId] += amount;
        collateralToken.safeTransferFrom(msg.sender, address(this), amount);

        emit CollateralAdded(positionId, msg.sender, amount);
    }

    // ============================================================
    // View Functions
    // ============================================================

    /**
     * @notice Get position collateral amount.
     */
    function getCollateral(bytes32 positionId) external view returns (uint256) {
        return positionCollateral[positionId];
    }

    /**
     * @notice Check if a position is active.
     */
    function isPositionActive(bytes32 positionId) external view returns (bool) {
        return positionActive[positionId];
    }

    /**
     * @notice Get position owner.
     */
    function getPositionOwner(bytes32 positionId) external view returns (address) {
        return positionOwner[positionId];
    }

    // ============================================================
    // Admin Functions
    // ============================================================

    /**
     * @notice Update the coprocessor authority address.
     */
    function setCoprocessorAuthority(address newAuthority) external onlyOwner {
        if (newAuthority == address(0)) revert ZeroAddress();
        address old = coprocessorAuthority;
        coprocessorAuthority = newAuthority;
        emit CoprocessorAuthorityUpdated(old, newAuthority);
    }

    /**
     * @notice Update liquidation incentive.
     */
    function setLiquidationIncentive(uint256 newBps) external onlyOwner {
        uint256 old = liquidationIncentiveBps;
        liquidationIncentiveBps = newBps;
        emit LiquidationIncentiveUpdated(old, newBps);
    }

    /**
     * @notice Set BLP vault address and fee.
     * @param _blpVault Address of the BLP vault (receives liquidation fee)
     * @param _blpFeeBps BLP fee in basis points
     */
    function setBlpVault(address _blpVault, uint256 _blpFeeBps) external onlyOwner {
        address oldVault = blpVault;
        uint256 oldBps = blpFeeBps;
        blpVault = _blpVault;
        blpFeeBps = _blpFeeBps;
        emit BlpVaultUpdated(oldVault, _blpVault, oldBps, _blpFeeBps);
    }

    /**
     * @notice Deposit into insurance fund (anyone can contribute).
     */
    function depositInsuranceFund(uint256 amount) external nonReentrant {
        if (amount == 0) revert ZeroAmount();
        insuranceFund += amount;
        collateralToken.safeTransferFrom(msg.sender, address(this), amount);
        emit InsuranceFundDeposited(msg.sender, amount);
    }

    /**
     * @notice Pause the contract.
     */
    function pause() external onlyOwner {
        _pause();
    }

    /**
     * @notice Unpause the contract.
     */
    function unpause() external onlyOwner {
        _unpause();
    }
}
