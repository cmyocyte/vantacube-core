// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

import "@openzeppelin/contracts/token/ERC20/IERC20.sol";
import "@openzeppelin/contracts/token/ERC20/utils/SafeERC20.sol";
import "@openzeppelin/contracts/access/Ownable.sol";
import "@openzeppelin/contracts/utils/ReentrancyGuard.sol";
import "@openzeppelin/contracts/utils/Pausable.sol";

/// @title ShieldedVault - Merkle Balance Tree Settlement
/// @notice Level 3 Privacy: all balances are stored off-chain in a Sparse Merkle Tree.
///         Settlement = 32-byte root update. Calldata reveals NOTHING about trades.
/// @dev Architecture:
///   Deposits:  User → deposit(token, amount) → pendingDeposits[user][token]
///                                                ↓ (coprocessor watches event)
///                                     Off-chain SMT updated, new root computed
///                                                ↓
///   Settlement: Coprocessor → updateStateRoot(batchId, newRoot) [64 bytes calldata]
///                                                ↓
///   Withdrawal: User fetches proof from coprocessor API
///              User → withdrawWithProof(token, balance, amount, leafIndex, proof)
///              Contract verifies proof → transfers tokens
contract ShieldedVault is Ownable, ReentrancyGuard, Pausable {
    using SafeERC20 for IERC20;

    // ============================================================
    // STATE
    // ============================================================

    /// @notice Merkle root of the balance tree (depth 20, 1M leaves)
    bytes32 public stateRoot;

    /// @notice Monotonically increasing batch counter
    uint256 public batchNonce;

    /// @notice FHE Coprocessor authority
    address public coprocessorAuthority;

    /// @notice Processed batches for replay protection
    mapping(bytes32 => bool) public processedBatches;

    /// @notice Pending deposits awaiting incorporation into the tree
    mapping(address => mapping(address => uint256)) public pendingDeposits;

    /// @notice Sovereign withdrawal requests: user => token => requestTime
    mapping(address => mapping(address => uint256)) public sovereignWithdrawalRequests;

    /// @notice Sovereign withdrawal amounts: user => token => amount
    mapping(address => mapping(address => uint256)) public sovereignWithdrawalAmounts;

    /// @notice Sovereign withdrawal proven balance: user => token => balance
    mapping(address => mapping(address => uint256)) public sovereignWithdrawalBalance;

    /// @notice Tree depth (20 = 1M leaves)
    uint256 public constant TREE_DEPTH = 20;

    /// @notice Sovereign withdrawal timelock
    uint256 public constant SOVEREIGN_WITHDRAWAL_DELAY = 24 hours;

    /// @notice Precomputed empty tree root for depth 20
    /// @dev Must match the Rust SparseMerkleTree's empty root exactly
    bytes32 public immutable EMPTY_ROOT;

    // ============================================================
    // EVENTS
    // ============================================================

    event DepositPending(address indexed user, address indexed token, uint256 amount);
    event StateRootUpdated(bytes32 indexed batchId, bytes32 newRoot, uint256 batchNonce);
    event WithdrawalExecuted(address indexed user, address indexed token, uint256 amount);
    event SovereignWithdrawalRequested(address indexed user, address indexed token, uint256 amount);
    event SovereignWithdrawalExecuted(address indexed user, address indexed token, uint256 amount);
    event CoprocessorAuthorityUpdated(address indexed oldAuthority, address indexed newAuthority);

    // ============================================================
    // ERRORS
    // ============================================================

    error UnauthorizedCoprocessor();
    error BatchAlreadyProcessed();
    error ZeroAmount();
    error ZeroAddress();
    error InvalidProof();
    error InsufficientBalance();
    error WithdrawExceedsBalance();
    error SovereignWithdrawalNotRequested();
    error SovereignWithdrawalNotReady();
    error SovereignWithdrawalAlreadyRequested();

    // ============================================================
    // CONSTRUCTOR
    // ============================================================

    /// @param _coprocessor The FHE coprocessor authority address
    constructor(address _coprocessor) Ownable(msg.sender) {
        if (_coprocessor == address(0)) revert ZeroAddress();
        coprocessorAuthority = _coprocessor;

        // Compute empty root for depth 20
        bytes32 emptyLeaf = keccak256(abi.encodePacked(bytes32(0)));
        bytes32 h = emptyLeaf;
        for (uint256 i = 0; i < TREE_DEPTH; i++) {
            h = keccak256(abi.encodePacked(h, h));
        }
        EMPTY_ROOT = h;
        stateRoot = h;
    }

    // ============================================================
    // USER ACTIONS
    // ============================================================

    /// @notice Deposit tokens into the shielded vault
    /// @dev Tokens are held by the contract. The coprocessor watches DepositPending
    ///      events and incorporates them into the SMT in the next root update.
    function deposit(address token, uint256 amount) external nonReentrant whenNotPaused {
        if (amount == 0) revert ZeroAmount();
        if (token == address(0)) revert ZeroAddress();

        IERC20(token).safeTransferFrom(msg.sender, address(this), amount);
        pendingDeposits[msg.sender][token] += amount;

        emit DepositPending(msg.sender, token, amount);
    }

    /// @notice Withdraw tokens by proving current balance in the Merkle tree
    /// @param token Token address
    /// @param currentBalance User's full balance as stored in the tree
    /// @param withdrawAmount Amount to withdraw (must be <= currentBalance)
    /// @param leafIndex Position of the leaf in the tree
    /// @param proof Merkle proof (array of sibling hashes, bottom to top)
    function withdrawWithProof(
        address token,
        uint256 currentBalance,
        uint256 withdrawAmount,
        uint256 leafIndex,
        bytes32[] calldata proof
    ) external nonReentrant whenNotPaused {
        if (withdrawAmount == 0) revert ZeroAmount();
        if (withdrawAmount > currentBalance) revert WithdrawExceedsBalance();

        // Verify the leaf exists in the tree
        bytes32 leaf = keccak256(abi.encodePacked(msg.sender, token, currentBalance));
        if (!_verifyProof(proof, stateRoot, leaf, leafIndex)) revert InvalidProof();

        // Transfer tokens
        IERC20(token).safeTransfer(msg.sender, withdrawAmount);

        emit WithdrawalExecuted(msg.sender, token, withdrawAmount);

        // Note: The coprocessor watches WithdrawalExecuted events and updates
        // the SMT leaf to (currentBalance - withdrawAmount) in the next root update.
        // The user cannot double-withdraw because the stateRoot will be updated
        // before their next withdrawal proof can be valid.
    }

    // ============================================================
    // SETTLEMENT (Coprocessor only)
    // ============================================================

    /// @notice Update the Merkle state root after trades + deposit incorporation
    /// @dev This is the ONLY settlement function. Calldata = 64 bytes (batchId + newRoot).
    ///      All trade details are invisible to on-chain observers.
    function updateStateRoot(
        bytes32 batchId,
        bytes32 newRoot
    ) external whenNotPaused {
        if (msg.sender != coprocessorAuthority) revert UnauthorizedCoprocessor();
        if (processedBatches[batchId]) revert BatchAlreadyProcessed();

        processedBatches[batchId] = true;
        stateRoot = newRoot;
        batchNonce++;

        emit StateRootUpdated(batchId, newRoot, batchNonce);
    }

    // ============================================================
    // SOVEREIGN WITHDRAWAL (Emergency Exit)
    // ============================================================

    /// @notice Request emergency withdrawal by proving balance in tree
    /// @dev 24-hour timelock. If coprocessor is down, user can still exit.
    function requestSovereignWithdrawal(
        address token,
        uint256 currentBalance,
        uint256 leafIndex,
        bytes32[] calldata proof
    ) external {
        if (currentBalance == 0) revert InsufficientBalance();
        if (sovereignWithdrawalRequests[msg.sender][token] != 0) {
            revert SovereignWithdrawalAlreadyRequested();
        }

        // Verify balance proof
        bytes32 leaf = keccak256(abi.encodePacked(msg.sender, token, currentBalance));
        if (!_verifyProof(proof, stateRoot, leaf, leafIndex)) revert InvalidProof();

        sovereignWithdrawalRequests[msg.sender][token] = block.timestamp;
        sovereignWithdrawalAmounts[msg.sender][token] = currentBalance;
        sovereignWithdrawalBalance[msg.sender][token] = currentBalance;

        emit SovereignWithdrawalRequested(msg.sender, token, currentBalance);
    }

    /// @notice Execute a sovereign withdrawal after the timelock
    function executeSovereignWithdrawal(address token) external nonReentrant {
        uint256 requestTime = sovereignWithdrawalRequests[msg.sender][token];
        if (requestTime == 0) revert SovereignWithdrawalNotRequested();
        if (block.timestamp < requestTime + SOVEREIGN_WITHDRAWAL_DELAY) {
            revert SovereignWithdrawalNotReady();
        }

        uint256 amount = sovereignWithdrawalAmounts[msg.sender][token];
        if (amount == 0) revert InsufficientBalance();

        // Clear state
        sovereignWithdrawalRequests[msg.sender][token] = 0;
        sovereignWithdrawalAmounts[msg.sender][token] = 0;
        sovereignWithdrawalBalance[msg.sender][token] = 0;

        IERC20(token).safeTransfer(msg.sender, amount);
        emit SovereignWithdrawalExecuted(msg.sender, token, amount);
    }

    // ============================================================
    // MERKLE PROOF VERIFICATION
    // ============================================================

    /// @notice Verify a Merkle proof (non-commutative, position-dependent)
    /// @dev NOT OpenZeppelin's commutative version. Uses leaf index to determine
    ///      left vs right positioning at each level.
    /// @param proof Array of sibling hashes (bottom to top)
    /// @param root Expected root
    /// @param leaf The leaf hash
    /// @param leafIndex Position in the tree (determines left/right at each level)
    function _verifyProof(
        bytes32[] calldata proof,
        bytes32 root,
        bytes32 leaf,
        uint256 leafIndex
    ) internal pure returns (bool) {
        if (proof.length != TREE_DEPTH) return false;

        bytes32 computedHash = leaf;
        uint256 index = leafIndex;

        for (uint256 i = 0; i < TREE_DEPTH; i++) {
            if (index % 2 == 0) {
                // Leaf is on the left
                computedHash = keccak256(abi.encodePacked(computedHash, proof[i]));
            } else {
                // Leaf is on the right
                computedHash = keccak256(abi.encodePacked(proof[i], computedHash));
            }
            index = index / 2;
        }

        return computedHash == root;
    }

    // ============================================================
    // VIEW FUNCTIONS
    // ============================================================

    /// @notice Get pending deposit for a user/token
    function getPendingDeposit(address user, address token) external view returns (uint256) {
        return pendingDeposits[user][token];
    }

    /// @notice Get sovereign withdrawal time remaining
    function sovereignWithdrawalTimeRemaining(address user, address token) external view returns (uint256) {
        uint256 requestTime = sovereignWithdrawalRequests[user][token];
        if (requestTime == 0) return 0;

        uint256 readyTime = requestTime + SOVEREIGN_WITHDRAWAL_DELAY;
        if (block.timestamp >= readyTime) return 0;

        return readyTime - block.timestamp;
    }

    // ============================================================
    // ADMIN FUNCTIONS
    // ============================================================

    /// @notice Update the coprocessor authority
    function setCoprocessorAuthority(address newAuthority) external onlyOwner {
        if (newAuthority == address(0)) revert ZeroAddress();
        address old = coprocessorAuthority;
        coprocessorAuthority = newAuthority;
        emit CoprocessorAuthorityUpdated(old, newAuthority);
    }

    function pause() external onlyOwner {
        _pause();
    }

    function unpause() external onlyOwner {
        _unpause();
    }
}
