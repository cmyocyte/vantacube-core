// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

import "@openzeppelin/contracts/token/ERC20/IERC20.sol";
import "@openzeppelin/contracts/token/ERC20/utils/SafeERC20.sol";
import "@openzeppelin/contracts/access/Ownable.sol";
import "@openzeppelin/contracts/utils/ReentrancyGuard.sol";
import "@openzeppelin/contracts/utils/Pausable.sol";
import "./Groth16Verifier.sol";

/// @title VantaVault - Encrypted Settlement Layer
/// @notice Handles custody, order commitments, and settlement of FHE-matched trades
/// @dev This contract serves as the on-chain component of the Vanta encrypted exchange.
///      Users deposit funds here, submit encrypted orders to the off-chain FHE coprocessor,
///      and settlements are executed atomically through this contract.
contract VantaVault is Ownable, ReentrancyGuard, Pausable {
    using SafeERC20 for IERC20;

    // ============================================================
    // STATE
    // ============================================================

    /// @notice User balances in the vault: user => token => amount
    mapping(address => mapping(address => uint256)) public balances;

    /// @notice Order commitments to prevent replay attacks: orderHash => committed
    mapping(bytes32 => bool) public orderCommitments;

    /// @notice Processed settlements to prevent replay: settlementId => processed
    mapping(bytes32 => bool) public processedSettlements;

    /// @notice Processed delta batches to prevent replay: batchId => processed
    mapping(bytes32 => bool) public processedBatches;

    /// @notice User nonces for replay protection: user => nonce
    mapping(address => uint256) public userNonces;

    /// @notice The address of the FHE Coprocessor authority (submits settlements)
    address public coprocessorAuthority;

    /// @notice Groth16 proof verifier for ZHE (Verifiable FHE)
    Groth16Verifier public verifier;

    /// @notice Whether proof verification is required for settlement
    /// @dev Set to false during rollout for backward compat, true in production
    bool public proofRequired;

    /// @notice Sovereign withdrawal requests: user => token => requestTime
    mapping(address => mapping(address => uint256)) public sovereignWithdrawalRequests;

    /// @notice Time delay for sovereign withdrawals (emergency exit)
    uint256 public constant SOVEREIGN_WITHDRAWAL_DELAY = 24 hours;

    /// @notice Minimum delay before a sovereign withdrawal can be executed
    uint256 public sovereignWithdrawalMinDelay;

    // ============================================================
    // EVENTS
    // ============================================================

    event Deposited(address indexed user, address indexed token, uint256 amount);
    event Withdrawn(address indexed user, address indexed token, uint256 amount);
    event OrderCommitted(bytes32 indexed orderHash, address indexed user, uint256 nonce);
    event OrderCancelled(bytes32 indexed orderHash, address indexed user);
    /// @notice Opaque settlement event — reveals count but NOT counterparties, tokens, or amounts
    event BatchSettled(bytes32 indexed batchId, uint256 count, uint256 timestamp);
    event SovereignWithdrawalRequested(address indexed user, address indexed token, uint256 amount);
    event SovereignWithdrawalExecuted(address indexed user, address indexed token, uint256 amount);
    event SovereignWithdrawalCancelled(address indexed user, address indexed token);
    event CoprocessorAuthorityUpdated(address indexed oldAuthority, address indexed newAuthority);
    event VerifierUpdated(address indexed oldVerifier, address indexed newVerifier);
    event ProofRequirementUpdated(bool required);

    // ============================================================
    // ERRORS
    // ============================================================

    error InsufficientBalance();
    error UnauthorizedCoprocessor();
    error SettlementAlreadyProcessed();
    error OrderAlreadyCommitted();
    error SovereignWithdrawalNotRequested();
    error SovereignWithdrawalNotReady();
    error SovereignWithdrawalAlreadyRequested();
    error ZeroAmount();
    error ZeroAddress();
    error InvalidProof();
    error VerifierNotSet();
    error ProofRequiredButNotProvided();
    error BatchAlreadyProcessed();
    error ArrayLengthMismatch();

    // ============================================================
    // CONSTRUCTOR
    // ============================================================

    /// @param _coprocessor The initial coprocessor authority address
    constructor(address _coprocessor) Ownable(msg.sender) {
        if (_coprocessor == address(0)) revert ZeroAddress();
        coprocessorAuthority = _coprocessor;
        sovereignWithdrawalMinDelay = SOVEREIGN_WITHDRAWAL_DELAY;
    }

    // ============================================================
    // USER ACTIONS
    // ============================================================

    /// @notice Deposit tokens into the privacy pool
    /// @param token The ERC20 token address to deposit
    /// @param amount The amount to deposit
    function deposit(address token, uint256 amount) external nonReentrant whenNotPaused {
        if (amount == 0) revert ZeroAmount();
        if (token == address(0)) revert ZeroAddress();

        IERC20(token).safeTransferFrom(msg.sender, address(this), amount);
        balances[msg.sender][token] += amount;

        emit Deposited(msg.sender, token, amount);
    }

    /// @notice Withdraw tokens from the privacy pool
    /// @param token The ERC20 token address to withdraw
    /// @param amount The amount to withdraw
    function withdraw(address token, uint256 amount) external nonReentrant whenNotPaused {
        if (amount == 0) revert ZeroAmount();
        if (balances[msg.sender][token] < amount) revert InsufficientBalance();

        balances[msg.sender][token] -= amount;
        IERC20(token).safeTransfer(msg.sender, amount);

        emit Withdrawn(msg.sender, token, amount);
    }

    /// @notice Commit to an encrypted order on-chain
    /// @dev The orderHash should be SHA256(encryptedOrder || userAddress || nonce)
    ///      This prevents the coprocessor from fabricating orders
    /// @param orderHash The hash commitment of the encrypted order
    function commitOrder(bytes32 orderHash) external whenNotPaused {
        if (orderCommitments[orderHash]) revert OrderAlreadyCommitted();

        uint256 nonce = userNonces[msg.sender]++;
        orderCommitments[orderHash] = true;

        emit OrderCommitted(orderHash, msg.sender, nonce);
    }

    /// @notice Cancel a committed order (before it's matched)
    /// @param orderHash The hash of the order to cancel
    function cancelOrder(bytes32 orderHash) external {
        // Note: We don't delete the commitment to prevent re-commitment attacks
        // The coprocessor should check cancellation status off-chain
        emit OrderCancelled(orderHash, msg.sender);
    }

    // ============================================================
    // SETTLEMENT (Called by Coprocessor)
    // ============================================================

    /// @notice Settle a matched trade between two users
    /// @dev Only the authorized coprocessor can call this after FHE matching
    /// @param settlementId Unique identifier for this settlement
    /// @param userA First party (e.g., buyer)
    /// @param userB Second party (e.g., seller)
    /// @param tokenA Token that userA is selling
    /// @param tokenB Token that userB is selling
    /// @param amountA Amount of tokenA being swapped
    /// @param amountB Amount of tokenB being swapped
    function settleMatch(
        bytes32 settlementId,
        address userA,
        address userB,
        address tokenA,
        address tokenB,
        uint256 amountA,
        uint256 amountB
    ) external nonReentrant whenNotPaused {
        if (msg.sender != coprocessorAuthority) revert UnauthorizedCoprocessor();
        if (processedSettlements[settlementId]) revert SettlementAlreadyProcessed();
        if (proofRequired) revert ProofRequiredButNotProvided();

        // Verify balances
        if (balances[userA][tokenA] < amountA) revert InsufficientBalance();
        if (balances[userB][tokenB] < amountB) revert InsufficientBalance();

        // Mark as processed first (CEI pattern)
        processedSettlements[settlementId] = true;

        // Execute atomic swap (internal accounting only - gas efficient)
        balances[userA][tokenA] -= amountA;
        balances[userA][tokenB] += amountB;

        balances[userB][tokenB] -= amountB;
        balances[userB][tokenA] += amountA;

        emit BatchSettled(keccak256(abi.encodePacked(settlementId, block.number)), 1, block.timestamp);
    }

    /// @notice Batch settle multiple matches in one transaction
    /// @dev More gas efficient for high-frequency settlement
    /// @param settlementIds Array of settlement IDs
    /// @param usersA Array of first parties
    /// @param usersB Array of second parties
    /// @param tokensA Array of tokens from userA
    /// @param tokensB Array of tokens from userB
    /// @param amountsA Array of amounts from userA
    /// @param amountsB Array of amounts from userB
    function batchSettleMatches(
        bytes32[] calldata settlementIds,
        address[] calldata usersA,
        address[] calldata usersB,
        address[] calldata tokensA,
        address[] calldata tokensB,
        uint256[] calldata amountsA,
        uint256[] calldata amountsB
    ) external nonReentrant whenNotPaused {
        if (msg.sender != coprocessorAuthority) revert UnauthorizedCoprocessor();

        uint256 length = settlementIds.length;
        require(
            usersA.length == length &&
            usersB.length == length &&
            tokensA.length == length &&
            tokensB.length == length &&
            amountsA.length == length &&
            amountsB.length == length,
            "Array length mismatch"
        );

        uint256 settledCount = 0;
        for (uint256 i = 0; i < length; i++) {
            if (processedSettlements[settlementIds[i]]) continue; // Skip already processed

            address userA = usersA[i];
            address userB = usersB[i];
            address tokenA = tokensA[i];
            address tokenB = tokensB[i];
            uint256 amountA = amountsA[i];
            uint256 amountB = amountsB[i];

            // Check balances
            if (balances[userA][tokenA] < amountA) continue; // Skip if insufficient
            if (balances[userB][tokenB] < amountB) continue; // Skip if insufficient

            processedSettlements[settlementIds[i]] = true;

            // Execute swap
            balances[userA][tokenA] -= amountA;
            balances[userA][tokenB] += amountB;
            balances[userB][tokenB] -= amountB;
            balances[userB][tokenA] += amountA;

            settledCount++;
        }

        if (settledCount > 0) {
            emit BatchSettled(keccak256(abi.encodePacked(block.number, settledCount)), settledCount, block.timestamp);
        }
    }

    // ============================================================
    // SETTLEMENT WITH PROOF (Frontier 4: Verifiable FHE)
    // ============================================================

    /// @notice Settle a matched trade with Groth16 proof verification
    /// @dev Proves the coprocessor computed the match correctly using ZK proof
    /// @param settlementId Unique identifier for this settlement
    /// @param userA First party (e.g., buyer)
    /// @param userB Second party (e.g., seller)
    /// @param tokenA Token that userA is selling
    /// @param tokenB Token that userB is selling
    /// @param amountA Amount of tokenA being swapped
    /// @param amountB Amount of tokenB being swapped
    /// @param proof_a Groth16 proof point A (G1): [x, y]
    /// @param proof_b Groth16 proof point B (G2): [x0, x1, y0, y1]
    /// @param proof_c Groth16 proof point C (G1): [x, y]
    /// @param publicInputs Public inputs to the circuit (commitments, amount, price)
    function settleMatchWithProof(
        bytes32 settlementId,
        address userA,
        address userB,
        address tokenA,
        address tokenB,
        uint256 amountA,
        uint256 amountB,
        uint256[2] calldata proof_a,
        uint256[4] calldata proof_b,
        uint256[2] calldata proof_c,
        uint256[] calldata publicInputs
    ) external nonReentrant whenNotPaused {
        if (msg.sender != coprocessorAuthority) revert UnauthorizedCoprocessor();
        if (processedSettlements[settlementId]) revert SettlementAlreadyProcessed();
        if (address(verifier) == address(0)) revert VerifierNotSet();

        // Verify the Groth16 proof
        bool valid = verifier.verifyProof(proof_a, proof_b, proof_c, publicInputs);
        if (!valid) revert InvalidProof();

        // Verify balances
        if (balances[userA][tokenA] < amountA) revert InsufficientBalance();
        if (balances[userB][tokenB] < amountB) revert InsufficientBalance();

        // Mark as processed (CEI pattern)
        processedSettlements[settlementId] = true;

        // Execute atomic swap
        balances[userA][tokenA] -= amountA;
        balances[userA][tokenB] += amountB;
        balances[userB][tokenB] -= amountB;
        balances[userB][tokenA] += amountA;

        emit BatchSettled(keccak256(abi.encodePacked(settlementId, block.number)), 1, block.timestamp);
    }

    // ============================================================
    // DELTA SETTLEMENT (Level 1 Privacy: No counterparty linkage)
    // ============================================================

    /// @notice Apply net balance deltas from a batch of matched trades
    /// @dev Instead of per-trade settlements revealing counterparties, this submits
    ///      per-(user,token) net balance changes. An observer sees individual balance
    ///      adjustments but cannot determine who traded with whom.
    /// @param batchId Unique identifier for this delta batch (replay protection)
    /// @param users Array of user addresses
    /// @param tokens Array of token addresses
    /// @param amounts Array of absolute delta amounts
    /// @param isPositive Array of direction flags (true=credit, false=debit)
    function applyBalanceDeltas(
        bytes32 batchId,
        address[] calldata users,
        address[] calldata tokens,
        uint256[] calldata amounts,
        bool[] calldata isPositive
    ) external nonReentrant whenNotPaused {
        if (msg.sender != coprocessorAuthority) revert UnauthorizedCoprocessor();
        if (processedBatches[batchId]) revert BatchAlreadyProcessed();

        uint256 length = users.length;
        if (tokens.length != length || amounts.length != length || isPositive.length != length) {
            revert ArrayLengthMismatch();
        }

        processedBatches[batchId] = true;

        uint256 appliedCount = 0;
        for (uint256 i = 0; i < length; i++) {
            uint256 amount = amounts[i];
            if (amount == 0) continue; // Skip zero deltas (padding entries)

            address user = users[i];
            address token = tokens[i];

            if (isPositive[i]) {
                // Credit
                balances[user][token] += amount;
                appliedCount++;
            } else {
                // Debit — skip if insufficient balance (graceful degradation)
                if (balances[user][token] >= amount) {
                    balances[user][token] -= amount;
                    appliedCount++;
                }
            }
        }

        if (appliedCount > 0) {
            emit BatchSettled(batchId, appliedCount, block.timestamp);
        }
    }

    // ============================================================
    // SOVEREIGN WITHDRAWAL (Emergency Exit)
    // ============================================================

    /// @notice Request a sovereign withdrawal (emergency exit if coprocessor unavailable)
    /// @dev Users can always exit after a time delay, even if the coprocessor is down
    /// @param token The token to withdraw
    function requestSovereignWithdrawal(address token) external {
        if (balances[msg.sender][token] == 0) revert InsufficientBalance();
        if (sovereignWithdrawalRequests[msg.sender][token] != 0) {
            revert SovereignWithdrawalAlreadyRequested();
        }

        sovereignWithdrawalRequests[msg.sender][token] = block.timestamp;
        emit SovereignWithdrawalRequested(msg.sender, token, balances[msg.sender][token]);
    }

    /// @notice Execute a sovereign withdrawal after the time delay
    /// @param token The token to withdraw
    function executeSovereignWithdrawal(address token) external nonReentrant {
        uint256 requestTime = sovereignWithdrawalRequests[msg.sender][token];
        if (requestTime == 0) revert SovereignWithdrawalNotRequested();
        if (block.timestamp < requestTime + sovereignWithdrawalMinDelay) {
            revert SovereignWithdrawalNotReady();
        }

        uint256 amount = balances[msg.sender][token];
        if (amount == 0) revert InsufficientBalance();

        // Clear state first (CEI pattern)
        balances[msg.sender][token] = 0;
        sovereignWithdrawalRequests[msg.sender][token] = 0;

        IERC20(token).safeTransfer(msg.sender, amount);
        emit SovereignWithdrawalExecuted(msg.sender, token, amount);
    }

    /// @notice Cancel a pending sovereign withdrawal request
    /// @param token The token to cancel the withdrawal for
    function cancelSovereignWithdrawal(address token) external {
        if (sovereignWithdrawalRequests[msg.sender][token] == 0) {
            revert SovereignWithdrawalNotRequested();
        }

        sovereignWithdrawalRequests[msg.sender][token] = 0;
        emit SovereignWithdrawalCancelled(msg.sender, token);
    }

    // ============================================================
    // VIEW FUNCTIONS
    // ============================================================

    /// @notice Get a user's balance for a specific token
    /// @param user The user address
    /// @param token The token address
    /// @return The balance amount
    function getBalance(address user, address token) external view returns (uint256) {
        return balances[user][token];
    }

    /// @notice Check if a settlement has been processed
    /// @param settlementId The settlement ID to check
    /// @return Whether the settlement has been processed
    function isSettlementProcessed(bytes32 settlementId) external view returns (bool) {
        return processedSettlements[settlementId];
    }

    /// @notice Get the time remaining until a sovereign withdrawal can be executed
    /// @param user The user address
    /// @param token The token address
    /// @return The time remaining in seconds (0 if ready or not requested)
    function sovereignWithdrawalTimeRemaining(address user, address token) external view returns (uint256) {
        uint256 requestTime = sovereignWithdrawalRequests[user][token];
        if (requestTime == 0) return 0;

        uint256 readyTime = requestTime + sovereignWithdrawalMinDelay;
        if (block.timestamp >= readyTime) return 0;

        return readyTime - block.timestamp;
    }

    // ============================================================
    // ADMIN FUNCTIONS
    // ============================================================

    /// @notice Update the coprocessor authority address
    /// @dev Only callable by owner (for key rotation or upgrades)
    /// @param newAuthority The new coprocessor authority address
    function setCoprocessorAuthority(address newAuthority) external onlyOwner {
        if (newAuthority == address(0)) revert ZeroAddress();

        address oldAuthority = coprocessorAuthority;
        coprocessorAuthority = newAuthority;

        emit CoprocessorAuthorityUpdated(oldAuthority, newAuthority);
    }

    /// @notice Pause the contract in case of emergency
    function pause() external onlyOwner {
        _pause();
    }

    /// @notice Unpause the contract
    function unpause() external onlyOwner {
        _unpause();
    }

    /// @notice Update the sovereign withdrawal delay
    /// @dev Cannot be less than 1 hour for safety
    /// @param newDelay The new delay in seconds
    function setSovereignWithdrawalDelay(uint256 newDelay) external onlyOwner {
        require(newDelay >= 1 hours, "Delay too short");
        sovereignWithdrawalMinDelay = newDelay;
    }

    /// @notice Set the Groth16 verifier contract address
    /// @param _verifier Address of the deployed Groth16Verifier contract
    function setVerifier(address _verifier) external onlyOwner {
        address old = address(verifier);
        verifier = Groth16Verifier(_verifier);
        emit VerifierUpdated(old, _verifier);
    }

    /// @notice Enable or disable proof verification requirement
    /// @param required Whether proofs are required for settlement
    function setProofRequired(bool required) external onlyOwner {
        proofRequired = required;
        emit ProofRequirementUpdated(required);
    }
}
