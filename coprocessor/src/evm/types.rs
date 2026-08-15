//! EVM Types and Contract Bindings
//!
//! Defines the Solidity ABI bindings for interacting with VantaVault.

use alloy::sol;
use alloy::primitives::{Address, U256};

// Generate Rust bindings from the VantaVault ABI
sol! {
    /// VantaVault contract interface
    #[sol(rpc)]
    interface IVantaVault {
        // ============================================================
        // EVENTS
        // ============================================================

        event Deposited(address indexed user, address indexed token, uint256 amount);
        event Withdrawn(address indexed user, address indexed token, uint256 amount);
        event OrderCommitted(bytes32 indexed orderHash, address indexed user, uint256 nonce);
        event OrderCancelled(bytes32 indexed orderHash, address indexed user);
        event BatchSettled(bytes32 indexed batchId, uint256 count, uint256 timestamp);
        event SovereignWithdrawalRequested(address indexed user, address indexed token, uint256 amount);
        event SovereignWithdrawalExecuted(address indexed user, address indexed token, uint256 amount);
        event SovereignWithdrawalCancelled(address indexed user, address indexed token);
        event CoprocessorAuthorityUpdated(address indexed oldAuthority, address indexed newAuthority);

        // ============================================================
        // VIEW FUNCTIONS
        // ============================================================

        function balances(address user, address token) external view returns (uint256);
        function orderCommitments(bytes32 orderHash) external view returns (bool);
        function processedSettlements(bytes32 settlementId) external view returns (bool);
        function userNonces(address user) external view returns (uint256);
        function coprocessorAuthority() external view returns (address);
        function sovereignWithdrawalRequests(address user, address token) external view returns (uint256);
        function getBalance(address user, address token) external view returns (uint256);
        function isSettlementProcessed(bytes32 settlementId) external view returns (bool);
        function sovereignWithdrawalTimeRemaining(address user, address token) external view returns (uint256);

        // ============================================================
        // SETTLEMENT FUNCTIONS (Called by Coprocessor)
        // ============================================================

        function settleMatch(
            bytes32 settlementId,
            address userA,
            address userB,
            address tokenA,
            address tokenB,
            uint256 amountA,
            uint256 amountB
        ) external;

        function batchSettleMatches(
            bytes32[] calldata settlementIds,
            address[] calldata usersA,
            address[] calldata usersB,
            address[] calldata tokensA,
            address[] calldata tokensB,
            uint256[] calldata amountsA,
            uint256[] calldata amountsB
        ) external;

        function applyBalanceDeltas(
            bytes32 batchId,
            address[] calldata users,
            address[] calldata tokens,
            uint256[] calldata amounts,
            bool[] calldata isPositive
        ) external;

        function processedBatches(bytes32 batchId) external view returns (bool);
    }
}

// Generate Rust bindings for ShieldedVault (Level 3 Privacy)
sol! {
    /// ShieldedVault contract interface — Merkle balance tree settlement
    #[sol(rpc)]
    interface IShieldedVault {
        function stateRoot() external view returns (bytes32);
        function batchNonce() external view returns (uint256);
        function coprocessorAuthority() external view returns (address);
        function processedBatches(bytes32 batchId) external view returns (bool);
        function pendingDeposits(address user, address token) external view returns (uint256);

        function updateStateRoot(bytes32 batchId, bytes32 newRoot) external;

        event DepositPending(address indexed user, address indexed token, uint256 amount);
        event StateRootUpdated(bytes32 indexed batchId, bytes32 newRoot, uint256 batchNonce);
        event WithdrawalExecuted(address indexed user, address indexed token, uint256 amount);
    }
}

/// Settlement data for a single match
#[derive(Debug, Clone)]
pub struct SettlementData {
    /// Unique identifier for this settlement
    pub settlement_id: [u8; 32],
    /// First party address (buyer)
    pub user_a: Address,
    /// Second party address (seller)
    pub user_b: Address,
    /// Token that user A is selling
    pub token_a: Address,
    /// Token that user B is selling
    pub token_b: Address,
    /// Amount of token A being swapped
    pub amount_a: U256,
    /// Amount of token B being swapped
    pub amount_b: U256,
}

impl SettlementData {
    /// Create a new settlement from FHE match result
    pub fn new(
        settlement_id: [u8; 32],
        user_a: Address,
        user_b: Address,
        token_a: Address,
        token_b: Address,
        amount_a: u64,
        amount_b: u64,
    ) -> Self {
        Self {
            settlement_id,
            user_a,
            user_b,
            token_a,
            token_b,
            amount_a: U256::from(amount_a),
            amount_b: U256::from(amount_b),
        }
    }
}

/// A single net balance delta for one (user, token) pair
#[derive(Debug, Clone)]
pub struct BalanceDelta {
    pub user: Address,
    pub token: Address,
    /// Signed delta (positive = credit, negative = debit)
    pub delta: i128,
}

/// Batch of net deltas to submit via applyBalanceDeltas()
#[derive(Debug, Clone, Default)]
pub struct DeltaBatch {
    pub batch_id: [u8; 32],
    pub deltas: Vec<BalanceDelta>,
}

impl DeltaBatch {
    /// Convert to arrays for the Solidity call
    pub fn into_arrays(self) -> ([u8; 32], Vec<Address>, Vec<Address>, Vec<U256>, Vec<bool>) {
        let mut users = Vec::with_capacity(self.deltas.len());
        let mut tokens = Vec::with_capacity(self.deltas.len());
        let mut amounts = Vec::with_capacity(self.deltas.len());
        let mut is_positive = Vec::with_capacity(self.deltas.len());

        for d in self.deltas {
            users.push(d.user);
            tokens.push(d.token);
            amounts.push(U256::from(d.delta.unsigned_abs()));
            is_positive.push(d.delta >= 0);
        }

        (self.batch_id, users, tokens, amounts, is_positive)
    }
}

/// Batch of settlements to submit in one transaction
#[derive(Debug, Clone, Default)]
pub struct SettlementBatch {
    pub settlements: Vec<SettlementData>,
}

impl SettlementBatch {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn add(&mut self, settlement: SettlementData) {
        self.settlements.push(settlement);
    }

    pub fn len(&self) -> usize {
        self.settlements.len()
    }

    pub fn is_empty(&self) -> bool {
        self.settlements.is_empty()
    }

    /// Convert to arrays for the batch settle call
    pub fn into_arrays(
        self,
    ) -> (
        Vec<[u8; 32]>,
        Vec<Address>,
        Vec<Address>,
        Vec<Address>,
        Vec<Address>,
        Vec<U256>,
        Vec<U256>,
    ) {
        let mut ids = Vec::with_capacity(self.settlements.len());
        let mut users_a = Vec::with_capacity(self.settlements.len());
        let mut users_b = Vec::with_capacity(self.settlements.len());
        let mut tokens_a = Vec::with_capacity(self.settlements.len());
        let mut tokens_b = Vec::with_capacity(self.settlements.len());
        let mut amounts_a = Vec::with_capacity(self.settlements.len());
        let mut amounts_b = Vec::with_capacity(self.settlements.len());

        for s in self.settlements {
            ids.push(s.settlement_id);
            users_a.push(s.user_a);
            users_b.push(s.user_b);
            tokens_a.push(s.token_a);
            tokens_b.push(s.token_b);
            amounts_a.push(s.amount_a);
            amounts_b.push(s.amount_b);
        }

        (ids, users_a, users_b, tokens_a, tokens_b, amounts_a, amounts_b)
    }
}
