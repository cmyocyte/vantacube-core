//! PerpVault Contract ABI Binding
//!
//! Alloy `sol!` binding for the PerpVault contract, mirroring the IVantaVault
//! binding in `types.rs`.

use alloy::sol;

sol! {
    /// PerpVault contract interface for perpetual futures collateral management
    #[sol(rpc)]
    interface IPerpVault {
        // ============================================================
        // VIEW FUNCTIONS
        // ============================================================

        function getCollateral(bytes32 positionId) external view returns (uint256);
        function isPositionActive(bytes32 positionId) external view returns (bool);
        function getPositionOwner(bytes32 positionId) external view returns (address);
        function insuranceFund() external view returns (uint256);

        // ============================================================
        // WRITE FUNCTIONS (Called by Coprocessor)
        // ============================================================

        function lockCollateral(bytes32 positionId, address owner, uint256 amount) external;
        function settlePosition(bytes32 positionId, uint256 pnlAmount, bool isProfit) external;
        function liquidatePosition(bytes32 positionId, address liquidator) external;
        function applyFunding(bytes32 positionId, uint256 amount, bool isPayment) external;
        function addCollateral(bytes32 positionId) external payable;

        // ============================================================
        // EVENTS
        // ============================================================

        event CollateralLocked(bytes32 indexed positionId, address indexed owner, uint256 amount);
        event PositionSettled(bytes32 indexed positionId, address indexed owner, uint256 pnlAmount, bool isProfit, uint256 returnedCollateral);
        event PositionLiquidated(bytes32 indexed positionId, address indexed owner, address indexed liquidator, uint256 collateral, uint256 incentive);
        event FundingApplied(bytes32 indexed positionId, uint256 amount, bool isPayment);
    }
}
