// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

import "forge-std/Script.sol";
import "../src/VantaVault.sol";
import "../src/PerpVault.sol";
import "../src/ShieldedVault.sol";
import "../test/MockERC20.sol";

/// @title DeployVantaVault
/// @notice Deployment script for VantaVault on Hyperliquid EVM
/// @dev Usage:
///   Testnet:
///     PRIVATE_KEY=0x... COPROCESSOR_ADDRESS=0x... \
///       forge script script/Deploy.s.sol --rpc-url hyperliquid_testnet --broadcast
///   Mainnet:
///     PRIVATE_KEY=0x... COPROCESSOR_ADDRESS=0x... \
///       forge script script/Deploy.s.sol --rpc-url hyperliquid_mainnet --broadcast
///   Local (Anvil):
///     PRIVATE_KEY=0xac0974... forge script script/Deploy.s.sol --rpc-url http://127.0.0.1:8545 --broadcast
contract DeployVantaVault is Script {
    function run() external {
        uint256 deployerPrivateKey = vm.envUint("PRIVATE_KEY");
        // Use COPROCESSOR_ADDRESS env var, or default to Anvil account[0] for local dev
        address coprocessorAuthority = vm.envOr(
            "COPROCESSOR_ADDRESS",
            address(0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266)
        );

        require(coprocessorAuthority != address(0), "COPROCESSOR_ADDRESS cannot be zero");

        console.log("Deploying VantaVault...");
        console.log("Chain ID:", block.chainid);
        console.log("Coprocessor authority:", coprocessorAuthority);

        vm.startBroadcast(deployerPrivateKey);

        VantaVault vault = new VantaVault(coprocessorAuthority);

        // Level 3 Privacy: ShieldedVault (Merkle balance tree)
        ShieldedVault shieldedVault = new ShieldedVault(coprocessorAuthority);

        // Deploy PerpVault (Frontier 6: Encrypted Perpetuals)
        // Uses MockUSDC as collateral token on local/testnet, real USDC on mainnet
        // Liquidation incentive: 250 bps (2.5%)

        // On Anvil (31337) or HyperEVM testnet (998): deploy mock tokens and mint to test users
        if (block.chainid == 31337 || block.chainid == 998) {
            MockERC20 mockHYPE = new MockERC20("Mock HYPE", "HYPE");
            MockERC20 mockUSDC = new MockERC20("Mock USDC", "USDC");

            address deployer = vm.addr(deployerPrivateKey);

            if (block.chainid == 31337) {
                // Anvil accounts[1] and [2] as test users
                address user1 = 0x70997970C51812dc3A010C7d01b50e0d17dc79C8;
                address user2 = 0x3C44CdDdB6a900fa2b585dd299e03d12FA4293BC;

                uint256 hypeAmount = 10000 ether;
                uint256 usdcAmount = 10000000 * 1e18;

                // Mint tokens
                mockHYPE.mint(user1, hypeAmount);
                mockUSDC.mint(user2, usdcAmount);
                // Also mint the reverse for bidirectional trading
                mockUSDC.mint(user1, usdcAmount);
                mockHYPE.mint(user2, hypeAmount);

                console.log("Minted to user1:", user1);
                console.log("Minted to user2:", user2);
            } else {
                // Testnet: mint to deployer so they can distribute
                uint256 hypeAmount = 1000000 ether;
                uint256 usdcAmount = 1000000000 * 1e18; // 1B USDC
                mockHYPE.mint(deployer, hypeAmount);
                mockUSDC.mint(deployer, usdcAmount);
                console.log("Minted to deployer:", deployer);
            }

            // Deploy PerpVault with MockUSDC as collateral
            PerpVault perpVault = new PerpVault(address(mockUSDC), coprocessorAuthority, 250);

            console.log("");
            console.log("=== Mock Tokens ===");
            console.log("MockHYPE address:", address(mockHYPE));
            console.log("MockUSDC address:", address(mockUSDC));
            console.log("PerpVault address:", address(perpVault));
        }

        vm.stopBroadcast();

        // Post-deployment verification
        console.log("");
        console.log("=== Deployment Complete ===");
        console.log("VantaVault address:", address(vault));
        console.log("ShieldedVault address:", address(shieldedVault));
        console.log("Owner:", vault.owner());
        console.log("Coprocessor:", vault.coprocessorAuthority());
        console.log("Paused:", vault.paused());
        console.log("");
        console.log("Next steps:");
        console.log("  1. Set VANTA_VAULT_ADDRESS in server/.env");
        console.log("  2. Set OPERATOR_PRIVATE_KEY to the coprocessor authority key");
        console.log("  3. Fund the operator with HYPE for gas");
    }
}
