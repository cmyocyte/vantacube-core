/**
 * Contract Deployment Helper
 * 
 * Deploy VantaVault and test tokens to local Anvil node.
 */

import {
  createWalletClient,
  createPublicClient,
  http,
  parseAbi,
  type Address,
  type Hash,
} from 'viem';
import { foundry } from 'viem/chains';
import { privateKeyToAccount } from 'viem/accounts';
import { DEPLOYER, COPROCESSOR } from './anvil.js';

// VantaVault ABI (minimal for deployment)
const VANTA_VAULT_ABI = parseAbi([
  'constructor()',
  'function setCoprocessorAuthority(address authority)',
  'function coprocessorAuthority() view returns (address)',
  'function owner() view returns (address)',
]);

// MockERC20 ABI for test tokens
const MOCK_ERC20_ABI = parseAbi([
  'constructor(string name, string symbol, uint8 decimals)',
  'function mint(address to, uint256 amount)',
  'function balanceOf(address account) view returns (uint256)',
  'function approve(address spender, uint256 amount) returns (bool)',
  'function transfer(address to, uint256 amount) returns (bool)',
  'function decimals() view returns (uint8)',
]);

// Simple MockERC20 bytecode (compiled from a minimal ERC20)
// This is a placeholder - in real tests, use forge to compile
const MOCK_ERC20_BYTECODE = '0x60806040' as const; // Placeholder

export interface DeployedContracts {
  vantaVault: Address;
  mockUSDC: Address;
  mockHYPE: Address;
}

export interface DeploymentConfig {
  rpcUrl?: string;
  deployerPrivateKey?: `0x${string}`;
}

/**
 * Deploy VantaVault contract
 */
export async function deployVantaVault(
  config: DeploymentConfig = {}
): Promise<{ address: Address; txHash: Hash }> {
  const rpcUrl = config.rpcUrl || 'http://127.0.0.1:8545';
  const privateKey = config.deployerPrivateKey || DEPLOYER.privateKey;

  const account = privateKeyToAccount(privateKey);
  const walletClient = createWalletClient({
    account,
    chain: foundry,
    transport: http(rpcUrl),
  });

  const publicClient = createPublicClient({
    chain: foundry,
    transport: http(rpcUrl),
  });

  // For real deployment, use forge script
  // This is a simplified version that expects the contract to be deployed via forge
  console.log('[Deploy] Deploy VantaVault using: forge script script/Deploy.s.sol --rpc-url', rpcUrl);
  
  // Return placeholder - in real tests, parse deployment output
  return {
    address: '0x0000000000000000000000000000000000000000' as Address,
    txHash: '0x' as Hash,
  };
}

/**
 * Run forge script to deploy contracts
 */
export async function deployViaForge(
  rpcUrl: string = 'http://127.0.0.1:8545'
): Promise<DeployedContracts> {
  const { execSync } = await import('child_process');
  
  try {
    // Run forge script
    const output = execSync(
      `cd ../contracts && forge script script/Deploy.s.sol --rpc-url ${rpcUrl} --private-key ${DEPLOYER.privateKey} --broadcast`,
      { encoding: 'utf-8' }
    );
    
    console.log('[Deploy] Forge output:', output);
    
    // Parse deployed addresses from output
    // This is a simplified version - real implementation would parse JSON output
    const vaultMatch = output.match(/VantaVault deployed to: (0x[a-fA-F0-9]{40})/);
    
    return {
      vantaVault: (vaultMatch?.[1] || '0x0000000000000000000000000000000000000000') as Address,
      mockUSDC: '0x0000000000000000000000000000000000000000' as Address,
      mockHYPE: '0x0000000000000000000000000000000000000000' as Address,
    };
  } catch (error) {
    console.error('[Deploy] Forge deployment failed:', error);
    throw error;
  }
}

/**
 * Set up coprocessor authority
 */
export async function setCoprocessorAuthority(
  vaultAddress: Address,
  authorityAddress: Address = COPROCESSOR.address,
  config: DeploymentConfig = {}
): Promise<Hash> {
  const rpcUrl = config.rpcUrl || 'http://127.0.0.1:8545';
  const privateKey = config.deployerPrivateKey || DEPLOYER.privateKey;

  const account = privateKeyToAccount(privateKey);
  const walletClient = createWalletClient({
    account,
    chain: foundry,
    transport: http(rpcUrl),
  });

  const hash = await walletClient.writeContract({
    address: vaultAddress,
    abi: VANTA_VAULT_ABI,
    functionName: 'setCoprocessorAuthority',
    args: [authorityAddress],
  });

  console.log(`[Deploy] Set coprocessor authority to ${authorityAddress}: ${hash}`);
  return hash;
}

/**
 * Verify deployment
 */
export async function verifyDeployment(
  contracts: DeployedContracts,
  rpcUrl: string = 'http://127.0.0.1:8545'
): Promise<boolean> {
  const publicClient = createPublicClient({
    chain: foundry,
    transport: http(rpcUrl),
  });

  try {
    // Check VantaVault owner
    const owner = await publicClient.readContract({
      address: contracts.vantaVault,
      abi: VANTA_VAULT_ABI,
      functionName: 'owner',
    });

    console.log(`[Deploy] VantaVault owner: ${owner}`);
    return owner.toLowerCase() === DEPLOYER.address.toLowerCase();
  } catch (error) {
    console.error('[Deploy] Verification failed:', error);
    return false;
  }
}
