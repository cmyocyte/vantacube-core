/**
 * Conditional Order Evaluation Loop
 *
 * Evaluates stop-loss and take-profit trigger conditions against
 * the mark price oracle. Trigger prices are stored in plaintext
 * since the mark price is public (from Hyperliquid oracle).
 */

import type { FheCoordinator } from './fhe-coordinator.js';
import type { PerpPositionStore } from './perp-store.js';
import type { MarkPriceOracle } from './mark-price-oracle.js';
import type { EvmClient } from './evm-client.js';
import type { Hash } from 'viem';

export function startConditionalOrderLoop(
  markets: string[],
  oracle: MarkPriceOracle,
  perpStore: PerpPositionStore,
  coordinator: FheCoordinator,
  evmClient: EvmClient,
  intervalMs: number,
  broadcastToUser?: (owner: string, message: object) => void,
): NodeJS.Timeout {
  console.log(`[ConditionalOrders] Starting evaluation loop: ${markets.length} markets, every ${intervalMs}ms`);

  return setInterval(async () => {
    for (const market of markets) {
      try {
        const markPrice = oracle.getPriceTicks(market);
        if (markPrice === undefined) continue;

        const orders = await perpStore.getActiveConditionalOrders(market);
        if (orders.length === 0) continue;

        for (const order of orders) {
          const triggered = evaluateTrigger(
            order.triggerType,
            markPrice,
            order.triggerPrice,
            // Determine position side from store
            await getPositionSide(perpStore, order.positionId),
          );

          if (!triggered) continue;

          console.log(`[ConditionalOrders] Triggered: ${order.triggerType} for position ${order.positionId} (mark=${markPrice}, trigger=${order.triggerPrice})`);

          try {
            // Close position on coprocessor
            const closeResult = await coordinator.closePositionOnCoprocessor(order.positionId, market);
            if (!closeResult.success) {
              console.warn(`[ConditionalOrders] Failed to close ${order.positionId}: ${closeResult.error}`);
              continue;
            }

            // Settle on PerpVault
            const txHash = await evmClient.settlePerpPosition(
              order.positionId as Hash,
              closeResult.pnlAmount,
              closeResult.isProfit,
            );

            // Update stores
            await perpStore.closePosition(
              order.positionId,
              markPrice,
              closeResult.pnlAmount,
              closeResult.isProfit,
              closeResult.returnedCollateral,
              txHash,
            );
            await perpStore.updateConditionalOrderStatus(order.id, 'triggered');

            // Broadcast to user
            if (broadcastToUser) {
              broadcastToUser(order.owner, {
                type: 'perp_position_closed',
                positionId: order.positionId,
                reason: order.triggerType,
                pnlAmount: closeResult.pnlAmount.toString(),
                isProfit: closeResult.isProfit,
                txHash,
              });
            }

            console.log(`[ConditionalOrders] Position ${order.positionId} closed via ${order.triggerType}, tx=${txHash}`);
          } catch (err) {
            console.error(`[ConditionalOrders] Failed to execute ${order.triggerType} for ${order.positionId}:`, err);
          }
        }
      } catch (err) {
        console.error(`[ConditionalOrders] Error processing ${market}:`, err);
      }
    }
  }, intervalMs);
}

function evaluateTrigger(
  triggerType: 'stop_loss' | 'take_profit',
  markPrice: bigint,
  triggerPrice: bigint,
  positionSide: 'long' | 'short' | null,
): boolean {
  if (!positionSide) return false;

  if (triggerType === 'stop_loss') {
    // Long stop-loss: trigger when mark drops to/below trigger
    if (positionSide === 'long') return markPrice <= triggerPrice;
    // Short stop-loss: trigger when mark rises to/above trigger
    return markPrice >= triggerPrice;
  }

  // take_profit
  if (triggerType === 'take_profit') {
    // Long take-profit: trigger when mark rises to/above trigger
    if (positionSide === 'long') return markPrice >= triggerPrice;
    // Short take-profit: trigger when mark drops to/below trigger
    return markPrice <= triggerPrice;
  }

  return false;
}

async function getPositionSide(
  perpStore: PerpPositionStore,
  positionId: string,
): Promise<'long' | 'short' | null> {
  const position = await perpStore.getPosition(positionId);
  if (!position || position.status !== 'active') return null;
  return position.side;
}
