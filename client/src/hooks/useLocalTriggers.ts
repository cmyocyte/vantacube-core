/**
 * useLocalTriggers — Client-side TP/SL trigger monitoring.
 *
 * Trigger prices are stored in localStorage and evaluated against the
 * Hyperliquid mark price feed in the browser. They NEVER leave the client.
 * When a trigger fires, the hook calls closePosition() to close the position
 * on the server — but the server never learns the trigger price.
 *
 * Privacy: eliminates SL hunting attack vector entirely.
 * Tradeoff: only fires while the tab is open.
 */

import { useState, useEffect, useCallback, useRef } from 'react';
import { toast } from 'react-hot-toast';

export interface LocalTrigger {
  id: string;
  positionId: string;
  side: 'long' | 'short';
  entryPrice: number;   // USD
  triggerType: 'stop_loss' | 'take_profit';
  triggerPrice: number;  // USD
  createdAt: number;
}

const STORAGE_KEY = 'vanta_local_triggers';

function loadTriggers(): LocalTrigger[] {
  try {
    const raw = localStorage.getItem(STORAGE_KEY);
    return raw ? JSON.parse(raw) : [];
  } catch {
    return [];
  }
}

function saveTriggers(triggers: LocalTrigger[]) {
  localStorage.setItem(STORAGE_KEY, JSON.stringify(triggers));
}

interface UseLocalTriggersParams {
  /** Current mark price in USD (from Hyperliquid feed). null = no price yet. */
  currentPrice: number | null;
  /** Close a position on the server. */
  closePosition: (positionId: string, market: string) => Promise<void>;
  /** Market name for the close call, e.g. "HYPE-PERP". */
  market: string;
  /** Active position IDs — triggers for closed/missing positions get cleaned up. */
  activePositionIds: string[];
}

interface UseLocalTriggersReturn {
  /** All active local triggers. */
  triggers: LocalTrigger[];
  /** Triggers grouped by position ID. */
  triggersByPosition: Map<string, LocalTrigger[]>;
  /** Add a trigger. Replaces existing trigger of same type for same position. */
  addTrigger: (params: {
    positionId: string;
    side: 'long' | 'short';
    entryPrice: number;
    triggerType: 'stop_loss' | 'take_profit';
    triggerPrice: number;
  }) => string;
  /** Remove a trigger by ID. */
  removeTrigger: (id: string) => void;
  /** Remove all triggers for a position. */
  removeTriggersForPosition: (positionId: string) => void;
}

export function useLocalTriggers({
  currentPrice,
  closePosition,
  market,
  activePositionIds,
}: UseLocalTriggersParams): UseLocalTriggersReturn {
  const [triggers, setTriggers] = useState<LocalTrigger[]>(loadTriggers);
  const closingRef = useRef<Set<string>>(new Set());

  // Persist on change
  useEffect(() => {
    saveTriggers(triggers);
  }, [triggers]);

  // Clean up triggers for positions that no longer exist
  useEffect(() => {
    const activeSet = new Set(activePositionIds);
    setTriggers(prev => {
      const filtered = prev.filter(t => activeSet.has(t.positionId));
      return filtered.length === prev.length ? prev : filtered;
    });
  }, [activePositionIds]);

  // Core: evaluate triggers against current price
  useEffect(() => {
    if (currentPrice === null || currentPrice <= 0) return;

    for (const trigger of triggers) {
      // Skip if already firing a close for this position
      if (closingRef.current.has(trigger.positionId)) continue;

      let fired = false;

      if (trigger.triggerType === 'stop_loss') {
        // Long SL: mark drops to or below trigger
        if (trigger.side === 'long' && currentPrice <= trigger.triggerPrice) fired = true;
        // Short SL: mark rises to or above trigger
        if (trigger.side === 'short' && currentPrice >= trigger.triggerPrice) fired = true;
      } else {
        // Long TP: mark rises to or above trigger
        if (trigger.side === 'long' && currentPrice >= trigger.triggerPrice) fired = true;
        // Short TP: mark drops to or below trigger
        if (trigger.side === 'short' && currentPrice <= trigger.triggerPrice) fired = true;
      }

      if (fired) {
        closingRef.current.add(trigger.positionId);
        const label = trigger.triggerType === 'stop_loss' ? 'Stop-loss' : 'Take-profit';

        toast(`${label} triggered at $${currentPrice.toFixed(2)}`, {
          icon: trigger.triggerType === 'stop_loss' ? '🛑' : '🎯',
          duration: 4000,
        });

        // Fire close and clean up
        closePosition(trigger.positionId, market)
          .then(() => {
            toast.success(`${label}: position closed`);
            setTriggers(prev => prev.filter(t => t.positionId !== trigger.positionId));
          })
          .catch((err) => {
            toast.error(`${label} close failed: ${err instanceof Error ? err.message : 'Unknown'}`);
          })
          .finally(() => {
            closingRef.current.delete(trigger.positionId);
          });
      }
    }
  }, [currentPrice, triggers, closePosition, market]);

  const addTrigger = useCallback((params: {
    positionId: string;
    side: 'long' | 'short';
    entryPrice: number;
    triggerType: 'stop_loss' | 'take_profit';
    triggerPrice: number;
  }) => {
    const id = `local-${params.triggerType}-${Date.now()}`;
    setTriggers(prev => {
      // Replace existing trigger of same type for same position
      const filtered = prev.filter(
        t => !(t.positionId === params.positionId && t.triggerType === params.triggerType)
      );
      return [...filtered, { ...params, id, createdAt: Date.now() }];
    });
    return id;
  }, []);

  const removeTrigger = useCallback((id: string) => {
    setTriggers(prev => prev.filter(t => t.id !== id));
  }, []);

  const removeTriggersForPosition = useCallback((positionId: string) => {
    setTriggers(prev => prev.filter(t => t.positionId !== positionId));
  }, []);

  const triggersByPosition = new Map<string, LocalTrigger[]>();
  for (const t of triggers) {
    const arr = triggersByPosition.get(t.positionId) ?? [];
    arr.push(t);
    triggersByPosition.set(t.positionId, arr);
  }

  return {
    triggers,
    triggersByPosition,
    addTrigger,
    removeTrigger,
    removeTriggersForPosition,
  };
}
