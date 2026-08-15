import { useState, useCallback, useEffect } from 'react';

/**
 * Activity bucket for time-based aggregation
 */
export interface ActivityBucket {
  timestamp: number;
  matches: number;
  settlements: number;
}

/**
 * Hook for tracking activity history in time-based buckets
 *
 * Creates a rolling window of activity counts for visualization.
 * Each bucket represents a fixed time interval.
 */
export function useActivityHistory(bucketCount: number = 24, bucketIntervalMs: number = 5000) {
  const [buckets, setBuckets] = useState<ActivityBucket[]>(() =>
    initializeBuckets(bucketCount, bucketIntervalMs)
  );

  // Initialize buckets with timestamps
  function initializeBuckets(count: number, intervalMs: number): ActivityBucket[] {
    const now = Date.now();
    return Array.from({ length: count }, (_, i) => ({
      timestamp: now - (count - 1 - i) * intervalMs,
      matches: 0,
      settlements: 0,
    }));
  }

  // Add a match event
  const addMatch = useCallback(() => {
    setBuckets(prev => {
      const newBuckets = [...prev];
      const idx = newBuckets.length - 1;
      newBuckets[idx] = {
        ...newBuckets[idx],
        matches: newBuckets[idx].matches + 1,
      };
      return newBuckets;
    });
  }, []);

  // Add a settlement event
  const addSettlement = useCallback(() => {
    setBuckets(prev => {
      const newBuckets = [...prev];
      const idx = newBuckets.length - 1;
      newBuckets[idx] = {
        ...newBuckets[idx],
        settlements: newBuckets[idx].settlements + 1,
      };
      return newBuckets;
    });
  }, []);

  // Rotate buckets periodically to create rolling window
  useEffect(() => {
    const interval = setInterval(() => {
      setBuckets(prev => {
        // Shift buckets left (drop oldest) and add new empty bucket
        const newBuckets = [...prev.slice(1), {
          timestamp: Date.now(),
          matches: 0,
          settlements: 0,
        }];
        return newBuckets;
      });
    }, bucketIntervalMs);

    return () => clearInterval(interval);
  }, [bucketIntervalMs]);

  // Reset all buckets
  const reset = useCallback(() => {
    setBuckets(initializeBuckets(bucketCount, bucketIntervalMs));
  }, [bucketCount, bucketIntervalMs]);

  // Calculate max activity for normalization
  const maxActivity = Math.max(
    1,
    ...buckets.map(b => b.matches + b.settlements)
  );

  return {
    buckets,
    addMatch,
    addSettlement,
    reset,
    maxActivity,
  };
}
