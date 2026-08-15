import { useEffect, useState } from 'react';

export type JourneyStage = 'idle' | 'encrypting' | 'pooling' | 'matching' | 'decrypting' | 'settling' | 'complete';

interface OrderJourneyProps {
  stage: JourneyStage;
  onComplete?: () => void;
}

const stages: { id: JourneyStage; label: string; icon: string }[] = [
  { id: 'encrypting', label: 'Encrypt', icon: '🔐' },
  { id: 'pooling', label: 'Pool', icon: '📦' },
  { id: 'matching', label: 'Match', icon: '🔄' },
  { id: 'decrypting', label: 'Decrypt', icon: '🔓' },
  { id: 'settling', label: 'Settle', icon: '✓' },
];

export function OrderJourney({ stage, onComplete }: OrderJourneyProps) {
  const [currentStageIndex, setCurrentStageIndex] = useState(-1);

  useEffect(() => {
    const index = stages.findIndex(s => s.id === stage);
    setCurrentStageIndex(index);

    if (stage === 'complete') {
      onComplete?.();
    }
  }, [stage, onComplete]);

  if (stage === 'idle') return null;

  return (
    <div className="p-3 bg-t-surface rounded border border-t-accent/20">
      {/* Compact horizontal progress */}
      <div className="flex items-center gap-1">
        {stages.map((s, i) => {
          const isActive = i === currentStageIndex;
          const isComplete = i < currentStageIndex || stage === 'complete';

          return (
            <div key={s.id} className="flex items-center flex-1 min-w-0">
              {/* Stage dot */}
              <div
                className={`w-5 h-5 rounded-full flex items-center justify-center flex-shrink-0 transition-all text-[10px] ${
                  isComplete
                    ? 'bg-t-green text-white'
                    : isActive
                    ? 'bg-t-accent/20 border border-t-accent text-t-accent animate-pulse'
                    : 'bg-t-bg border border-t-border text-t-text-muted'
                }`}
              >
                {isComplete ? '✓' : i + 1}
              </div>

              {/* Connector */}
              {i < stages.length - 1 && (
                <div className={`flex-1 h-0.5 mx-0.5 ${isComplete ? 'bg-t-green' : 'bg-t-border'}`} />
              )}
            </div>
          );
        })}
      </div>

      {/* Current stage label */}
      {currentStageIndex >= 0 && currentStageIndex < stages.length && (
        <div className="mt-2 text-center">
          <span className={`text-xs font-medium ${stage === 'complete' ? 'text-t-green' : 'text-t-accent'}`}>
            {stage === 'complete' ? 'Order Complete' : stages[currentStageIndex].label + 'ing...'}
          </span>
        </div>
      )}
    </div>
  );
}
