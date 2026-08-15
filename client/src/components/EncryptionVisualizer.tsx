import { useState, useEffect } from 'react';

interface CipherTextProps {
  value: string;
  revealed?: boolean;
  className?: string;
}

// Characters used for cipher animation
const CIPHER_CHARS = '█▓▒░◈◇◆●○•×÷±∞∑∏∫≈≠≤≥';

// Animated cipher text that scrambles before revealing
export function CipherText({ value, revealed = false, className = '' }: CipherTextProps) {
  const [displayText, setDisplayText] = useState('');
  const [isRevealing, setIsRevealing] = useState(false);

  useEffect(() => {
    if (revealed) {
      // Reveal animation
      setIsRevealing(true);
      let iterations = 0;
      const maxIterations = 10;

      const interval = setInterval(() => {
        setDisplayText(
          value
            .split('')
            .map((char, index) => {
              if (index < iterations) return char;
              return CIPHER_CHARS[Math.floor(Math.random() * CIPHER_CHARS.length)];
            })
            .join('')
        );

        iterations++;
        if (iterations > value.length + maxIterations) {
          clearInterval(interval);
          setDisplayText(value);
          setIsRevealing(false);
        }
      }, 30);

      return () => clearInterval(interval);
    } else {
      // Show cipher
      const cipherLength = Math.max(value.length, 8);
      setDisplayText(
        Array(cipherLength)
          .fill(0)
          .map(() => CIPHER_CHARS[Math.floor(Math.random() * CIPHER_CHARS.length)])
          .join('')
      );
    }
  }, [value, revealed]);

  return (
    <span
      className={`font-mono ${
        revealed
          ? 'text-t-text'
          : 'text-t-purple bg-gradient-to-r from-t-accent to-t-purple bg-clip-text text-transparent'
      } ${isRevealing ? 'animate-cipher' : ''} ${className}`}
    >
      {displayText}
    </span>
  );
}

interface EncryptionProgressProps {
  stage: 'idle' | 'encrypting' | 'submitting' | 'matching' | 'decrypting' | 'complete';
  className?: string;
}

// SVG Icons for stages
const StageIcons = {
  encrypting: (
    <svg className="w-4 h-4" fill="none" viewBox="0 0 24 24" stroke="currentColor" strokeWidth={1.5}>
      <path strokeLinecap="round" strokeLinejoin="round" d="M16.5 10.5V6.75a4.5 4.5 0 10-9 0v3.75m-.75 11.25h10.5a2.25 2.25 0 002.25-2.25v-6.75a2.25 2.25 0 00-2.25-2.25H6.75a2.25 2.25 0 00-2.25 2.25v6.75a2.25 2.25 0 002.25 2.25z" />
    </svg>
  ),
  submitting: (
    <svg className="w-4 h-4" fill="none" viewBox="0 0 24 24" stroke="currentColor" strokeWidth={1.5}>
      <path strokeLinecap="round" strokeLinejoin="round" d="M6 12L3.269 3.126A59.768 59.768 0 0121.485 12 59.77 59.77 0 013.27 20.876L5.999 12zm0 0h7.5" />
    </svg>
  ),
  matching: (
    <svg className="w-4 h-4" fill="none" viewBox="0 0 24 24" stroke="currentColor" strokeWidth={1.5}>
      <path strokeLinecap="round" strokeLinejoin="round" d="M7.5 21L3 16.5m0 0L7.5 12M3 16.5h13.5m0-13.5L21 7.5m0 0L16.5 12M21 7.5H7.5" />
    </svg>
  ),
  decrypting: (
    <svg className="w-4 h-4" fill="none" viewBox="0 0 24 24" stroke="currentColor" strokeWidth={1.5}>
      <path strokeLinecap="round" strokeLinejoin="round" d="M13.5 10.5V6.75a4.5 4.5 0 119 0v3.75M3.75 21.75h10.5a2.25 2.25 0 002.25-2.25v-6.75a2.25 2.25 0 00-2.25-2.25H3.75a2.25 2.25 0 00-2.25 2.25v6.75a2.25 2.25 0 002.25 2.25z" />
    </svg>
  ),
  check: (
    <svg className="w-4 h-4" fill="none" viewBox="0 0 24 24" stroke="currentColor" strokeWidth={2}>
      <path strokeLinecap="round" strokeLinejoin="round" d="M4.5 12.75l6 6 9-13.5" />
    </svg>
  ),
};

// Visual encryption progress indicator
export function EncryptionProgress({ stage, className = '' }: EncryptionProgressProps) {
  const stages: { id: string; label: string; iconKey: keyof typeof StageIcons }[] = [
    { id: 'encrypting', label: 'Encrypting', iconKey: 'encrypting' },
    { id: 'submitting', label: 'Submitting', iconKey: 'submitting' },
    { id: 'matching', label: 'Matching', iconKey: 'matching' },
    { id: 'decrypting', label: 'Revealing', iconKey: 'decrypting' },
  ];

  const currentIndex = stages.findIndex((s) => s.id === stage);

  if (stage === 'idle') return null;

  return (
    <div className={`flex items-center gap-3 ${className}`}>
      {stages.map((s, index) => {
        const isActive = s.id === stage;
        const isComplete = currentIndex > index || stage === 'complete';

        return (
          <div key={s.id} className="flex items-center gap-2">
            <div
              className={`w-8 h-8 rounded flex items-center justify-center transition-all duration-300 ${
                isActive
                  ? 'bg-t-accent/10 text-t-accent border border-t-accent/30'
                  : isComplete
                  ? 'bg-t-green/10 text-t-green border border-t-green/30'
                  : 'bg-t-surface text-t-text-muted border border-t-border'
              }`}
            >
              {isComplete && stage !== 'complete' ? StageIcons.check : StageIcons[s.iconKey]}
            </div>
            <span
              className={`text-xs ${
                isActive ? 'text-t-text' : isComplete ? 'text-t-green' : 'text-t-text-muted'
              }`}
            >
              {s.label}
            </span>
            {index < stages.length - 1 && (
              <div
                className={`w-8 h-px ${
                  isComplete ? 'bg-t-green' : 'bg-t-border'
                } transition-colors duration-300`}
              />
            )}
          </div>
        );
      })}
    </div>
  );
}

interface EncryptedValueProps {
  label: string;
  encrypted: boolean;
  value?: string;
  className?: string;
}

// Display for encrypted/decrypted values with visual indicator
export function EncryptedValue({ label, encrypted, value, className = '' }: EncryptedValueProps) {
  const [cipherValue, setCipherValue] = useState('');

  useEffect(() => {
    if (encrypted) {
      const interval = setInterval(() => {
        setCipherValue(
          Array(8)
            .fill(0)
            .map(() => CIPHER_CHARS[Math.floor(Math.random() * CIPHER_CHARS.length)])
            .join('')
        );
      }, 100);
      return () => clearInterval(interval);
    }
  }, [encrypted]);

  return (
    <div className={`flex items-center justify-between ${className}`}>
      <span className="text-xs text-t-text-muted">{label}</span>
      <div className="flex items-center gap-2">
        {encrypted ? (
          <>
            <span className="font-mono text-sm bg-gradient-to-r from-t-accent to-t-purple bg-clip-text text-transparent">
              {cipherValue}
            </span>
            <div className="w-4 h-4 rounded bg-t-purple/20 flex items-center justify-center">
              <svg className="w-2.5 h-2.5 text-t-purple" fill="none" viewBox="0 0 24 24" stroke="currentColor">
                <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={2} d="M12 15v2m-6 4h12a2 2 0 002-2v-6a2 2 0 00-2-2H6a2 2 0 00-2 2v6a2 2 0 002 2zm10-10V7a4 4 0 00-8 0v4h8z" />
              </svg>
            </div>
          </>
        ) : (
          <span className="font-mono text-sm text-t-text">{value || '--'}</span>
        )}
      </div>
    </div>
  );
}

interface MatrixRainProps {
  width?: number;
  height?: number;
  className?: string;
}

// Matrix-style background rain effect
export function MatrixRain({ width = 100, height = 50, className = '' }: MatrixRainProps) {
  const [columns, setColumns] = useState<number[]>([]);

  useEffect(() => {
    const cols = Math.floor(width / 12);
    setColumns(Array(cols).fill(0).map(() => Math.random() * height));

    const interval = setInterval(() => {
      setColumns((prev) =>
        prev.map((y) => (y > height ? 0 : y + Math.random() * 2))
      );
    }, 50);

    return () => clearInterval(interval);
  }, [width, height]);

  return (
    <div className={`absolute inset-0 overflow-hidden opacity-10 pointer-events-none ${className}`}>
      <svg width="100%" height="100%" className="text-t-accent">
        {columns.map((y, i) => (
          <text
            key={i}
            x={i * 12}
            y={y}
            fill="currentColor"
            fontSize="10"
            fontFamily="monospace"
          >
            {CIPHER_CHARS[Math.floor(Math.random() * CIPHER_CHARS.length)]}
          </text>
        ))}
      </svg>
    </div>
  );
}

// Lock icon that transforms during encryption
export function AnimatedLock({ locked = true, size = 24, className = '' }: { locked?: boolean; size?: number; className?: string }) {
  return (
    <div className={`${className}`} style={{ width: size, height: size }}>
      <svg
        viewBox="0 0 24 24"
        fill="none"
        stroke="currentColor"
        strokeWidth={1.5}
        className={`w-full h-full transition-colors duration-300 ${
          locked ? 'text-t-accent' : 'text-t-green'
        }`}
      >
        {locked ? (
          <>
            <rect x="3" y="11" width="18" height="11" rx="2" ry="2" />
            <path d="M7 11V7a5 5 0 0 1 10 0v4" />
            <circle cx="12" cy="16" r="1" fill="currentColor" />
          </>
        ) : (
          <>
            <rect x="3" y="11" width="18" height="11" rx="2" ry="2" />
            <path d="M7 11V7a5 5 0 0 1 9.9-1" />
            <circle cx="12" cy="16" r="1" fill="currentColor" />
          </>
        )}
      </svg>
    </div>
  );
}
