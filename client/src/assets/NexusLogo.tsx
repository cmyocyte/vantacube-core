import { FC } from 'react';

interface VantaLogoProps {
  className?: string;
  showText?: boolean;
  size?: 'sm' | 'md' | 'lg';
}

export const VantaLogo: FC<VantaLogoProps> = ({
  className = '',
  showText = true,
  size = 'md'
}) => {
  const sizes = {
    sm: { icon: 24, text: 'text-lg' },
    md: { icon: 32, text: 'text-xl' },
    lg: { icon: 40, text: 'text-2xl' },
  };

  const { icon, text } = sizes[size];

  return (
    <div className={`flex items-center gap-2 ${className}`}>
      {/* Icon */}
      <svg
        width={icon}
        height={icon}
        viewBox="0 0 32 32"
        fill="none"
        xmlns="http://www.w3.org/2000/svg"
      >
        {/* Outer hexagon */}
        <path
          d="M16 2L28.124 9V23L16 30L3.876 23V9L16 2Z"
          stroke="url(#vanta-gradient)"
          strokeWidth="2"
          fill="none"
        />
        {/* Inner hexagon */}
        <path
          d="M16 8L23.196 12V20L16 24L8.804 20V12L16 8Z"
          fill="url(#vanta-gradient)"
        />
        {/* Lock keyhole */}
        <circle cx="16" cy="14.5" r="2" fill="#0a0a0f"/>
        <rect x="14.5" y="14.5" width="3" height="4" rx="0.5" fill="#0a0a0f"/>
        <defs>
          <linearGradient id="vanta-gradient" x1="0%" y1="0%" x2="100%" y2="100%">
            <stop offset="0%" stopColor="#ffffff"/>
            <stop offset="100%" stopColor="#888898"/>
          </linearGradient>
        </defs>
      </svg>

      {showText && (
        <span className={`font-bold text-t-text tracking-[0.08em] font-display-condensed uppercase ${text}`}>
          VANTACUBE
        </span>
      )}
    </div>
  );
};

export const VantaIcon: FC<{ className?: string; size?: number }> = ({
  className = '',
  size = 32
}) => (
  <svg
    width={size}
    height={size}
    viewBox="0 0 32 32"
    fill="none"
    xmlns="http://www.w3.org/2000/svg"
    className={className}
  >
    <path
      d="M16 2L28.124 9V23L16 30L3.876 23V9L16 2Z"
      stroke="url(#vanta-icon-gradient)"
      strokeWidth="2"
      fill="none"
    />
    <path
      d="M16 8L23.196 12V20L16 24L8.804 20V12L16 8Z"
      fill="url(#vanta-icon-gradient)"
    />
    <circle cx="16" cy="14.5" r="2" fill="#0a0a0f"/>
    <rect x="14.5" y="14.5" width="3" height="4" rx="0.5" fill="#0a0a0f"/>
    <defs>
      <linearGradient id="vanta-icon-gradient" x1="0%" y1="0%" x2="100%" y2="100%">
        <stop offset="0%" stopColor="#ffffff"/>
        <stop offset="100%" stopColor="#888898"/>
      </linearGradient>
    </defs>
  </svg>
);
