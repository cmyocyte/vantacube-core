interface VantaLogoProps {
  size?: 'sm' | 'md' | 'lg';
  showText?: boolean;
  className?: string;
}

export function VantaLogo({
  size = 'md',
  showText = true,
  className = '',
}: VantaLogoProps) {
  const sizes = {
    sm: { icon: 18, text: 'text-sm', gap: 'gap-1.5' },
    md: { icon: 22, text: 'text-base', gap: 'gap-2' },
    lg: { icon: 28, text: 'text-lg', gap: 'gap-2' },
  };

  const { icon: iconSize, text: textSize, gap } = sizes[size];

  return (
    <div className={`flex items-center ${gap} ${className}`}>
      {/* Abstract V lettermark */}
      <svg
        width={iconSize}
        height={iconSize}
        viewBox="0 0 24 24"
        fill="none"
        className="text-t-accent"
      >
        {/* Geometric V shape */}
        <path
          d="M5 19V5h2l10 10V5h2v14h-2L7 9v10H5z"
          fill="currentColor"
        />
      </svg>

      {showText && (
        <span className={`font-bold ${textSize} text-t-text tracking-[0.08em] font-display-condensed uppercase`}>
          VANTACUBE
        </span>
      )}
    </div>
  );
}

export function VantaFavicon({ size = 32 }: { size?: number }) {
  return (
    <svg
      width={size}
      height={size}
      viewBox="0 0 24 24"
      fill="none"
    >
      <path
        d="M5 19V5h2l10 10V5h2v14h-2L7 9v10H5z"
        fill="#ffffff"
      />
    </svg>
  );
}
