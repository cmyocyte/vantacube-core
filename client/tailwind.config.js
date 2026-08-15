/** @type {import('tailwindcss').Config} */
export default {
  content: ['./index.html', './src/**/*.{js,ts,jsx,tsx}'],
  theme: {
    extend: {
      colors: {
        t: {
          // Backgrounds - deep black (Vantablack aesthetic)
          bg: '#08080c',
          panel: 'rgba(12, 12, 18, 0.85)',
          surface: 'rgba(20, 20, 28, 0.6)',
          hover: 'rgba(32, 32, 44, 0.5)',
          active: 'rgba(42, 42, 56, 0.5)',
          input: 'rgba(10, 10, 16, 0.9)',

          // Glass
          glass: 'rgba(14, 14, 22, 0.8)',
          'glass-border': 'rgba(255, 255, 255, 0.07)',
          'glass-hover': 'rgba(255, 255, 255, 0.04)',

          // Borders
          border: 'rgba(255, 255, 255, 0.07)',
          'border-strong': 'rgba(255, 255, 255, 0.12)',

          // Text - crisp
          text: '#ededf2',
          'text-secondary': '#a0a0b8',
          'text-muted': '#7a7a94',

          // Accent - monochrome white (Vantablack)
          accent: '#ffffff',
          'accent-dim': '#d0d0d8',
          'accent-bright': '#ffffff',
          'accent-glow': 'rgba(255, 255, 255, 0.06)',

          // Data colors - trading standard
          green: '#00d4aa',
          'green-dim': '#00b894',
          'green-glow': 'rgba(0, 212, 170, 0.12)',
          red: '#ff4d6a',
          'red-dim': '#e6435d',
          'red-glow': 'rgba(255, 77, 106, 0.12)',
          yellow: '#ffc107',
          blue: '#4da6ff',

          // Orderbook
          bid: '#00d4aa',
          ask: '#ff4d6a',
        },
      },

      fontFamily: {
        sans: ['var(--font-sans)', '-apple-system', 'system-ui', 'sans-serif'],
        display: ['var(--font-display)', '-apple-system', 'system-ui', 'sans-serif'],
        'display-condensed': ['var(--font-display-condensed)', 'var(--font-display)', 'sans-serif'],
        mono: ['var(--font-mono)', 'SF Mono', 'Monaco', 'monospace'],
      },

      fontSize: {
        '2xs': ['9px', { lineHeight: '12px' }],
        xs: ['10px', { lineHeight: '14px' }],
        sm: ['11px', { lineHeight: '16px' }],
        base: ['12px', { lineHeight: '18px' }],
        lg: ['13px', { lineHeight: '18px' }],
        xl: ['15px', { lineHeight: '22px' }],
        '2xl': ['18px', { lineHeight: '26px' }],
        '3xl': ['24px', { lineHeight: '32px' }],
        '4xl': ['32px', { lineHeight: '40px' }],
        '5xl': ['42px', { lineHeight: '48px' }],
        '6xl': ['56px', { lineHeight: '64px' }],
      },

      borderRadius: {
        none: '0',
        sm: '3px',
        DEFAULT: '4px',
        md: '6px',
        lg: '8px',
        xl: '12px',
      },

      spacing: {
        px: '1px',
        '0.5': '2px',
        1: '4px',
        '1.5': '6px',
        2: '8px',
        '2.5': '10px',
        3: '12px',
        4: '16px',
        5: '20px',
        6: '24px',
        8: '32px',
        10: '40px',
        12: '48px',
        16: '64px',
        20: '80px',
        24: '96px',
      },

      maxWidth: {
        landing: '1120px',
      },

      backdropBlur: {
        xs: '4px',
        glass: '12px',
        heavy: '20px',
      },

      boxShadow: {
        'glass': '0 4px 30px rgba(0, 0, 0, 0.4), inset 0 1px 0 rgba(255, 255, 255, 0.04)',
        'glass-inset': 'inset 0 1px 0 rgba(255, 255, 255, 0.04), inset 0 -1px 0 rgba(0, 0, 0, 0.3)',
        'glow': '0 0 20px rgba(255, 255, 255, 0.12)',
        'glow-sm': '0 0 10px rgba(255, 255, 255, 0.08)',
      },
    },
  },
  plugins: [],
};
