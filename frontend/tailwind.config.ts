import type { Config } from 'tailwindcss';

export default {
  content: ['./index.html', './src/**/*.{ts,tsx}'],
  darkMode: 'class',
  theme: {
    extend: {
      colors: {
        tp: {
          bg: 'rgb(var(--tp-bg) / <alpha-value>)',
          surface: 'rgb(var(--tp-surface) / <alpha-value>)',
          surfaceAlt: 'rgb(var(--tp-surface-alt) / <alpha-value>)',
          surfaceHover: 'rgb(var(--tp-surface-hover) / <alpha-value>)',
          border: 'rgb(var(--tp-border) / <alpha-value>)',
          borderStrong: 'rgb(var(--tp-border-strong) / <alpha-value>)',
          ink: 'rgb(var(--tp-ink) / <alpha-value>)',
          muted: 'rgb(var(--tp-muted) / <alpha-value>)',
          subtle: 'rgb(var(--tp-subtle) / <alpha-value>)',
          primary: 'rgb(var(--tp-primary) / <alpha-value>)',
          primaryInk: 'rgb(var(--tp-primary-ink) / <alpha-value>)',
          accent: 'rgb(var(--tp-accent) / <alpha-value>)',
          accentInk: 'rgb(var(--tp-accent-ink) / <alpha-value>)',
          critical: '#DC2626',
          high: '#EA580C',
          medium: '#CA8A04',
          low: '#71717A',
          info: '#A1A1AA',
          success: '#059669',
        },
      },
      fontFamily: {
        display: ['"Plus Jakarta Sans"', 'Inter', 'system-ui', '-apple-system', 'sans-serif'],
        sans: ['Inter', 'system-ui', '-apple-system', 'sans-serif'],
        mono: ['"JetBrains Mono"', 'ui-monospace', 'SFMono-Regular', 'monospace'],
      },
      borderRadius: {
        card: '10px',
        btn: '7px',
      },
      boxShadow: {
        card: '0 1px 2px rgba(0, 0, 0, 0.04), 0 1px 3px rgba(0, 0, 0, 0.03)',
        elevated: '0 12px 32px -8px rgba(0, 0, 0, 0.08), 0 2px 6px rgba(0, 0, 0, 0.04)',
      },
    },
  },
  plugins: [],
} satisfies Config;
