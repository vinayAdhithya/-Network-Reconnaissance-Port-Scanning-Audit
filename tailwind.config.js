/** @type {import('tailwindcss').Config} */
export default {
  content: [
    "./index.html",
    "./src/**/*.{js,ts,jsx,tsx}",
  ],
  darkMode: 'class',
  theme: {
    extend: {
      colors: {
        cyber: {
          bg: '#0a0e17',
          surface: '#111827',
          card: '#161f30',
          panel: '#1a243b',
          border: '#24324f',
          borderLight: '#334155',
          cyan: '#06b6d4',
          cyanGlow: 'rgba(6, 182, 212, 0.15)',
          blue: '#3b82f6',
          sky: '#0284c7',
          neon: '#00f0ff',
          accent: '#38bdf8',
          textMuted: '#94a3b8',
          textLight: '#f1f5f9',
          danger: '#ef4444',
          warning: '#f59e0b',
          success: '#10b981',
          info: '#6366f1'
        }
      },
      fontFamily: {
        mono: ['JetBrains Mono', 'Fira Code', 'Consolas', 'Courier New', 'monospace'],
        sans: ['Inter', 'system-ui', '-apple-system', 'sans-serif'],
      },
      boxShadow: {
        'cyan-glow': '0 0 15px -3px rgba(6, 182, 212, 0.3)',
        'blue-glow': '0 0 15px -3px rgba(59, 130, 246, 0.3)',
        'red-glow': '0 0 15px -3px rgba(239, 68, 68, 0.3)',
      }
    },
  },
  plugins: [],
}

