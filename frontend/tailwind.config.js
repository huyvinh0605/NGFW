/** @type {import('tailwindcss').Config} */
module.exports = {
  darkMode: ["class"],
  content: [
    './pages/**/*.{ts,tsx}',
    './components/**/*.{ts,tsx}',
    './app/**/*.{ts,tsx}',
    './src/**/*.{ts,tsx}',
  ],
  theme: {
    container: {
      center: true,
      padding: "2rem",
      screens: {
        "2xl": "1400px",
      },
    },
    extend: {
      fontFamily: {
        sans: 'var(--ui-font-sans)',
        mono: 'var(--ui-font-mono)',
      },
      fontSize: {
        'ui-body': ['var(--ui-fs-body)', { lineHeight: 'var(--ui-lh-body)' }],
        'ui-control': ['var(--ui-fs-control)', { lineHeight: 'var(--ui-lh-control)' }],
        'ui-meta': ['var(--ui-fs-meta)', { lineHeight: 'var(--ui-lh-meta)' }],
        'ui-section': ['var(--ui-fs-section)', { lineHeight: 'var(--ui-lh-section)' }],
      },
      colors: {
        fw: {
          canvas: 'rgb(var(--fw-canvas) / <alpha-value>)', panel: 'rgb(var(--fw-panel) / <alpha-value>)', head: 'rgb(var(--fw-head) / <alpha-value>)', nav: 'rgb(var(--fw-nav) / <alpha-value>)',
          heading: 'rgb(var(--fw-heading) / <alpha-value>)', text: 'rgb(var(--fw-text) / <alpha-value>)', muted: 'rgb(var(--fw-muted) / <alpha-value>)', line: 'rgb(var(--fw-line) / <alpha-value>)',
          hover: 'rgb(var(--fw-hover) / <alpha-value>)', accent: 'rgb(var(--fw-accent) / <alpha-value>)', success: 'rgb(var(--fw-success) / <alpha-value>)', danger: 'rgb(var(--fw-danger) / <alpha-value>)',
          warning: 'rgb(var(--fw-warning) / <alpha-value>)', info: 'rgb(var(--fw-info) / <alpha-value>)', violet: 'rgb(var(--fw-violet) / <alpha-value>)', cyan: 'rgb(var(--fw-cyan) / <alpha-value>)', pink: 'rgb(var(--fw-pink) / <alpha-value>)',
        },
        border: "hsl(var(--border))",
        input: "hsl(var(--input))",
        ring: "hsl(var(--ring))",
        background: "hsl(var(--background))",
        foreground: "hsl(var(--foreground))",
        primary: {
          DEFAULT: "hsl(var(--primary))",
          foreground: "hsl(var(--primary-foreground))",
        },
        secondary: {
          DEFAULT: "hsl(var(--secondary))",
          foreground: "hsl(var(--secondary-foreground))",
        },
        destructive: {
          DEFAULT: "hsl(var(--destructive))",
          foreground: "hsl(var(--destructive-foreground))",
        },
        muted: {
          DEFAULT: "hsl(var(--muted))",
          foreground: "hsl(var(--muted-foreground))",
        },
        accent: {
          DEFAULT: "hsl(var(--accent))",
          foreground: "hsl(var(--accent-foreground))",
        },
        popover: {
          DEFAULT: "hsl(var(--popover))",
          foreground: "hsl(var(--popover-foreground))",
        },
        card: {
          DEFAULT: "hsl(var(--card))",
          foreground: "hsl(var(--card-foreground))",
        },
        // Custom firewall colors
        firewall: {
          primary: "#166534",
          secondary: "#15803d",
          accent: "#16a34a",
          danger: "#dc2626",
          warning: "#ea580c",
          success: "#16a34a",
          info: "#2563eb",
        },
      },
      borderRadius: {
        lg: "var(--radius)",
        md: "var(--radius)",
        sm: "var(--radius)",
      },
      keyframes: {
        "accordion-down": {
          from: { height: 0 },
          to: { height: "var(--radix-accordion-content-height)" },
        },
        "accordion-up": {
          from: { height: "var(--radix-accordion-content-height)" },
          to: { height: 0 },
        },
      },
      animation: {
        "accordion-down": "accordion-down 0.2s ease-out",
        "accordion-up": "accordion-up 0.2s ease-out",
      },
    },
  },
  plugins: [require("tailwindcss-animate")],
} 
