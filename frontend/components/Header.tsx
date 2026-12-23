'use client'

import Link from 'next/link'
import { useTheme } from './ThemeProvider'
import { Moon, Sun } from 'lucide-react'

/** Preview chrome. Account/configuration controls await a backend integration. */
export default function Header() {
  const { theme, setTheme } = useTheme()
  const unavailable = 'Preview only — backend integration is not configured'
  return (
    <header className="fw-header enel-header">
      <Link className="enel-brand" href="/" aria-label="ENEL dashboard">
        <img src="/enel-logo.svg" alt="" width={32} height={38} />
        <strong>ENEL</strong>
        <span>Firewall</span>
      </Link>
      <div className="enel-config" title={unavailable}>
        <label htmlFor="header-config">CONFIG</label>
        <select id="header-config" defaultValue="preview" disabled aria-label="Configuration (preview only)">
          <option value="preview">preview</option>
        </select>
      </div>
      <div className="enel-header-actions">
        <div className="enel-theme" aria-label="Color theme">
          <button type="button" aria-pressed={theme === 'dark'} onClick={() => setTheme('dark')}><Moon aria-hidden="true" />Dark</button>
          <button type="button" aria-pressed={theme === 'light'} onClick={() => setTheme('light')}><Sun aria-hidden="true" />Light</button>
        </div>
        <span className="enel-account" title="Preview — no authenticated account">Preview</span>
        <nav aria-label="Account controls" title={unavailable}>
          <button type="button" disabled>Admin</button>
          <button type="button" disabled>Password</button>
          <button type="button" disabled>Logout</button>
        </nav>
      </div>
    </header>
  )
}
