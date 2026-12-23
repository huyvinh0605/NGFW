'use client'

import { createContext, useContext, useEffect, useState, type ReactNode } from 'react'

type Theme = 'dark' | 'light'
const ThemeContext = createContext<{ theme: Theme; setTheme: (theme: Theme) => void }>({ theme: 'dark', setTheme: () => {} })
const key = 'enel-theme'

export function ThemeProvider({ children }: { children: ReactNode }) {
  const [theme, updateTheme] = useState<Theme>('dark')
  useEffect(() => {
    updateTheme(document.documentElement.dataset.theme === 'light' ? 'light' : 'dark')
    const sync = (event: StorageEvent) => {
      if (event.key !== key) return
      const next = event.newValue === 'light' ? 'light' : 'dark'
      document.documentElement.dataset.theme = next
      updateTheme(next)
    }
    window.addEventListener('storage', sync)
    return () => window.removeEventListener('storage', sync)
  }, [])
  const setTheme = (next: Theme) => {
    document.documentElement.dataset.theme = next
    updateTheme(next)
    try { localStorage.setItem(key, next) } catch { /* Theme still works when storage is unavailable. */ }
  }
  return <ThemeContext.Provider value={{ theme, setTheme }}>{children}</ThemeContext.Provider>
}

export const useTheme = () => useContext(ThemeContext)
