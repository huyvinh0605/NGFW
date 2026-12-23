import type { Metadata } from 'next'
import { Inter } from 'next/font/google'
import './globals.css'
import './fw-theme.css'
import './polish.css'
import Header from '@/components/Header'
import { ThemeProvider } from '@/components/ThemeProvider'
import Sidebar from '@/components/Sidebar'

const inter = Inter({ subsets: ['latin'], variable: '--font-inter' })

export const metadata: Metadata = {
  title: 'ENEL Dashboard',
  description: 'Next Generation Firewall Management Interface',
}

export default function RootLayout({
  children,
}: Readonly<{
  children: React.ReactNode;
}>) {
  return (
    <html lang="en" suppressHydrationWarning>
      <head>
        <script dangerouslySetInnerHTML={{ __html: "try{document.documentElement.dataset.theme=localStorage.getItem('enel-theme')==='light'?'light':'dark'}catch(e){document.documentElement.dataset.theme='dark'}" }} />
      </head>
      <body className={inter.variable}>
        <ThemeProvider>
        <Header />
        <div className="fw-shell">
          <Sidebar />
          <main className="fw-main">
            {children}
          </main>
        </div>
        </ThemeProvider>
      </body>
    </html>
  )
} 
