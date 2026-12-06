import { Link } from 'react-router-dom';
import { useTheme } from '@/context/ThemeContext';

export function Navbar() {
  const { theme, toggleTheme } = useTheme();

  return (
    <header className="fixed top-0 left-0 right-0 z-50 h-[68px] backdrop-blur-md bg-[var(--bg-base)]/80 border-b border-[var(--border-subtle)] transition-colors">
      <div className="max-w-[1280px] h-full mx-auto px-6 flex items-center justify-between">
        {/* Brand */}
        <Link to="/" className="flex items-center gap-3 no-underline group">
          <div className="w-8 h-8 rounded-lg bg-[var(--bg-surface)] border border-[var(--border-ui)] flex items-center justify-center font-mono font-bold text-xs text-[var(--accent-primary)] group-hover:border-[var(--accent-primary)] transition-colors">
            MB
          </div>
          <div className="flex flex-col">
            <span className="font-display font-bold text-sm tracking-tight text-[var(--text-primary)]">
              MODBUS<span className="text-[var(--accent-primary)]">.IDS</span>
            </span>
            <span className="font-mono text-[10px] text-[var(--text-muted)] tracking-wider">
              OT INTRUSION TELEMETRY
            </span>
          </div>
        </Link>

        {/* Anchor Links */}
        <nav className="hidden md:flex items-center gap-8">
          <a href="#problem" className="font-mono text-xs text-[var(--text-secondary)] hover:text-[var(--text-primary)] transition-colors">
            Problem
          </a>
          <a href="#pipeline" className="font-mono text-xs text-[var(--text-secondary)] hover:text-[var(--text-primary)] transition-colors">
            Pipeline
          </a>
          <a href="#engines" className="font-mono text-xs text-[var(--text-secondary)] hover:text-[var(--text-primary)] transition-colors">
            Engines
          </a>
          <a href="#example" className="font-mono text-xs text-[var(--text-secondary)] hover:text-[var(--text-primary)] transition-colors">
            Alert Schema
          </a>
          <a href="#scope" className="font-mono text-xs text-[var(--text-secondary)] hover:text-[var(--text-primary)] transition-colors">
            Scope
          </a>
          <a href="#faq" className="font-mono text-xs text-[var(--text-secondary)] hover:text-[var(--text-primary)] transition-colors">
            FAQ
          </a>
        </nav>

        {/* Right Controls */}
        <div className="flex items-center gap-3">
          {/* Theme Toggle */}
          <button
            onClick={toggleTheme}
            aria-label={`Switch to ${theme === 'dark' ? 'light' : 'dark'} theme`}
            className="w-9 h-9 rounded-full bg-[var(--bg-surface)] border border-[var(--border-subtle)] flex items-center justify-center text-[var(--text-secondary)] hover:text-[var(--text-primary)] hover:border-[var(--border-ui)] transition-colors cursor-pointer"
          >
            {theme === 'dark' ? '?' : '?'}
          </button>

          {/* Open Console Button */}
          <Link
            to="/console"
            className="px-4 py-2 rounded-full bg-[var(--accent-primary)] text-[#0B0E14] font-display font-semibold text-xs tracking-wide hover:brightness-110 active:scale-95 transition-all no-underline shadow-sm"
          >
            Open Console ?
          </Link>
        </div>
      </div>
    </header>
  );
}
