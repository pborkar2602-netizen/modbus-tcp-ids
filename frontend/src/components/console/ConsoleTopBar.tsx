import { useTheme } from '@/context/ThemeContext';
import type { ConnectionState } from '@/hooks/useStream';

interface ConsoleTopBarProps {
  connectionState: ConnectionState;
  isMock: boolean;
  totalPackets: number;
  totalAlerts: number;
  onReconnect: () => void;
  onClear: () => void;
}

export function ConsoleTopBar({
  connectionState,
  isMock,
  totalPackets,
  totalAlerts,
  onReconnect,
  onClear,
}: ConsoleTopBarProps) {
  const { theme, toggleTheme } = useTheme();

  const getStatusBadge = () => {
    switch (connectionState) {
      case 'connected':
        return (
          <div
            data-testid="connection-status"
            className="flex items-center gap-2 px-3 py-1 rounded-full bg-[rgba(52,211,153,0.12)] border border-[var(--sev-low)] text-[var(--sev-low)] font-mono text-xs font-semibold"
          >
            <span className="w-2 h-2 rounded-full bg-[var(--sev-low)] animate-pulse" />
            <span>CONNECTED</span>
          </div>
        );
      case 'connecting':
        return (
          <div
            data-testid="connection-status"
            className="flex items-center gap-2 px-3 py-1 rounded-full bg-[rgba(251,191,36,0.12)] border border-[var(--sev-medium)] text-[var(--sev-medium)] font-mono text-xs font-semibold"
          >
            <span className="w-2 h-2 rounded-full bg-[var(--sev-medium)] animate-pulse" />
            <span>CONNECTING...</span>
          </div>
        );
      case 'error':
        return (
          <div
            data-testid="connection-status"
            className="flex items-center gap-2 px-3 py-1 rounded-full bg-[rgba(248,113,113,0.12)] border border-[var(--sev-critical)] text-[var(--sev-critical)] font-mono text-xs font-semibold"
          >
            <span className="w-2 h-2 rounded-full bg-[var(--sev-critical)]" />
            <span>STREAM ERROR</span>
          </div>
        );
      case 'disconnected':
      default:
        return (
          <div
            data-testid="connection-status"
            className="flex items-center gap-2 px-3 py-1 rounded-full bg-[var(--bg-elevated)] border border-[var(--border-ui)] text-[var(--text-muted)] font-mono text-xs"
          >
            <span className="w-2 h-2 rounded-full bg-[var(--text-muted)]" />
            <span>OFFLINE</span>
          </div>
        );
    }
  };

  return (
    <header className="sticky top-0 z-30 h-16 px-3 sm:px-6 border-b border-[var(--border-subtle)] bg-[var(--bg-surface)] flex items-center justify-between gap-2 max-w-full">
      {/* Left: Stream Status & Mock Badge */}
      <div className="flex items-center gap-2 sm:gap-4 shrink min-w-0">
        {getStatusBadge()}

        {isMock ? (
          <div
            data-testid="mock-badge"
            className="flex items-center gap-1.5 px-2.5 py-1 rounded-full bg-[rgba(251,146,60,0.15)] border border-[var(--sev-high)] text-[var(--sev-high)] font-mono text-[11px] font-bold tracking-wider shrink-0"
          >
            <span>MOCK</span>
          </div>
        ) : totalPackets > 0 || totalAlerts > 0 ? (
          <div
            data-testid="live-badge"
            className="flex items-center gap-1.5 px-2.5 py-1 rounded-full bg-[rgba(52,211,153,0.15)] border border-[var(--sev-low)] text-[var(--sev-low)] font-mono text-[11px] font-bold tracking-wider shrink-0"
          >
            <span>LIVE</span>
          </div>
        ) : null}

        <div className="hidden sm:flex items-center gap-3 font-mono text-xs text-[var(--text-muted)]">
          <span>Packets: {totalPackets.toLocaleString()}</span>
          <span>Alerts: {totalAlerts.toLocaleString()}</span>
        </div>
      </div>

      {/* Right: Controls */}
      <div className="flex items-center gap-2 sm:gap-3 shrink-0">
        {connectionState !== 'connected' && (
          <button
            onClick={onReconnect}
            className="px-2.5 sm:px-3 py-1.5 rounded-lg bg-[var(--bg-elevated)] border border-[var(--border-ui)] font-mono text-xs text-[var(--text-primary)] hover:border-[var(--accent-primary)] transition-colors cursor-pointer"
          >
            Reconnect
          </button>
        )}

        <button
          onClick={onClear}
          aria-label="Clear Buffers"
          title="Clear Buffers"
          className="px-2.5 sm:px-3 py-1.5 rounded-lg bg-[var(--bg-elevated)] border border-[var(--border-subtle)] font-mono text-xs text-[var(--text-secondary)] hover:text-[var(--text-primary)] hover:border-[var(--border-ui)] transition-colors cursor-pointer flex items-center gap-1.5"
        >
          <span aria-hidden="true" className="text-xs">⌫</span>
          <span className="hidden sm:inline">Clear Buffers</span>
        </button>

        <button
          onClick={toggleTheme}
          aria-label={`Switch to ${theme === 'dark' ? 'light' : 'dark'} theme`}
          className="w-9 h-9 rounded-full bg-[var(--bg-elevated)] border border-[var(--border-subtle)] flex items-center justify-center text-[var(--text-secondary)] hover:text-[var(--text-primary)] hover:border-[var(--border-ui)] transition-colors cursor-pointer"
        >
          {theme === 'dark' ? '?' : '?'}
        </button>
      </div>
    </header>
  );
}
