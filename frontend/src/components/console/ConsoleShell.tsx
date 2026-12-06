import { useState } from 'react';
import { Routes, Route, NavLink, Link } from 'react-router-dom';
import { ConsoleSidebar } from './ConsoleSidebar';
import { ConsoleTopBar } from './ConsoleTopBar';
import { ConsoleOverview } from '@/pages/ConsoleOverview';
import { ConsoleTraffic } from '@/pages/ConsoleTraffic';
import { ConsoleAlerts } from '@/pages/ConsoleAlerts';
import { useStream } from '@/hooks/useStream';
import { OverviewIcon, TrafficIcon, AlertsIcon, ExitIcon } from '@/components/common/Icons';

export function ConsoleShell() {
  const [collapsed, setCollapsed] = useState(false);
  const stream = useStream();

  return (
    <div className="min-h-screen flex flex-col sm:flex-row bg-[var(--bg-base)] text-[var(--text-primary)]">
      {/* Desktop/Tablet Sidebar (>= 640px) */}
      <ConsoleSidebar
        collapsed={collapsed}
        onToggleCollapse={() => setCollapsed(!collapsed)}
      />

      {/* Main Panel */}
      <div className="flex-1 flex flex-col min-w-0">
        <ConsoleTopBar
          connectionState={stream.connectionState}
          isMock={stream.isMock}
          totalPackets={stream.totalPacketsReceived}
          totalAlerts={stream.totalAlertsReceived}
          onReconnect={stream.reconnect}
          onClear={stream.clearBuffers}
        />

        <main className="flex-1 p-4 md:p-6 pb-20 sm:pb-6 overflow-y-auto min-w-0">
          <Routes>
            <Route index element={<ConsoleOverview stream={stream} />} />
            <Route path="traffic" element={<ConsoleTraffic stream={stream} />} />
            <Route path="alerts" element={<ConsoleAlerts stream={stream} />} />
          </Routes>
        </main>
      </div>

      {/* Mobile Bottom Navigation Bar (under 640px) */}
      <nav
        aria-label="Mobile Navigation"
        className="sm:hidden fixed bottom-0 left-0 right-0 z-40 bg-[var(--bg-surface)] border-t border-[var(--border-subtle)] h-16 flex items-center justify-around px-2 backdrop-blur-md"
      >
        <NavLink
          to="/console"
          end
          aria-label="Overview Console"
          className={({ isActive }) =>
            `flex flex-col items-center justify-center gap-1 min-w-[44px] min-h-[44px] px-3 py-1 rounded-lg font-mono text-[11px] transition-colors no-underline relative ${
              isActive
                ? 'text-[var(--accent-primary)] font-bold'
                : 'text-[var(--text-secondary)] hover:text-[var(--text-primary)]'
            }`
          }
        >
          {({ isActive }) => (
            <>
              <OverviewIcon className="w-5 h-5 shrink-0" />
              <span>Overview</span>
              {isActive && (
                <span className="w-1.5 h-1.5 rounded-full bg-[var(--accent-primary)] absolute bottom-0.5" aria-hidden="true" />
              )}
            </>
          )}
        </NavLink>

        <NavLink
          to="/console/traffic"
          aria-label="Live Modbus Traffic"
          className={({ isActive }) =>
            `flex flex-col items-center justify-center gap-1 min-w-[44px] min-h-[44px] px-3 py-1 rounded-lg font-mono text-[11px] transition-colors no-underline relative ${
              isActive
                ? 'text-[var(--accent-primary)] font-bold'
                : 'text-[var(--text-secondary)] hover:text-[var(--text-primary)]'
            }`
          }
        >
          {({ isActive }) => (
            <>
              <TrafficIcon className="w-5 h-5 shrink-0" />
              <span>Traffic</span>
              {isActive && (
                <span className="w-1.5 h-1.5 rounded-full bg-[var(--accent-primary)] absolute bottom-0.5" aria-hidden="true" />
              )}
            </>
          )}
        </NavLink>

        <NavLink
          to="/console/alerts"
          aria-label="Security Alerts"
          className={({ isActive }) =>
            `flex flex-col items-center justify-center gap-1 min-w-[44px] min-h-[44px] px-3 py-1 rounded-lg font-mono text-[11px] transition-colors no-underline relative ${
              isActive
                ? 'text-[var(--accent-primary)] font-bold'
                : 'text-[var(--text-secondary)] hover:text-[var(--text-primary)]'
            }`
          }
        >
          {({ isActive }) => (
            <>
              <AlertsIcon className="w-5 h-5 shrink-0" />
              <span>Alerts</span>
              {isActive && (
                <span className="w-1.5 h-1.5 rounded-full bg-[var(--accent-primary)] absolute bottom-0.5" aria-hidden="true" />
              )}
            </>
          )}
        </NavLink>

        <Link
          to="/"
          aria-label="Exit Console to Landing Page"
          className="flex flex-col items-center justify-center gap-1 min-w-[44px] min-h-[44px] px-3 py-1 rounded-lg font-mono text-[11px] text-[var(--text-muted)] hover:text-[var(--text-primary)] transition-colors no-underline"
        >
          <ExitIcon className="w-5 h-5 shrink-0" />
          <span>Exit</span>
        </Link>
      </nav>
    </div>
  );
}
