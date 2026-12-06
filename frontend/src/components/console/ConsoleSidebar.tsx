import { NavLink, Link } from 'react-router-dom';
import {
  OverviewIcon,
  TrafficIcon,
  AlertsIcon,
  ExitIcon,
  TopologyIcon,
  EnginesIcon,
  ReplayIcon,
  EvaluationIcon,
} from '@/components/common/Icons';

interface ConsoleSidebarProps {
  collapsed: boolean;
  onToggleCollapse: () => void;
}

export function ConsoleSidebar({ collapsed, onToggleCollapse }: ConsoleSidebarProps) {
  const activeNavClass = ({ isActive }: { isActive: boolean }) =>
    `flex items-center gap-3 px-3.5 py-2.5 rounded-xl font-mono text-xs transition-colors no-underline ${
      isActive
        ? 'bg-[var(--accent-primary)] text-[#0B0E14] font-bold shadow-sm'
        : 'text-[var(--text-secondary)] hover:text-[var(--text-primary)] hover:bg-[var(--bg-elevated)]'
    }`;

  return (
    <aside
      className={`hidden sm:flex flex-col justify-between transition-all duration-300 border-r border-[var(--border-subtle)] bg-[var(--bg-surface)] ${
        collapsed ? 'w-16' : 'w-64'
      }`}
    >
      <div>
        {/* Header */}
        <div className="h-16 px-4 border-b border-[var(--border-subtle)] flex items-center justify-between">
          {!collapsed && (
            <Link to="/" className="flex items-center gap-2 no-underline">
              <div className="w-6 h-6 rounded bg-[var(--accent-primary)] text-[#0B0E14] flex items-center justify-center font-mono font-bold text-[10px]">
                MB
              </div>
              <span className="font-display font-bold text-xs tracking-tight text-[var(--text-primary)]">
                MODBUS.IDS
              </span>
            </Link>
          )}

          <button
            onClick={onToggleCollapse}
            aria-label={collapsed ? 'Expand sidebar' : 'Collapse sidebar'}
            className="w-8 h-8 mx-auto rounded-lg bg-[var(--bg-elevated)] border border-[var(--border-subtle)] flex items-center justify-center text-[var(--text-secondary)] hover:text-[var(--text-primary)] transition-colors cursor-pointer"
          >
            {collapsed ? '→' : '←'}
          </button>
        </div>

        {/* Navigation Items */}
        <nav className="p-3 space-y-1.5">
          <div className={`px-2 py-1 text-[10px] font-mono uppercase text-[var(--text-muted)] font-semibold ${collapsed ? 'hidden' : 'block'}`}>
            Operations
          </div>

          <NavLink to="/console" end className={activeNavClass}>
            <OverviewIcon className="w-4 h-4 shrink-0" />
            {!collapsed && <span>Overview</span>}
          </NavLink>

          <NavLink to="/console/traffic" className={activeNavClass}>
            <TrafficIcon className="w-4 h-4 shrink-0" />
            {!collapsed && <span>Live Traffic</span>}
          </NavLink>

          <NavLink to="/console/alerts" className={activeNavClass}>
            <AlertsIcon className="w-4 h-4 shrink-0" />
            {!collapsed && <span>Alerts</span>}
          </NavLink>

          <div className={`pt-4 px-2 py-1 text-[10px] font-mono uppercase text-[var(--text-muted)] font-semibold ${collapsed ? 'hidden' : 'block'}`}>
            Analysis (Coming Soon)
          </div>

          {[
            { label: 'Topology', Icon: TopologyIcon },
            { label: 'Engines', Icon: EnginesIcon },
            { label: 'Replay', Icon: ReplayIcon },
            { label: 'Evaluation', Icon: EvaluationIcon },
          ].map((item, idx) => (
            <div
              key={idx}
              className={`flex items-center gap-3 px-3.5 py-2.5 rounded-xl font-mono text-xs text-[var(--text-muted)] opacity-50 cursor-not-allowed ${
                collapsed ? 'justify-center' : ''
              }`}
              title={`${item.label} (Coming Soon)`}
            >
              <item.Icon className="w-4 h-4 shrink-0" />
              {!collapsed && (
                <div className="flex items-center justify-between w-full">
                  <span>{item.label}</span>
                  <span className="text-[9px] px-1.5 py-0.5 rounded bg-[var(--bg-elevated)] border border-[var(--border-subtle)]">
                    SOON
                  </span>
                </div>
              )}
            </div>
          ))}
        </nav>
      </div>

      {/* Footer */}
      <div className="p-3 border-t border-[var(--border-subtle)]">
        <Link
          to="/"
          className={`flex items-center gap-2 px-3.5 py-2.5 rounded-xl font-mono text-xs text-[var(--text-secondary)] hover:text-[var(--text-primary)] hover:bg-[var(--bg-elevated)] transition-colors no-underline ${
            collapsed ? 'justify-center' : ''
          }`}
        >
          <ExitIcon className="w-4 h-4 shrink-0" />
          {!collapsed && <span>Exit to Landing</span>}
        </Link>
      </div>
    </aside>
  );
}
