import type { UseStreamReturn } from '@/hooks/useStream';

export function ConsoleAlerts({ stream }: { stream: UseStreamReturn }) {
  const { alerts } = stream;

  return (
    <div className="space-y-6 min-w-0">
      <div className="flex items-center justify-between">
        <div>
          <h2 className="text-xl font-bold font-display">Active Security Alerts</h2>
          <p className="font-mono text-xs text-[var(--text-muted)]">
            Correlated multi-engine detections ({alerts.length} / 200)
          </p>
        </div>
      </div>

      <div className="space-y-4">
        {alerts.length > 0 ? (
          alerts.map((al) => {
            const sevColor =
              al.severity === 'critical'
                ? 'var(--sev-critical)'
                : al.severity === 'high'
                ? 'var(--sev-high)'
                : al.severity === 'medium'
                ? 'var(--sev-medium)'
                : 'var(--sev-low)';
            const sevIcon =
              al.severity === 'critical'
                ? '[X]'
                : al.severity === 'high'
                ? '[^]'
                : al.severity === 'medium'
                ? '[!]'
                : '[i]';

            return (
              <div
                key={al.id}
                className="p-5 rounded-2xl bg-[var(--bg-surface)] border border-[var(--border-subtle)] space-y-3 font-mono text-xs"
              >
                <div className="flex flex-wrap items-center justify-between gap-2 border-b border-[var(--border-subtle)] pb-3">
                  <div className="flex items-center gap-3">
                    <span
                      className="px-2.5 py-1 rounded-full font-bold uppercase text-[11px]"
                      style={{ color: sevColor, backgroundColor: `${sevColor}15`, border: `1px solid ${sevColor}40` }}
                    >
                      {sevIcon} {al.severity}
                    </span>
                    <span className="font-bold text-sm text-[var(--text-primary)]">
                      {al.attack_type}
                    </span>
                    {al.engines_triggered && al.engines_triggered.length > 0 && (
                      <div className="flex gap-1.5 ml-2">
                        {al.engines_triggered.map((eng) => (
                          <span
                            key={eng}
                            className="px-2 py-0.5 rounded text-[10px] font-mono uppercase bg-[var(--bg-elevated)] border border-[var(--border-subtle)] text-[var(--text-secondary)] font-semibold"
                          >
                            {eng}
                          </span>
                        ))}
                      </div>
                    )}
                  </div>
                  <span className="text-[var(--text-muted)] text-[11px]">ID: {al.id}</span>
                </div>

                <div className="grid grid-cols-1 md:grid-cols-3 gap-3 text-[11px] text-[var(--text-secondary)]">
                  <div>
                    <span className="text-[var(--text-muted)]">Source: </span>
                    <span className="text-[var(--text-primary)] font-semibold">{al.src_ip}</span>
                  </div>
                  <div>
                    <span className="text-[var(--text-muted)]">Target: </span>
                    <span className="text-[var(--text-primary)] font-semibold">{al.dst_ip} (Unit {al.unit_id})</span>
                  </div>
                  <div>
                    <span className="text-[var(--text-muted)]">Confidence: </span>
                    <span className="text-[var(--accent-primary)] font-bold">{(al.confidence * 100).toFixed(0)}%</span>
                    <span className="text-[var(--text-muted)]"> (Risk: {al.risk_score.toFixed(1)})</span>
                  </div>
                </div>

                {al.explanation && (
                  <div className="text-[var(--text-secondary)] bg-[var(--bg-elevated)] p-3 rounded-lg border border-[var(--border-subtle)]">
                    <span className="text-[var(--text-muted)] block font-semibold mb-1">Root Cause Explanation:</span>
                    {al.explanation}
                  </div>
                )}

                {al.evidence && al.evidence.length > 0 && (
                  <div className="text-[var(--text-secondary)] bg-[var(--bg-elevated)] p-3 rounded-lg border border-[var(--border-subtle)]">
                    <span className="text-[var(--text-muted)] block font-semibold mb-1">Empirical Evidence & Physical Invariants:</span>
                    <ul className="list-disc list-inside space-y-1 font-mono text-[11px] text-[var(--accent-primary)]">
                      {al.evidence.map((item, idx) => (
                        <li key={idx} className="break-all">{item}</li>
                      ))}
                    </ul>
                  </div>
                )}

                {al.recommended_action && (
                  <div className="text-[var(--sev-high)] bg-[rgba(251,146,60,0.06)] p-3 rounded-lg border border-[rgba(251,146,60,0.2)]">
                    <span className="block font-semibold mb-1">Recommended Response:</span>
                    {al.recommended_action}
                  </div>
                )}
              </div>
            );
          })
        ) : (
          <div className="py-20 text-center font-mono text-xs text-[var(--text-muted)] italic border border-dashed border-[var(--border-subtle)] rounded-2xl">
            No active threat alerts in ring buffer. Operational baseline nominal.
          </div>
        )}
      </div>
    </div>
  );
}
