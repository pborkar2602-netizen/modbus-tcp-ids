import type { UseStreamReturn } from '@/hooks/useStream';

export function ConsoleTraffic({ stream }: { stream: UseStreamReturn }) {
  const { packets } = stream;

  return (
    <div className="space-y-6 min-w-0">
      <div className="flex items-center justify-between">
        <div>
          <h2 className="text-xl font-bold font-display">Live Modbus Traffic</h2>
          <p className="font-mono text-xs text-[var(--text-muted)]">
            Inspecting port 502 frame captures in FIFO buffer ({packets.length} / 500)
          </p>
        </div>
      </div>

      <div className="rounded-2xl bg-[var(--bg-surface)] border border-[var(--border-subtle)] overflow-hidden min-w-0">
        {packets.length > 0 ? (
          <div data-testid="traffic-table-container" className="overflow-x-auto min-w-0 w-full">
            <table className="w-full min-w-[650px] text-left font-mono text-xs border-collapse">
              <thead>
                <tr className="bg-[var(--bg-elevated)] border-b border-[var(--border-ui)] text-[var(--text-muted)] text-[11px] uppercase tracking-wider">
                  <th className="p-3">Time</th>
                  <th className="p-3">Trans ID</th>
                  <th className="p-3">Source IP:Port</th>
                  <th className="p-3">Destination IP:Port</th>
                  <th className="p-3">Unit</th>
                  <th className="p-3">FC</th>
                  <th className="p-3">Type</th>
                  <th data-testid="last-column-header" className="p-3">Length</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[var(--border-subtle)]">
                {packets.map((p, idx) => (
                  <tr key={idx} className="hover:bg-[rgba(56,189,248,0.04)] transition-colors">
                    <td className="p-3 text-[var(--text-muted)]">
                      {new Date(p.timestamp * 1000).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit', second: '2-digit' })}
                    </td>
                    <td className="p-3 text-[var(--text-primary)] font-semibold">{p.transaction_id}</td>
                    <td className="p-3 text-[var(--text-secondary)]">{p.src_ip}:{p.src_port}</td>
                    <td className="p-3 text-[var(--text-secondary)]">{p.dst_ip}:{p.dst_port}</td>
                    <td className="p-3 text-[var(--accent-primary)] font-bold">{p.unit_id}</td>
                    <td className="p-3">
                      <span className="px-2 py-0.5 rounded bg-[var(--bg-elevated)] border border-[var(--border-subtle)] font-bold text-[var(--text-primary)]">
                        FC {p.function_code}
                      </span>
                    </td>
                    <td className="p-3">
                      {p.is_exception ? (
                        <span className="text-[var(--sev-critical)] font-bold">EXCEPTION</span>
                      ) : p.is_request ? (
                        <span className="text-[var(--accent-primary)]">REQUEST</span>
                      ) : (
                        <span className="text-[var(--sev-low)]">RESPONSE</span>
                      )}
                    </td>
                    <td className="p-3 text-[var(--text-muted)]">{p.payload_len} B</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        ) : (
          <div className="py-16 text-center font-mono text-xs text-[var(--text-muted)] italic">
            No packet frames captured yet. Connect to live stream or start mock generator.
          </div>
        )}
      </div>
    </div>
  );
}
