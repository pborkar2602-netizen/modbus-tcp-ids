export function Footer() {
  return (
    <footer className="border-t border-[var(--border-subtle)] bg-[var(--bg-base)] py-12 px-6">
      <div className="max-w-[1280px] mx-auto flex flex-col md:flex-row items-center justify-between gap-6">
        <div className="flex flex-col items-center md:items-start gap-1">
          <div className="font-display font-semibold text-sm text-[var(--text-primary)]">
            AI-Driven Modbus TCP Anomaly Detection & Mitigation
          </div>
          <div className="font-mono text-xs text-[var(--text-muted)]">
            Academic Research Implementation  Aligned with ISO 9241 & WCAG 2.1 AA
          </div>
        </div>

        <div className="flex items-center gap-6 font-mono text-xs text-[var(--text-secondary)]">
          <span>Port 502 / TCP</span>
          <span>Fast PCAP Engine</span>
          <span>Zero Runtime CDN</span>
        </div>
      </div>
    </footer>
  );
}
