import { useMemo } from 'react';
import type { UseStreamReturn } from '@/hooks/useStream';
import { CountUp } from '@/design/motion-kit';
import {
  AreaChart,
  Area,
  BarChart,
  Bar,
  XAxis,
  YAxis,
  Tooltip,
  ResponsiveContainer,
  CartesianGrid,
} from 'recharts';

interface ConsoleOverviewProps {
  stream: UseStreamReturn;
}

export function ConsoleOverview({ stream }: ConsoleOverviewProps) {
  const { packets, alerts, packetsPerSecond, connectionState } = stream;

  // --------------------------------------------------------------------------
  // KPI Computations (Strict Data Honesty: computed exclusively from stream)
  // --------------------------------------------------------------------------
  const openAlertsCount = useMemo(() => {
    return alerts.filter((a) => a.status === 'open').length;
  }, [alerts]);

  const uniqueSourcesCount = useMemo(() => {
    return new Set(packets.map((p) => p.src_ip)).size;
  }, [packets]);

  const highestSeverity = useMemo(() => {
    if (alerts.length === 0) return 'NOMINAL';
    const severities = alerts.map((a) => a.severity.toLowerCase());
    if (severities.includes('critical')) return 'CRITICAL';
    if (severities.includes('high')) return 'HIGH';
    if (severities.includes('medium')) return 'MEDIUM';
    if (severities.includes('low')) return 'LOW';
    return 'NOMINAL';
  }, [alerts]);

  // --------------------------------------------------------------------------
  // Chart 1: Function Code Histogram
  // --------------------------------------------------------------------------
  const fcData = useMemo(() => {
    if (packets.length === 0) return [];
    const counts: Record<number, number> = {};
    for (const p of packets) {
      counts[p.function_code] = (counts[p.function_code] || 0) + 1;
    }
    return Object.entries(counts)
      .map(([fc, count]) => ({
        fc: `FC ${fc}`,
        count,
      }))
      .sort((a, b) => b.count - a.count);
  }, [packets]);

  // --------------------------------------------------------------------------
  // Chart 2: Recent Packet Ingestion Samples
  // --------------------------------------------------------------------------
  const trafficSeries = useMemo(() => {
    if (packets.length === 0) return [];
    // Take recent 20 packets to show trend
    const recent = packets.slice(0, 20).reverse();
    return recent.map((p, idx) => ({
      idx: idx + 1,
      len: p.payload_len,
      time: new Date(p.timestamp * 1000).toLocaleTimeString([], {
        hour: '2-digit',
        minute: '2-digit',
        second: '2-digit',
      }),
    }));
  }, [packets]);

  return (
    <div className="space-y-6 min-w-0">
      {/* ==================================================================== */}
      {/* 1. KPI CARDS */}
      {/* ==================================================================== */}
      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
        {/* KPI 1: Packets / sec */}
        <div className="p-5 rounded-2xl bg-[var(--bg-surface)] border border-[var(--border-subtle)] flex flex-col justify-between">
          <div className="flex items-center justify-between text-xs text-[var(--text-muted)] font-mono">
            <span>PACKET INGESTION</span>
            <span className="w-2 h-2 rounded-full bg-[var(--accent-primary)]" />
          </div>
          <div className="my-3">
            {packets.length > 0 ? (
              <div className="font-mono text-3xl font-bold text-[var(--text-primary)]">
                <CountUp value={packetsPerSecond} formatter={(v) => v.toFixed(1)} />{' '}
                <span className="text-xs font-normal text-[var(--text-muted)]">p/s</span>
              </div>
            ) : (
              <div className="font-mono text-sm text-[var(--text-muted)] italic">
                {connectionState === 'connecting' ? 'Listening...' : 'No data yet'}
              </div>
            )}
          </div>
          <div className="font-mono text-[11px] text-[var(--text-muted)]">
            Sliding 5s window
          </div>
        </div>

        {/* KPI 2: Open Alerts */}
        <div className="p-5 rounded-2xl bg-[var(--bg-surface)] border border-[var(--border-subtle)] flex flex-col justify-between">
          <div className="flex items-center justify-between text-xs text-[var(--text-muted)] font-mono">
            <span>OPEN ALERTS</span>
            <span
              className={`w-2 h-2 rounded-full ${
                openAlertsCount > 0 ? 'bg-[var(--sev-critical)] animate-pulse' : 'bg-[var(--sev-low)]'
              }`}
            />
          </div>
          <div className="my-3">
            {alerts.length > 0 ? (
              <div className="font-mono text-3xl font-bold text-[var(--sev-critical)]">
                <CountUp value={openAlertsCount} />
              </div>
            ) : (
              <div className="font-mono text-sm text-[var(--text-muted)] italic">
                {connectionState === 'connecting' ? 'Listening...' : 'No alerts yet'}
              </div>
            )}
          </div>
          <div className="font-mono text-[11px] text-[var(--text-muted)]">
            Active threat queue
          </div>
        </div>

        {/* KPI 3: Unique Sources */}
        <div className="p-5 rounded-2xl bg-[var(--bg-surface)] border border-[var(--border-subtle)] flex flex-col justify-between">
          <div className="flex items-center justify-between text-xs text-[var(--text-muted)] font-mono">
            <span>ACTIVE SOURCES</span>
            <span className="w-2 h-2 rounded-full bg-[var(--chart-series-2)]" />
          </div>
          <div className="my-3">
            {packets.length > 0 ? (
              <div className="font-mono text-3xl font-bold text-[var(--text-primary)]">
                <CountUp value={uniqueSourcesCount} />
              </div>
            ) : (
              <div className="font-mono text-sm text-[var(--text-muted)] italic">
                {connectionState === 'connecting' ? 'Listening...' : 'No data yet'}
              </div>
            )}
          </div>
          <div className="font-mono text-[11px] text-[var(--text-muted)]">
            Distinct transmitting IPs
          </div>
        </div>

        {/* KPI 4: Highest Severity */}
        <div className="p-5 rounded-2xl bg-[var(--bg-surface)] border border-[var(--border-subtle)] flex flex-col justify-between">
          <div className="flex items-center justify-between text-xs text-[var(--text-muted)] font-mono">
            <span>SECURITY POSTURE</span>
            <span
              className={`w-2 h-2 rounded-full ${
                highestSeverity === 'CRITICAL'
                  ? 'bg-[var(--sev-critical)]'
                  : highestSeverity === 'HIGH'
                  ? 'bg-[var(--sev-high)]'
                  : highestSeverity === 'MEDIUM'
                  ? 'bg-[var(--sev-medium)]'
                  : 'bg-[var(--sev-low)]'
              }`}
            />
          </div>
          <div className="my-3">
            <div
              className={`font-mono text-2xl font-bold ${
                highestSeverity === 'CRITICAL'
                  ? 'text-[var(--sev-critical)]'
                  : highestSeverity === 'HIGH'
                  ? 'text-[var(--sev-high)]'
                  : highestSeverity === 'MEDIUM'
                  ? 'text-[var(--sev-medium)]'
                  : 'text-[var(--sev-low)]'
              }`}
            >
              {highestSeverity}
            </div>
          </div>
          <div className="font-mono text-[11px] text-[var(--text-muted)]">
            Highest queue severity
          </div>
        </div>
      </div>

      {/* ==================================================================== */}
      {/* 2. CHARTS SECTION */}
      {/* ==================================================================== */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        {/* Chart 1: Payload Size Trend */}
        <div className="p-6 rounded-2xl bg-[var(--bg-surface)] border border-[var(--border-subtle)]">
          <div className="flex items-center justify-between mb-4">
            <div>
              <h3 className="text-sm font-bold font-display">Packet Payload Trend (Bytes)</h3>
              <p className="font-mono text-xs text-[var(--text-muted)]">Recent live frames</p>
            </div>
            <span className="font-mono text-[10px] px-2 py-0.5 rounded bg-[var(--bg-elevated)] text-[var(--accent-primary)]">
              LIVE
            </span>
          </div>

          <div className="h-56 w-full">
            {trafficSeries.length > 0 ? (
              <ResponsiveContainer width="100%" height="100%">
                <AreaChart data={trafficSeries} margin={{ top: 5, right: 10, left: -20, bottom: 0 }}>
                  <CartesianGrid strokeDasharray="3 3" stroke="var(--border-subtle)" />
                  <XAxis dataKey="time" stroke="var(--text-muted)" fontSize={10} tickLine={false} />
                  <YAxis stroke="var(--text-muted)" fontSize={10} tickLine={false} />
                  <Tooltip
                    contentStyle={{
                      backgroundColor: 'var(--bg-elevated)',
                      borderColor: 'var(--border-ui)',
                      fontFamily: 'var(--font-mono)',
                      fontSize: '11px',
                    }}
                  />
                  <Area
                    type="monotone"
                    dataKey="len"
                    stroke="var(--chart-series-1)"
                    strokeWidth={1.5}
                    fill="var(--chart-series-1)"
                    fillOpacity={0.2}
                  />
                </AreaChart>
              </ResponsiveContainer>
            ) : (
              <div className="h-full flex items-center justify-center font-mono text-xs text-[var(--text-muted)] italic">
                No traffic data yet
              </div>
            )}
          </div>
        </div>

        {/* Chart 2: Function Code Distribution */}
        <div className="p-6 rounded-2xl bg-[var(--bg-surface)] border border-[var(--border-subtle)]">
          <div className="flex items-center justify-between mb-4">
            <div>
              <h3 className="text-sm font-bold font-display">Function Code Histogram</h3>
              <p className="font-mono text-xs text-[var(--text-muted)]">Observed command distribution</p>
            </div>
            <span className="font-mono text-[10px] px-2 py-0.5 rounded bg-[var(--bg-elevated)] text-[var(--chart-series-2)]">
              CENSUS
            </span>
          </div>

          <div className="h-56 w-full">
            {fcData.length > 0 ? (
              <ResponsiveContainer width="100%" height="100%">
                <BarChart data={fcData} margin={{ top: 5, right: 10, left: -20, bottom: 0 }}>
                  <CartesianGrid strokeDasharray="3 3" stroke="var(--border-subtle)" />
                  <XAxis dataKey="fc" stroke="var(--text-muted)" fontSize={10} tickLine={false} />
                  <YAxis stroke="var(--text-muted)" fontSize={10} tickLine={false} />
                  <Tooltip
                    contentStyle={{
                      backgroundColor: 'var(--bg-elevated)',
                      borderColor: 'var(--border-ui)',
                      fontFamily: 'var(--font-mono)',
                      fontSize: '11px',
                    }}
                  />
                  <Bar
                    dataKey="count"
                    fill="var(--chart-series-2)"
                    stroke="var(--chart-mark-stroke)"
                    strokeWidth={1.5}
                    radius={[4, 4, 0, 0]}
                  />
                </BarChart>
              </ResponsiveContainer>
            ) : (
              <div className="h-full flex items-center justify-center font-mono text-xs text-[var(--text-muted)] italic">
                No function codes observed yet
              </div>
            )}
          </div>
        </div>
      </div>

      {/* ==================================================================== */}
      {/* 3. LATEST ALERTS STREAM */}
      {/* ==================================================================== */}
      <div className="p-6 rounded-2xl bg-[var(--bg-surface)] border border-[var(--border-subtle)]">
        <div className="flex items-center justify-between mb-4">
          <div>
            <h3 className="text-sm font-bold font-display">Recent Anomaly Queue</h3>
            <p className="font-mono text-xs text-[var(--text-muted)]">Top recent detections in ring buffer</p>
          </div>
          <span className="font-mono text-xs text-[var(--text-muted)]">
            Buffer: {alerts.length} / 200
          </span>
        </div>

        {alerts.length > 0 ? (
          <div className="space-y-2.5">
            {alerts.slice(0, 5).map((al) => {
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
                  className="p-3.5 rounded-xl bg-[var(--bg-elevated)] border border-[var(--border-subtle)] flex flex-col sm:flex-row sm:items-center justify-between gap-2 font-mono text-xs transition-transform hover:translate-x-1"
                >
                  <div className="flex items-center gap-3">
                    <span
                      className="px-2 py-0.5 rounded font-bold uppercase text-[11px]"
                      style={{ color: sevColor, backgroundColor: `${sevColor}15`, border: `1px solid ${sevColor}40` }}
                    >
                      {sevIcon} {al.severity}
                    </span>
                    <span className="font-semibold text-[var(--text-primary)]">
                      {al.attack_type}
                    </span>
                  </div>

                  <div className="flex items-center gap-4 text-[var(--text-muted)] text-[11px]">
                    <span>
                      {al.src_ip} ? {al.dst_ip}
                    </span>
                    <span>Conf: {(al.confidence * 100).toFixed(0)}%</span>
                    <span>{new Date(al.timestamp * 1000).toLocaleTimeString()}</span>
                  </div>
                </div>
              );
            })}
          </div>
        ) : (
          <div className="py-12 text-center font-mono text-xs text-[var(--text-muted)] italic border border-dashed border-[var(--border-subtle)] rounded-xl">
            {connectionState === 'connecting'
              ? 'Listening for incoming alert stream...'
              : 'No alerts triggered yet. System nominal.'}
          </div>
        )}
      </div>
    </div>
  );
}
