import { usePrefersReducedMotion, useTabVisibility } from '@/design/motion-kit';

/**
 * ORIGINAL Animated SVG Industrial OT Network Diagram
 * Demonstrates Modbus TCP client/server topology:
 * SCADA Master -> Inspection Sensor -> PLCs & RTUs
 * Slow node drift, single discrete packet pulse along bus edge every 4s.
 */
export function NetworkGraphic() {
  const prefersReduced = usePrefersReducedMotion();
  const isVisible = useTabVisibility();

  return (
    <div className="relative w-full max-w-xl mx-auto aspect-[16/10] select-none" aria-hidden="true">
      <svg
        viewBox="0 0 640 400"
        className="w-full h-full drop-shadow-lg"
        fill="none"
        xmlns="http://www.w3.org/2000/svg"
      >
        <defs>
          <linearGradient id="edgeGrad" x1="0%" y1="0%" x2="100%" y2="100%">
            <stop offset="0%" stopColor="var(--accent-primary)" stopOpacity="0.4" />
            <stop offset="100%" stopColor="var(--accent-secondary)" stopOpacity="0.2" />
          </linearGradient>

          <filter id="subtleGlow" x="-20%" y="-20%" width="140%" height="140%">
            <feGaussianBlur stdDeviation="3" result="blur" />
            <feComposite in="SourceGraphic" in2="blur" operator="over" />
          </filter>
        </defs>

        {/* Bus Topology Edges */}
        <g stroke="url(#edgeGrad)" strokeWidth="1.5">
          <line x1="140" y1="120" x2="320" y2="200" />
          <line x1="140" y1="280" x2="320" y2="200" />
          <line x1="320" y1="200" x2="500" y2="120" />
          <line x1="320" y1="200" x2="500" y2="280" />
          <line x1="500" y1="120" x2="500" y2="280" strokeDasharray="4 4" strokeOpacity="0.3" />
        </g>

        {/* Travelling Packet Pulse - Exactly 1 pulse every 4.0s */}
        {!prefersReduced && isVisible && (
          <circle r="4" fill="var(--accent-primary)" filter="url(#subtleGlow)">
            <animateMotion
              path="M 140 120 L 320 200 L 500 120"
              dur="4s"
              repeatCount="indefinite"
              calcMode="spline"
              keyTimes="0; 0.5; 1"
              keySplines="0.22 1 0.36 1; 0.22 1 0.36 1"
            />
          </circle>
        )}

        {/* Node 1: SCADA Host */}
        <g className="transition-transform duration-700" style={{ transformOrigin: '140px 120px' }}>
          <circle cx="140" cy="120" r="28" fill="var(--bg-surface)" stroke="var(--border-ui)" strokeWidth="1.5" />
          <circle cx="140" cy="120" r="14" fill="var(--bg-elevated)" />
          <text x="140" y="165" textAnchor="middle" fill="var(--text-secondary)" fontSize="11" fontFamily="var(--font-mono)">
            SCADA Master (192.168.1.10)
          </text>
        </g>

        {/* Node 2: Engineering Station */}
        <g className="transition-transform duration-700" style={{ transformOrigin: '140px 280px' }}>
          <circle cx="140" cy="280" r="24" fill="var(--bg-surface)" stroke="var(--border-subtle)" strokeWidth="1.5" />
          <circle cx="140" cy="280" r="10" fill="var(--bg-elevated)" />
          <text x="140" y="322" textAnchor="middle" fill="var(--text-muted)" fontSize="11" fontFamily="var(--font-mono)">
            Eng. Station (.15)
          </text>
        </g>

        {/* Node 3: Sensor / IDS Gateway (Central Inspector) */}
        <g className="transition-transform duration-700" style={{ transformOrigin: '320px 200px' }}>
          <circle cx="320" cy="200" r="34" fill="var(--bg-surface)" stroke="var(--accent-primary)" strokeWidth="2" filter="url(#subtleGlow)" />
          <circle cx="320" cy="200" r="18" fill="rgba(56, 189, 248, 0.15)" />
          <text x="320" y="196" textAnchor="middle" fill="var(--accent-primary)" fontSize="11" fontWeight="700" fontFamily="var(--font-mono)">
            IDS TAP
          </text>
          <text x="320" y="210" textAnchor="middle" fill="var(--text-primary)" fontSize="10" fontFamily="var(--font-mono)">
            PORT 502
          </text>
          <text x="320" y="252" textAnchor="middle" fill="var(--text-primary)" fontSize="12" fontWeight="600" fontFamily="var(--font-display)">
            Modbus Hybrid Engine
          </text>
        </g>

        {/* Node 4: PLC 1 (Unit 1) */}
        <g className="transition-transform duration-700" style={{ transformOrigin: '500px 120px' }}>
          <circle cx="500" cy="120" r="26" fill="var(--bg-surface)" stroke="var(--border-ui)" strokeWidth="1.5" />
          <rect x="490" y="110" width="20" height="20" rx="3" fill="var(--bg-elevated)" stroke="var(--accent-secondary)" strokeWidth="1" />
          <text x="500" y="165" textAnchor="middle" fill="var(--text-secondary)" fontSize="11" fontFamily="var(--font-mono)">
            Substation PLC 1 (.50)
          </text>
        </g>

        {/* Node 5: PLC 2 (Unit 2) */}
        <g className="transition-transform duration-700" style={{ transformOrigin: '500px 280px' }}>
          <circle cx="500" cy="280" r="26" fill="var(--bg-surface)" stroke="var(--border-ui)" strokeWidth="1.5" />
          <rect x="490" y="270" width="20" height="20" rx="3" fill="var(--bg-elevated)" stroke="var(--accent-secondary)" strokeWidth="1" />
          <text x="500" y="322" textAnchor="middle" fill="var(--text-secondary)" fontSize="11" fontFamily="var(--font-mono)">
            Substation PLC 2 (.51)
          </text>
        </g>
      </svg>
    </div>
  );
}
