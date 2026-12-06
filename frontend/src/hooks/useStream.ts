import { useState, useEffect, useRef, useCallback } from 'react';
import type { ModbusPacket, Alert, StreamMessage } from '@/types/contract';

export type ConnectionState = 'connecting' | 'connected' | 'disconnected' | 'error';

export interface UseStreamOptions {
  url?: string;
  maxPackets?: number;
  maxAlerts?: number;
  slidingWindowSeconds?: number;
  autoConnect?: boolean;
}

export interface UseStreamReturn {
  connectionState: ConnectionState;
  packets: ModbusPacket[];
  alerts: Alert[];
  packetsPerSecond: number;
  isMock: boolean;
  totalPacketsReceived: number;
  totalAlertsReceived: number;
  reconnectCount: number;
  clearBuffers: () => void;
  reconnect: () => void;
}

const DEFAULT_MAX_PACKETS = 500;
const DEFAULT_MAX_ALERTS = 200;
const DEFAULT_SLIDING_WINDOW_SEC = 5;

/**
 * Validates whether an incoming object conforms to ModbusPacket structure
 */
export function isValidPacket(p: unknown): p is ModbusPacket {
  if (typeof p !== 'object' || p === null) return false;
  const obj = p as Record<string, unknown>;
  return (
    typeof obj.src_ip === 'string' &&
    typeof obj.dst_ip === 'string' &&
    typeof obj.function_code === 'number' &&
    typeof obj.timestamp === 'number'
  );
}

/**
 * Validates whether an incoming object conforms to Alert structure
 */
export function isValidAlert(a: unknown): a is Alert {
  if (typeof a !== 'object' || a === null) return false;
  const obj = a as Record<string, unknown>;
  return (
    typeof obj.id === 'string' &&
    typeof obj.severity === 'string' &&
    typeof obj.attack_type === 'string' &&
    typeof obj.timestamp === 'number'
  );
}

export interface EnvConfig {
  DEV?: boolean;
  VITE_WS_URL?: string;
  VITE_ALLOW_WS_OVERRIDE?: string;
  MODE?: string;
}

/**
 * Resolves the streaming WebSocket endpoint URL with strict security boundaries:
 * 1. Default fallback is ws://127.0.0.1:8000/ws/stream
 * 2. Overridable via VITE_WS_URL environment variable
 * 3. Query string (?ws=...) override is strictly forbidden in production builds;
 *    it is permitted only when DEV is true or VITE_ALLOW_WS_OVERRIDE === 'true' (QA builds),
 *    and only for loopback hosts (127.0.0.1 or localhost). Non-local hosts are rejected.
 */
export function resolveStreamUrl(
  optionsUrl?: string,
  searchString?: string,
  env?: EnvConfig
): string {
  if (optionsUrl) return optionsUrl;

  const activeEnv: EnvConfig =
    env || ((import.meta as unknown as { env?: EnvConfig }).env ?? {});

  const isOverrideAllowed = Boolean(
    activeEnv.DEV ||
    activeEnv.VITE_ALLOW_WS_OVERRIDE === 'true' ||
    activeEnv.MODE === 'qa'
  );

  if (isOverrideAllowed && searchString) {
    try {
      const sp = new URLSearchParams(searchString);
      const wsParam = sp.get('ws');
      if (wsParam) {
        const parsed = new URL(wsParam);
        if (parsed.hostname === '127.0.0.1' || parsed.hostname === 'localhost') {
          return wsParam;
        }
      }
    } catch {
      // Malformed URL, fall through to default
    }
  }

  return activeEnv.VITE_WS_URL || 'ws://127.0.0.1:8000/ws/stream';
}

export function useStream(options: UseStreamOptions = {}): UseStreamReturn {
  const {
    url = resolveStreamUrl(
      options.url,
      typeof window !== 'undefined' ? window.location.search : undefined
    ),
    maxPackets = DEFAULT_MAX_PACKETS,
    maxAlerts = DEFAULT_MAX_ALERTS,
    slidingWindowSeconds = DEFAULT_SLIDING_WINDOW_SEC,
    autoConnect = true,
  } = options;

  const [connectionState, setConnectionState] = useState<ConnectionState>('disconnected');
  const [packets, setPackets] = useState<ModbusPacket[]>([]);
  const [alerts, setAlerts] = useState<Alert[]>([]);
  const [packetsPerSecond, setPacketsPerSecond] = useState<number>(0);
  const [isMock, setIsMock] = useState<boolean>(false);
  const [totalPacketsReceived, setTotalPacketsReceived] = useState<number>(0);
  const [totalAlertsReceived, setTotalAlertsReceived] = useState<number>(0);
  const [reconnectCount, setReconnectCount] = useState<number>(0);

  // References to keep buffers without full re-render on high packet rates
  const wsRef = useRef<WebSocket | null>(null);
  const backoffRef = useRef<number>(1000);
  const reconnectTimeoutRef = useRef<ReturnType<typeof setTimeout> | null>(null);
  const packetTimestampsRef = useRef<number[]>([]);
  const isUnmountedRef = useRef<boolean>(false);

  const clearBuffers = useCallback(() => {
    setPackets([]);
    setAlerts([]);
    packetTimestampsRef.current = [];
    setPacketsPerSecond(0);
  }, []);

  const connect = useCallback(() => {
    if (isUnmountedRef.current) return;
    if (wsRef.current && wsRef.current.readyState === WebSocket.OPEN) return;

    setConnectionState('connecting');

    try {
      const ws = new WebSocket(url);
      wsRef.current = ws;

      ws.onopen = () => {
        if (isUnmountedRef.current) return;
        setConnectionState('connected');
        backoffRef.current = 1000; // Reset backoff on success
      };

      ws.onmessage = (event) => {
        if (isUnmountedRef.current) return;
        try {
          const raw = JSON.parse(event.data);
          const msg = raw as StreamMessage;

          // Check if message envelope indicates mock status
          if (msg.is_mock) {
            setIsMock(true);
          }

          if (msg.type === 'packet' && isValidPacket(msg.payload)) {
            const pkt = msg.payload;
            if (pkt.is_mock) setIsMock(true);

            // Update sliding window timestamps
            const now = Date.now();
            packetTimestampsRef.current.push(now);

            // Ring buffer insertion
            setPackets((prev) => {
              const updated = [pkt, ...prev];
              return updated.length > maxPackets ? updated.slice(0, maxPackets) : updated;
            });
            setTotalPacketsReceived((count) => count + 1);
          } else if (msg.type === 'alert' && isValidAlert(msg.payload)) {
            const al = msg.payload;
            if (al.is_mock) setIsMock(true);

            setAlerts((prev) => {
              const updated = [al, ...prev];
              return updated.length > maxAlerts ? updated.slice(0, maxAlerts) : updated;
            });
            setTotalAlertsReceived((count) => count + 1);
          }
        } catch {
          // Never crash on malformed payloads
        }
      };

      ws.onerror = () => {
        if (isUnmountedRef.current) return;
        setConnectionState('error');
      };

      ws.onclose = () => {
        if (isUnmountedRef.current) return;
        setConnectionState('disconnected');
        wsRef.current = null;

        // Exponential backoff reconnect: 1s, 2s, 4s, 8s, max 10s
        const nextDelay = Math.min(backoffRef.current, 10000);
        backoffRef.current *= 2;
        setReconnectCount((c) => c + 1);

        reconnectTimeoutRef.current = setTimeout(() => {
          connect();
        }, nextDelay);
      };
    } catch {
      setConnectionState('error');
    }
  }, [url, maxPackets, maxAlerts]);

  const reconnect = useCallback(() => {
    if (reconnectTimeoutRef.current) {
      clearTimeout(reconnectTimeoutRef.current);
    }
    if (wsRef.current) {
      wsRef.current.close();
    }
    backoffRef.current = 1000;
    connect();
  }, [connect]);

  // Periodic sliding window calculation for packets/sec
  useEffect(() => {
    const interval = setInterval(() => {
      const now = Date.now();
      const cutoff = now - slidingWindowSeconds * 1000;
      // Filter out timestamps older than sliding window
      packetTimestampsRef.current = packetTimestampsRef.current.filter((ts) => ts >= cutoff);
      const rate = packetTimestampsRef.current.length / slidingWindowSeconds;
      setPacketsPerSecond(rate);
    }, 500);

    return () => clearInterval(interval);
  }, [slidingWindowSeconds]);

  useEffect(() => {
    isUnmountedRef.current = false;
    if (autoConnect) {
      connect();
    }
    return () => {
      isUnmountedRef.current = true;
      if (reconnectTimeoutRef.current) {
        clearTimeout(reconnectTimeoutRef.current);
      }
      if (wsRef.current) {
        wsRef.current.close();
      }
    };
  }, [autoConnect, connect]);

  return {
    connectionState,
    packets,
    alerts,
    packetsPerSecond,
    isMock,
    totalPacketsReceived,
    totalAlertsReceived,
    reconnectCount,
    clearBuffers,
    reconnect,
  };
}
