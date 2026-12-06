import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { renderHook, act } from '@testing-library/react';
import { useStream, isValidPacket, isValidAlert, resolveStreamUrl } from './useStream';

// Mock WebSocket
class MockWebSocket {
  static instances: MockWebSocket[] = [];
  url: string;
  readyState: number = WebSocket.CONNECTING;
  onopen: (() => void) | null = null;
  onmessage: ((event: { data: string }) => void) | null = null;
  onerror: (() => void) | null = null;
  onclose: (() => void) | null = null;

  constructor(url: string) {
    this.url = url;
    MockWebSocket.instances.push(this);
  }

  open() {
    this.readyState = WebSocket.OPEN;
    this.onopen?.();
  }

  sendServerMessage(data: unknown) {
    this.onmessage?.({ data: JSON.stringify(data) });
  }

  sendRawMessage(raw: string) {
    this.onmessage?.({ data: raw });
  }

  close() {
    this.readyState = WebSocket.CLOSED;
    this.onclose?.();
  }

  error() {
    this.onerror?.();
  }
}

describe('useStream Hook & Validation', () => {
  beforeEach(() => {
    MockWebSocket.instances = [];
    vi.stubGlobal('WebSocket', MockWebSocket);
  });

  afterEach(() => {
    vi.unstubAllGlobals();
    vi.restoreAllMocks();
  });

  describe('Validation Functions', () => {
    it('validates correct ModbusPacket structure', () => {
      const valid = {
        timestamp: 1731000000.5,
        src_ip: '192.168.1.10',
        dst_ip: '192.168.1.50',
        src_port: 45000,
        dst_port: 502,
        transaction_id: 1,
        unit_id: 1,
        function_code: 3,
        is_request: true,
        is_exception: false,
        payload_len: 6,
      };
      expect(isValidPacket(valid)).toBe(true);
      expect(isValidPacket(null)).toBe(false);
      expect(isValidPacket({})).toBe(false);
      expect(isValidPacket({ src_ip: '192.168.1.1' })).toBe(false);
    });

    it('validates correct Alert structure', () => {
      const valid = {
        id: 'alert-001',
        timestamp: 1731000000.5,
        severity: 'high',
        attack_type: 'unauthorized_write_burst',
        confidence: 0.95,
      };
      expect(isValidAlert(valid)).toBe(true);
      expect(isValidAlert(null)).toBe(false);
      expect(isValidAlert({})).toBe(false);
    });
  });

  describe('Stream Hook State & Ring Buffers', () => {
    it('initiates connection and transitions to connected on open', () => {
      const { result } = renderHook(() => useStream({ autoConnect: true }));
      expect(result.current.connectionState).toBe('connecting');

      const wsInstance = MockWebSocket.instances[0];
      expect(wsInstance).toBeDefined();

      act(() => {
        wsInstance.open();
      });

      expect(result.current.connectionState).toBe('connected');
    });

    it('receives packet messages and maintains max ring buffer size', () => {
      const maxPackets = 5;
      const { result } = renderHook(() => useStream({ maxPackets }));

      const ws = MockWebSocket.instances[0];
      act(() => {
        ws.open();
      });

      // Send 10 packets into ring buffer of size 5
      for (let i = 1; i <= 10; i++) {
        act(() => {
          ws.sendServerMessage({
            type: 'packet',
            timestamp: 1731000000 + i,
            payload: {
              timestamp: 1731000000 + i,
              src_ip: `192.168.1.${i}`,
              dst_ip: '192.168.1.50',
              src_port: 45000,
              dst_port: 502,
              transaction_id: i,
              unit_id: 1,
              function_code: 3,
              is_request: true,
              is_exception: false,
              payload_len: 6,
              is_mock: true,
            },
            is_mock: true,
          });
        });
      }

      expect(result.current.packets.length).toBe(5);
      expect(result.current.totalPacketsReceived).toBe(10);
      expect(result.current.isMock).toBe(true);
      // Newest packet should be at the front
      expect(result.current.packets[0].transaction_id).toBe(10);
    });

    it('receives alert messages and detects mock badge flag', () => {
      const { result } = renderHook(() => useStream());
      const ws = MockWebSocket.instances[0];
      act(() => {
        ws.open();
      });

      act(() => {
        ws.sendServerMessage({
          type: 'alert',
          timestamp: 1731000000,
          payload: {
            id: 'alt-999',
            timestamp: 1731000000,
            severity: 'critical',
            attack_type: 'device_spoofing',
            confidence: 0.99,
            is_mock: true,
          },
          is_mock: true,
        });
      });

      expect(result.current.alerts.length).toBe(1);
      expect(result.current.alerts[0].id).toBe('alt-999');
      expect(result.current.isMock).toBe(true);
    });

    it('never crashes on malformed JSON or invalid envelope schema', () => {
      const { result } = renderHook(() => useStream());
      const ws = MockWebSocket.instances[0];
      act(() => {
        ws.open();
      });

      // Send non-JSON string
      expect(() => {
        act(() => {
          ws.sendRawMessage('{{{invalid json');
        });
      }).not.toThrow();

      // Send invalid message shape
      expect(() => {
        act(() => {
          ws.sendServerMessage({ type: 'packet', payload: { corrupt: true } });
        });
      }).not.toThrow();

      // Buffer should remain empty and uncorrupted
      expect(result.current.packets.length).toBe(0);
      expect(result.current.alerts.length).toBe(0);
    });
  });

  describe('resolveStreamUrl Security & Environment Boundaries', () => {
    it('defaults to ws://127.0.0.1:8000/ws/stream when no config is provided', () => {
      const url = resolveStreamUrl(undefined, '', { DEV: false });
      expect(url).toBe('ws://127.0.0.1:8000/ws/stream');
    });

    it('respects VITE_WS_URL environment variable when set', () => {
      const url = resolveStreamUrl(undefined, '', {
        DEV: false,
        VITE_WS_URL: 'ws://127.0.0.1:9000/custom/ws',
      });
      expect(url).toBe('ws://127.0.0.1:9000/custom/ws');
    });

    it('refuses ?ws= override in production builds without QA flag', () => {
      const url = resolveStreamUrl(
        undefined,
        '?ws=ws://127.0.0.1:8765/ws/stream',
        { DEV: false }
      );
      expect(url).toBe('ws://127.0.0.1:8000/ws/stream');
    });

    it('refuses non-local hosts even when QA flag is set', () => {
      const url = resolveStreamUrl(
        undefined,
        '?ws=ws://malicious.attacker.io:8000/ws/stream',
        { DEV: false, VITE_ALLOW_WS_OVERRIDE: 'true' }
      );
      expect(url).toBe('ws://127.0.0.1:8000/ws/stream');
    });

    it('accepts loopback ?ws= override when VITE_ALLOW_WS_OVERRIDE is true (QA build)', () => {
      const url = resolveStreamUrl(
        undefined,
        '?ws=ws://127.0.0.1:8765/ws/stream',
        { DEV: false, VITE_ALLOW_WS_OVERRIDE: 'true' }
      );
      expect(url).toBe('ws://127.0.0.1:8765/ws/stream');
    });

    it('accepts localhost ?ws= override when in DEV mode', () => {
      const url = resolveStreamUrl(
        undefined,
        '?ws=ws://localhost:8765/ws/stream',
        { DEV: true }
      );
      expect(url).toBe('ws://localhost:8765/ws/stream');
    });
  });
});
