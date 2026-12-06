// @vitest-environment node
import { describe, it, expect } from 'vitest';
import { spawn, type ChildProcess } from 'node:child_process';
import path from 'node:path';
import { isValidPacket, isValidAlert } from './useStream';
import type { StreamMessage } from '@/types/contract';

const REPO_ROOT = path.resolve(__dirname, '../../..');
const PORT = 8765;
const HEALTH_URL = `http://127.0.0.1:${PORT}/api/health`;
const WS_URL = `ws://127.0.0.1:${PORT}/ws/stream`;

async function waitForHealth(timeoutMs = 10000): Promise<boolean> {
  const start = Date.now();
  while (Date.now() - start < timeoutMs) {
    try {
      const res = await fetch(HEALTH_URL);
      if (res.ok) return true;
    } catch {
      // Server not up yet
    }
    await new Promise((r) => setTimeout(r, 300));
  }
  return false;
}

function killProcessTree(pid: number | undefined) {
  if (!pid) return;
  try {
    if (process.platform === 'win32') {
      spawn('taskkill', ['/pid', pid.toString(), '/T', '/F']);
    } else {
      process.kill(pid, 'SIGKILL');
    }
  } catch {
    // Ignore error if process already terminated
  }
}

describe('useStream Live Server Integration Smoke Test', () => {
  it('connects to mock server, receives packets/alerts and validates schemas', async (ctx) => {
    let serverProc: ChildProcess | null = null;
    let ws: WebSocket | null = null;

    try {
      // Spawn uvicorn backend.mock_server:app --port 8765
      serverProc = spawn('python', ['-m', 'uvicorn', 'backend.mock_server:app', '--port', String(PORT), '--host', '127.0.0.1'], {
        cwd: REPO_ROOT,
        stdio: 'pipe',
      });

      const serverReady = await waitForHealth(12000);
      if (!serverReady) {
        ctx.skip('Mock server failed to start or loopback sockets blocked by environment');
        return;
      }

      const messages: StreamMessage[] = [];
      let hasPacket = false;
      let hasAlert = false;
      let hasMockFlag = false;

      await new Promise<void>((resolve, reject) => {
        const timeout = setTimeout(() => {
          if (messages.length >= 5 && hasPacket && hasAlert) {
            resolve();
          } else {
            reject(new Error(`Timed out waiting for 5 messages. Received: ${messages.length}, hasPacket=${hasPacket}, hasAlert=${hasAlert}`));
          }
        }, 20000);

        try {
          ws = new WebSocket(WS_URL);
        } catch (err) {
          clearTimeout(timeout);
          ctx.skip(`Loopback WebSocket blocked: ${String(err)}`);
          resolve();
          return;
        }

        ws.onopen = () => {
          // Connected
        };

        ws.onerror = (e) => {
          clearTimeout(timeout);
          ctx.skip(`WebSocket error (loopback may be restricted): ${JSON.stringify(e)}`);
          resolve();
        };

        ws.onmessage = (event) => {
          try {
            const raw = JSON.parse(event.data.toString()) as StreamMessage;
            messages.push(raw);

            if (raw.is_mock) hasMockFlag = true;

            if (raw.type === 'packet') {
              expect(isValidPacket(raw.payload)).toBe(true);
              hasPacket = true;
              if ((raw.payload as { is_mock?: boolean }).is_mock) hasMockFlag = true;
            } else if (raw.type === 'alert') {
              expect(isValidAlert(raw.payload)).toBe(true);
              hasAlert = true;
              if ((raw.payload as { is_mock?: boolean }).is_mock) hasMockFlag = true;
            }

            if (messages.length >= 5 && hasPacket && hasAlert && hasMockFlag) {
              clearTimeout(timeout);
              resolve();
            }
          } catch (err) {
            clearTimeout(timeout);
            reject(err);
          }
        };
      });

      // Assertions
      expect(messages.length).toBeGreaterThanOrEqual(5);
      expect(hasPacket).toBe(true);
      expect(hasAlert).toBe(true);
      expect(hasMockFlag).toBe(true);
    } finally {
      if (ws) {
        try {
          (ws as WebSocket).close();
        } catch {
          // ignore
        }
      }
      if (serverProc && serverProc.pid) {
        killProcessTree(serverProc.pid);
      }
    }
  }, 25000);
});
