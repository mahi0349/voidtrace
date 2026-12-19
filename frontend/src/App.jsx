import { useEffect, useState } from 'react';
import { API_BASE, getHealth } from './api.js';
import { useStream } from './useStream.js';

export default function App() {
  const [health, setHealth] = useState(null);
  const [error, setError] = useState('');
  const { status: wsStatus, lastMessage } = useStream();

  useEffect(() => {
    let active = true;

    async function checkHealth() {
      try {
        const data = await getHealth();
        if (!active) return;
        setHealth(data);
        setError('');
      } catch (err) {
        if (!active) return;
        setHealth(null);
        setError(err instanceof Error ? err.message : 'Unable to reach backend');
      }
    }

    checkHealth();
    const timer = setInterval(checkHealth, 5000);
    return () => {
      active = false;
      clearInterval(timer);
    };
  }, []);

  const isHealthy = health?.status === 'ok';

  return (
    <main className="min-h-screen bg-slate-950 text-slate-100 flex items-center justify-center p-6">
      <div className="w-full max-w-xl rounded-xl border border-slate-800 bg-slate-900/80 p-8 shadow-2xl">
        <div className="flex items-center justify-between gap-4 border-b border-slate-800 pb-5">
          <div>
            <h1 className="text-2xl font-bold tracking-tight text-cyan-400">
              VoidTrace
            </h1>
            <p className="text-sm text-slate-400 mt-1">
              AI-Assisted Network Intrusion Detection &amp; Threat Analysis
            </p>
          </div>
          <span className="rounded-full border border-slate-700 bg-slate-800 px-3 py-1 text-xs font-mono text-slate-300">
            Phase 0
          </span>
        </div>

        <div className="mt-6 space-y-4">
          <div className="flex items-center justify-between rounded-lg border border-slate-800 bg-slate-950/70 px-4 py-3">
            <span className="text-sm text-slate-300">Backend Status</span>
            <span
              className={`font-mono text-sm font-semibold ${
                isHealthy ? 'text-emerald-400' : 'text-rose-400'
              }`}
            >
              {isHealthy ? 'Backend: OK' : 'Backend: Offline'}
            </span>
          </div>

          <div className="flex items-center justify-between rounded-lg border border-slate-800 bg-slate-950/70 px-4 py-3">
            <span className="text-sm text-slate-300">WebSocket Stream</span>
            <span
              className={`font-mono text-sm font-semibold ${
                wsStatus === 'open'
                  ? 'text-emerald-400'
                  : wsStatus === 'connecting'
                    ? 'text-amber-400'
                    : 'text-rose-400'
              }`}
            >
              {wsStatus}
            </span>
          </div>

          <div className="flex items-center justify-between rounded-lg border border-slate-800 bg-slate-950/70 px-4 py-3">
            <span className="text-sm text-slate-300">API Base</span>
            <span className="font-mono text-xs text-slate-400">{API_BASE}</span>
          </div>

          {health && (
            <div className="rounded-lg border border-slate-800 bg-slate-950/70 px-4 py-3 text-xs font-mono text-slate-400">
              <div>service: {health.service}</div>
              <div>gemini_enabled: {String(health.gemini_enabled)}</div>
              <div>last_ws_type: {lastMessage?.type || 'none'}</div>
            </div>
          )}

          {error && (
            <div className="rounded-lg border border-rose-900/60 bg-rose-950/40 px-4 py-3 text-xs text-rose-300">
              {error}
            </div>
          )}
        </div>

        <p className="mt-6 text-xs text-slate-500">
          Safe local simulation only — no real network scanning, sniffing, or
          blocking is performed.
        </p>
      </div>
    </main>
  );
}
