import { useState } from 'react';

const SCENARIOS = [
  { value: 'normal', label: 'Normal Baseline' },
  { value: 'brute_force', label: 'Brute Force (SSH / Web)' },
  { value: 'port_scan', label: 'Port Scan Discovery' },
  { value: 'dos_flood', label: 'DoS / Flood Burst' },
  { value: 'data_exfil', label: 'Data Exfiltration' },
  { value: 'web_attack', label: 'Web Attack (SQLi / XSS / Traversal)' },
  { value: 'mixed', label: 'Mixed Multi-Stage Demo' },
];

export default function SimulatorPanel({
  simStatus,
  onStart,
  onStop,
  onReset,
  busy = false,
  error = '',
  autoBlockCritical,
  onToggleAutoBlock,
}) {
  const [scenario, setScenario] = useState('mixed');
  const [intensity, setIntensity] = useState(3);

  const running = Boolean(simStatus?.running);

  return (
    <section
      aria-label="Attack simulator control panel"
      className="soc-panel rounded-xl px-4 py-3.5"
    >
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="flex items-center gap-2.5">
          <div className="w-8 h-8 rounded-lg bg-cyan-500/15 border border-cyan-500/35 flex items-center justify-center text-cyan-300">
            <svg className="w-4 h-4" fill="none" viewBox="0 0 24 24" stroke="currentColor" strokeWidth={1.8}>
              <path strokeLinecap="round" strokeLinejoin="round" d="M13 10V3L4 14h7v7l9-11h-7z" />
            </svg>
          </div>
          <div>
            <h2 className="text-xs font-semibold uppercase tracking-[0.14em] text-slate-200">
              Attack Simulator
            </h2>
            <p className="text-[11px] font-mono text-slate-500">
              {running
                ? `Active: ${simStatus.scenario} · intensity ${simStatus.intensity} · ${simStatus.events_generated ?? 0} evts`
                : 'Idle · Ready to generate safe synthetic traffic'}
            </p>
          </div>
        </div>

        <div className="flex flex-wrap items-center gap-2.5">
          <label className="flex items-center gap-2 text-xs text-slate-400">
            <span className="sr-only">Scenario</span>
            <select
              aria-label="Simulation scenario"
              value={scenario}
              onChange={(e) => setScenario(e.target.value)}
              className="rounded-lg border border-slate-700/80 bg-[#070c17] px-2.5 py-1.5 text-xs font-mono text-slate-100 hover:border-cyan-500/50 transition-colors"
            >
              {SCENARIOS.map((s) => (
                <option key={s.value} value={s.value}>
                  {s.label}
                </option>
              ))}
            </select>
          </label>

          <label className="flex items-center gap-2 rounded-lg border border-slate-800 bg-[#070c17] px-2.5 py-1.5 text-xs text-slate-300">
            <span className="font-mono text-[11px] text-slate-400">LVL</span>
            <input
              aria-label="Simulation intensity"
              type="range"
              min={1}
              max={5}
              step={1}
              value={intensity}
              onChange={(e) => setIntensity(Number(e.target.value))}
              className="w-20 accent-cyan-400 cursor-pointer"
            />
            <span className="font-mono text-xs font-bold text-cyan-300 w-3 text-center">
              {intensity}
            </span>
          </label>

          {typeof autoBlockCritical === 'boolean' && onToggleAutoBlock && (
            <button
              type="button"
              role="switch"
              aria-checked={autoBlockCritical}
              disabled={busy}
              onClick={() => onToggleAutoBlock(!autoBlockCritical)}
              title="Automatically block source IPs on critical alerts (simulated)"
              className={`flex items-center gap-2 rounded-lg border px-2.5 py-1.5 text-xs font-mono transition-colors cursor-pointer disabled:opacity-50 ${
                autoBlockCritical
                  ? 'border-red-500/60 bg-red-500/15 text-red-200 critical-glow'
                  : 'border-slate-700/80 bg-[#070c17] text-slate-400 hover:text-slate-200'
              }`}
            >
              <span
                className={`inline-block w-2 h-2 rounded-full ${
                  autoBlockCritical ? 'bg-red-400 animate-pulse' : 'bg-slate-600'
                }`}
              />
              Auto-Block Critical: {autoBlockCritical ? 'ON' : 'OFF'}
            </button>
          )}

          <button
            type="button"
            disabled={busy}
            onClick={() => onStart(scenario, intensity)}
            className="rounded-lg border border-cyan-500/50 bg-cyan-500/15 px-3 py-1.5 text-xs font-semibold text-cyan-200 hover:bg-cyan-500/25 transition-colors cursor-pointer disabled:opacity-50"
          >
            Start
          </button>

          <button
            type="button"
            disabled={busy || !running}
            onClick={onStop}
            className="rounded-lg border border-slate-700 bg-slate-800/80 px-3 py-1.5 text-xs font-semibold text-slate-200 hover:bg-slate-700 transition-colors cursor-pointer disabled:opacity-40"
          >
            Stop
          </button>

          {onReset && (
            <button
              type="button"
              disabled={busy}
              onClick={onReset}
              title="Clear events, alerts, and blocklist for a fresh demo"
              className="rounded-lg border border-slate-700 bg-slate-900 px-3 py-1.5 text-xs font-semibold text-slate-300 hover:border-amber-500/50 hover:text-amber-200 transition-colors cursor-pointer disabled:opacity-40"
            >
              ↺ Reset
            </button>
          )}

          <button
            type="button"
            disabled={busy}
            onClick={() => {
              setScenario('mixed');
              setIntensity(4);
              onStart('mixed', 4);
            }}
            className="rounded-lg bg-gradient-to-r from-cyan-500 to-sky-500 px-3.5 py-1.5 text-xs font-bold text-slate-950 shadow-lg cyan-glow hover:from-cyan-400 hover:to-sky-400 transition-all cursor-pointer disabled:opacity-50"
          >
            ▶ Run Demo
          </button>
        </div>
      </div>

      {error && (
        <div
          role="alert"
          className="mt-2.5 rounded-lg border border-red-500/40 bg-red-950/40 px-3 py-1.5 text-xs text-red-300 font-mono"
        >
          {error}
        </div>
      )}
    </section>
  );
}
