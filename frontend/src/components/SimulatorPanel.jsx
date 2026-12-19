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
      className="soc-panel rounded-2xl px-4 py-3.5 overflow-hidden"
    >
      <div className="absolute inset-x-0 top-0 h-[1px] bg-gradient-to-r from-transparent via-cyan-400/50 to-transparent" />

      <div className="flex flex-wrap items-center justify-between gap-3">
        {/* Left status identity */}
        <div className="flex items-center gap-3">
          <div
            className={`w-9 h-9 rounded-xl border flex items-center justify-center transition-colors ${
              running
                ? 'bg-cyan-500/20 border-cyan-400/50 text-cyan-300 cyan-glow'
                : 'bg-slate-800/70 border-slate-700/70 text-slate-300'
            }`}
          >
            <svg className="w-4 h-4" fill="none" viewBox="0 0 24 24" stroke="currentColor" strokeWidth={2}>
              <path strokeLinecap="round" strokeLinejoin="round" d="M13 10V3L4 14h7v7l9-11h-7z" />
            </svg>
          </div>
          <div>
            <div className="flex items-center gap-2">
              <h2 className="text-xs font-bold uppercase tracking-[0.15em] text-slate-100">
                Attack Simulator
              </h2>
              {running && (
                <span className="inline-flex items-center gap-1 rounded-full bg-cyan-500/15 border border-cyan-400/35 px-2 py-0.5 font-mono text-[9px] font-bold uppercase tracking-wider text-cyan-300">
                  <span className="w-1.5 h-1.5 rounded-full bg-cyan-400 animate-pulse" />
                  Streaming
                </span>
              )}
            </div>
            <p className="text-[11px] font-mono text-slate-400 mt-0.5">
              {running
                ? `${simStatus.scenario} · intensity ${simStatus.intensity} · ${(simStatus.events_generated ?? 0).toLocaleString()} events`
                : 'Idle · Ready to generate safe synthetic telemetry'}
            </p>
          </div>
        </div>

        {/* Right mission-control toolbar */}
        <div className="flex flex-wrap items-center gap-2">
          <div className="flex flex-wrap items-center gap-2 rounded-xl border border-slate-800/90 bg-[#050a14]/90 p-1">
            <select
              aria-label="Simulation scenario"
              value={scenario}
              onChange={(e) => setScenario(e.target.value)}
              className="rounded-lg border border-transparent bg-slate-900/70 px-2.5 py-1.5 text-xs font-mono text-slate-100 hover:border-cyan-500/40 transition-colors cursor-pointer"
            >
              {SCENARIOS.map((s) => (
                <option key={s.value} value={s.value}>
                  {s.label}
                </option>
              ))}
            </select>

            <label className="flex items-center gap-2 px-2.5 py-1 text-xs text-slate-300">
              <span className="font-mono text-[10px] uppercase tracking-wider text-slate-500">
                Rate
              </span>
              <input
                aria-label="Simulation intensity"
                type="range"
                min={1}
                max={5}
                step={1}
                value={intensity}
                onChange={(e) => setIntensity(Number(e.target.value))}
                className="soc-slider w-20 cursor-pointer"
              />
              <span className="font-mono text-xs font-bold text-cyan-300 w-3 text-center tabular-nums">
                {intensity}
              </span>
            </label>
          </div>

          {typeof autoBlockCritical === 'boolean' && onToggleAutoBlock && (
            <button
              type="button"
              role="switch"
              aria-checked={autoBlockCritical}
              disabled={busy}
              onClick={() => onToggleAutoBlock(!autoBlockCritical)}
              title="Automatically block source IPs on critical alerts (simulated)"
              className={`flex items-center gap-2 rounded-xl border px-3 py-1.5 text-[11px] font-mono font-medium transition-all cursor-pointer disabled:opacity-50 ${
                autoBlockCritical
                  ? 'border-red-500/60 bg-red-500/15 text-red-200 critical-glow'
                  : 'border-slate-800 bg-[#050a14]/90 text-slate-400 hover:border-slate-600 hover:text-slate-200'
              }`}
            >
              <span className="uppercase tracking-wider text-[10px]">Auto-Block</span>
              <span
                className={`relative inline-flex h-4 w-7 items-center rounded-full transition-colors ${
                  autoBlockCritical ? 'bg-red-500' : 'bg-slate-700'
                }`}
              >
                <span
                  className={`inline-block h-3 w-3 transform rounded-full bg-white transition-transform ${
                    autoBlockCritical ? 'translate-x-3.5' : 'translate-x-0.5'
                  }`}
                />
              </span>
            </button>
          )}

          <div className="flex items-center gap-1.5">
            <button
              type="button"
              disabled={busy}
              onClick={() => onStart(scenario, intensity)}
              className="rounded-xl border border-cyan-500/45 bg-cyan-500/12 px-3 py-1.5 text-xs font-semibold text-cyan-200 hover:bg-cyan-500/22 transition-colors cursor-pointer disabled:opacity-50"
            >
              Start
            </button>

            <button
              type="button"
              disabled={busy || !running}
              onClick={onStop}
              className="rounded-xl border border-slate-700/80 bg-slate-800/70 px-3 py-1.5 text-xs font-semibold text-slate-200 hover:bg-slate-700 transition-colors cursor-pointer disabled:opacity-40"
            >
              Stop
            </button>

            {onReset && (
              <button
                type="button"
                disabled={busy}
                onClick={onReset}
                title="Clear events, alerts, and blocklist for a fresh demo"
                className="rounded-xl border border-slate-700/80 bg-slate-900/90 px-2.5 py-1.5 text-xs font-semibold text-slate-300 hover:border-amber-400/50 hover:text-amber-200 transition-colors cursor-pointer disabled:opacity-40"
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
              className="rounded-xl bg-gradient-to-r from-cyan-400 via-sky-400 to-blue-500 px-4 py-1.5 text-xs font-bold text-slate-950 cyan-glow hover:brightness-110 transition-all cursor-pointer disabled:opacity-50"
            >
              ▶ Run Demo
            </button>
          </div>
        </div>
      </div>

      {error && (
        <div
          role="alert"
          className="mt-2.5 rounded-xl border border-red-500/40 bg-red-950/40 px-3 py-2 text-xs text-red-200 font-mono"
        >
          {error}
        </div>
      )}
    </section>
  );
}
