import { useEffect, useMemo, useRef, useState } from 'react';
import { SEVERITY_STYLES, formatAttackType } from './utils.js';

export default function CommandPalette({
  open,
  onClose,
  pages,
  alerts,
  simRunning,
  onNavigate,
  onRunDemo,
  onStopSim,
  onReset,
  onToggleSound,
  onInspectAlert,
}) {
  const [query, setQuery] = useState('');
  const inputRef = useRef(null);

  useEffect(() => {
    if (open) {
      setQuery('');
      setTimeout(() => inputRef.current?.focus(), 20);
    }
  }, [open]);

  useEffect(() => {
    if (!open) return;
    const onKey = (e) => {
      if (e.key === 'Escape') onClose();
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, [open, onClose]);

  const items = useMemo(() => {
    const q = query.trim().toLowerCase();
    const list = [];

    // Navigation commands
    for (const p of pages || []) {
      list.push({
        id: `nav-${p.id}`,
        group: 'Navigate',
        title: `Go to ${p.label}`,
        subtitle: p.subtitle,
        run: () => onNavigate(p.id),
      });
    }

    // Simulator & utility actions
    list.push({
      id: 'act-demo',
      group: 'Action',
      title: simRunning ? 'Stop Running Simulation' : 'Run Mixed Demo (Intensity 4)',
      subtitle: simRunning ? 'POST /api/simulate/stop' : 'POST /api/simulate/start',
      run: () => (simRunning ? onStopSim() : onRunDemo()),
    });
    list.push({
      id: 'act-reset',
      group: 'Action',
      title: 'Reset Demo Data',
      subtitle: 'Clear events, alerts, blocklist & audit log',
      run: () => onReset(),
    });
    list.push({
      id: 'act-sound',
      group: 'Action',
      title: 'Toggle Alert Sound Chime',
      subtitle: 'Mute or unmute Web Audio alert notifications',
      run: () => onToggleSound(),
    });

    // Quick jump to recent alerts / IPs
    for (const a of (alerts || []).slice(0, 12)) {
      const sev = SEVERITY_STYLES[a.severity]?.label || a.severity;
      list.push({
        id: `alt-${a.id}`,
        group: 'Alert / IP',
        title: `${a.src_ip} — ${formatAttackType(a.attack_type)}`,
        subtitle: `${sev} · Risk ${a.risk_score}/100 · ${a.mitre?.technique_id || ''}`,
        run: () => onInspectAlert(a),
      });
    }

    if (!q) return list;
    return list.filter((item) =>
      `${item.group} ${item.title} ${item.subtitle}`.toLowerCase().includes(q),
    );
  }, [query, pages, alerts, simRunning, onNavigate, onRunDemo, onStopSim, onReset, onToggleSound, onInspectAlert]);

  if (!open) return null;

  return (
    <div
      className="fixed inset-0 z-50 flex items-start justify-center pt-20 px-4 bg-black/70 backdrop-blur-xs"
      role="dialog"
      aria-modal="true"
      aria-label="Quick command palette"
      onClick={(e) => {
        if (e.target === e.currentTarget) onClose();
      }}
    >
      <div className="soc-panel w-full max-w-xl rounded-2xl border border-cyan-500/35 bg-[#070d1a] shadow-2xl overflow-hidden animate-page-in">
        <div className="flex items-center gap-2.5 border-b border-slate-800 px-4 py-3">
          <span className="font-mono text-xs text-cyan-400">⌘K</span>
          <input
            ref={inputRef}
            type="text"
            placeholder="Jump to page, IP, alert, or action…"
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            onKeyDown={(e) => {
              if (e.key === 'Enter' && items.length > 0) {
                e.preventDefault();
                items[0].run();
                onClose();
              }
            }}
            className="flex-1 bg-transparent text-sm text-slate-100 placeholder:text-slate-500 focus:outline-none"
          />
          <kbd className="rounded border border-slate-700 bg-slate-900 px-1.5 py-0.5 font-mono text-[10px] text-slate-400">
            ESC
          </kbd>
        </div>

        <div className="soc-scroll max-h-80 overflow-y-auto divide-y divide-slate-800/50">
          {items.length === 0 ? (
            <div className="p-6 text-center text-xs font-mono text-slate-500">
              No matching commands or IPs.
            </div>
          ) : (
            items.map((item) => (
              <button
                key={item.id}
                type="button"
                onClick={() => {
                  item.run();
                  onClose();
                }}
                className="w-full px-4 py-2.5 text-left flex items-center justify-between gap-3 hover:bg-cyan-500/10 transition-colors cursor-pointer"
              >
                <div className="min-w-0">
                  <div className="text-sm font-medium text-slate-100 truncate">
                    {item.title}
                  </div>
                  <div className="text-xs font-mono text-slate-400 truncate">
                    {item.subtitle}
                  </div>
                </div>
                <span className="shrink-0 rounded border border-slate-700/80 bg-slate-900 px-2 py-0.5 font-mono text-[10px] uppercase text-cyan-300">
                  {item.group}
                </span>
              </button>
            ))
          )}
        </div>
      </div>
    </div>
  );
}
