import { useEffect, useState } from 'react';
import {
  addAllowlistIp,
  getAllowlist,
  getRuleSettings,
  removeAllowlistIp,
  updateRuleSettings,
} from '../api.js';
import { formatTime } from './utils.js';

const RULE_FIELDS = [
  {
    key: 'brute_force_min_failed',
    label: 'Brute Force Threshold',
    hint: 'Failed logins per IP in 60s',
    path: (c) => c?.brute_force?.min_failed_logins ?? 5,
    min: 2,
    max: 30,
    step: 1,
    unit: 'fails',
  },
  {
    key: 'port_scan_min_ports',
    label: 'Port Scan Threshold',
    hint: 'Distinct ports per IP in 30s',
    path: (c) => c?.port_scan?.min_distinct_ports ?? 10,
    min: 3,
    max: 50,
    step: 1,
    unit: 'ports',
  },
  {
    key: 'dos_min_requests_per_src',
    label: 'DoS Flood Rate',
    hint: 'Requests per IP in 10s',
    path: (c) => c?.dos_flood?.min_requests_per_src ?? 100,
    min: 20,
    max: 500,
    step: 10,
    unit: 'reqs',
  },
  {
    key: 'data_exfil_bytes_threshold',
    label: 'Exfil Single Spike',
    hint: 'Outbound bytes per event',
    path: (c) => c?.data_exfil?.bytes_out_threshold ?? 150000,
    min: 20000,
    max: 1000000,
    step: 10000,
    unit: 'B',
  },
  {
    key: 'data_exfil_cumulative_threshold',
    label: 'Exfil Cumulative (60s)',
    hint: 'Summed outbound bytes',
    path: (c) => c?.data_exfil?.cumulative_bytes_threshold ?? 250000,
    min: 50000,
    max: 2000000,
    step: 25000,
    unit: 'B',
  },
  {
    key: 'dns_min_label_length',
    label: 'DNS Tunnel Label Len',
    hint: 'Leftmost subdomain chars',
    path: (c) => c?.dns_tunneling?.min_label_length ?? 36,
    min: 16,
    max: 80,
    step: 2,
    unit: 'chars',
  },
  {
    key: 'c2_min_connections',
    label: 'C2 Beaconing Count',
    hint: 'Periodic hits in 120s',
    path: (c) => c?.c2_beaconing?.min_connections ?? 6,
    min: 3,
    max: 25,
    step: 1,
    unit: 'hits',
  },
];

export default function SettingsPanel({ onChanged }) {
  const [config, setConfig] = useState(null);
  const [draft, setDraft] = useState({});
  const [allowlist, setAllowlist] = useState([]);
  const [newIp, setNewIp] = useState('');
  const [newNote, setNewNote] = useState('');
  const [busy, setBusy] = useState(false);
  const [message, setMessage] = useState('');
  const [error, setError] = useState('');

  const loadAll = async () => {
    try {
      const [rules, list] = await Promise.all([getRuleSettings(), getAllowlist()]);
      setConfig(rules);
      const initial = {};
      for (const f of RULE_FIELDS) initial[f.key] = f.path(rules);
      setDraft(initial);
      setAllowlist(Array.isArray(list) ? list : []);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to load settings');
    }
  };

  useEffect(() => {
    loadAll();
  }, []);

  const handleSaveRules = async (e) => {
    e.preventDefault();
    setBusy(true);
    setMessage('');
    setError('');
    try {
      const payload = {};
      for (const f of RULE_FIELDS) payload[f.key] = Number(draft[f.key]);
      const updated = await updateRuleSettings(payload);
      setConfig(updated);
      setMessage('Live rule thresholds updated and logged to audit trail.');
      if (onChanged) onChanged();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to update rules');
    } finally {
      setBusy(false);
    }
  };

  const handleAddAllowlist = async (e) => {
    e.preventDefault();
    if (!newIp.trim()) return;
    setBusy(true);
    setMessage('');
    setError('');
    try {
      await addAllowlistIp(newIp.trim(), newNote.trim() || 'Trusted internal host');
      setNewIp('');
      setNewNote('');
      const list = await getAllowlist();
      setAllowlist(list);
      setMessage('Trusted IP added to allowlist.');
      if (onChanged) onChanged();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to add allowlist IP');
    } finally {
      setBusy(false);
    }
  };

  const handleRemoveAllowlist = async (ip) => {
    setBusy(true);
    setMessage('');
    setError('');
    try {
      await removeAllowlistIp(ip);
      const list = await getAllowlist();
      setAllowlist(list);
      setMessage(`Removed ${ip} from allowlist.`);
      if (onChanged) onChanged();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to remove IP');
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="grid grid-cols-1 xl:grid-cols-12 gap-4">
      {/* Live Rule Threshold Tuning */}
      <section aria-label="Live detection rule tuning" className="soc-panel rounded-2xl p-5 xl:col-span-7 overflow-hidden">
        <div className="absolute inset-x-0 top-0 h-[1px] bg-gradient-to-r from-cyan-400/60 via-sky-400/25 to-transparent" />
        <div className="flex items-start justify-between gap-2 mb-4">
          <div>
            <h2 className="text-xs font-bold uppercase tracking-[0.15em] text-slate-100">
              Live Rule Thresholds
            </h2>
            <p className="text-[11px] font-mono text-slate-400 mt-0.5">
              Tune detection sensitivity at runtime without restarting the backend.
            </p>
          </div>
          <span className="rounded-full border border-cyan-500/35 bg-cyan-500/10 px-2.5 py-0.5 font-mono text-[10px] text-cyan-300">
            Hot-reload
          </span>
        </div>

        <form onSubmit={handleSaveRules} className="space-y-4">
          <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
            {RULE_FIELDS.map((field) => (
              <div
                key={field.key}
                className="rounded-xl border border-slate-800/90 bg-[#050b16]/85 px-3.5 py-3 space-y-2"
              >
                <div className="flex items-baseline justify-between gap-2">
                  <span className="text-xs font-semibold text-slate-200">{field.label}</span>
                  <span className="font-mono text-xs font-bold text-cyan-300 tabular-nums">
                    {Number(draft[field.key] ?? 0).toLocaleString()} {field.unit}
                  </span>
                </div>
                <input
                  type="range"
                  min={field.min}
                  max={field.max}
                  step={field.step}
                  value={draft[field.key] ?? field.min}
                  onChange={(e) =>
                    setDraft((prev) => ({ ...prev, [field.key]: Number(e.target.value) }))
                  }
                  className="soc-slider w-full"
                />
                <div className="flex items-center justify-between text-[10px] font-mono text-slate-500">
                  <span>{field.hint}</span>
                  <span>
                    {field.min.toLocaleString()}–{field.max.toLocaleString()}
                  </span>
                </div>
              </div>
            ))}
          </div>

          <div className="flex flex-wrap items-center justify-between gap-2 pt-2 border-t border-slate-800/80">
            <span className="text-[11px] font-mono text-slate-500">
              All threshold updates are recorded in the Audit Log.
            </span>
            <button
              type="submit"
              disabled={busy || !config}
              className="rounded-xl bg-gradient-to-r from-cyan-400 to-sky-500 px-4 py-2 text-xs font-bold text-slate-950 cyan-glow hover:brightness-110 transition-all cursor-pointer disabled:opacity-50"
            >
              {busy ? 'Saving…' : 'Apply Thresholds'}
            </button>
          </div>
        </form>
      </section>

      {/* Trusted IP Allowlist */}
      <section aria-label="Trusted IP allowlist" className="soc-panel rounded-2xl p-5 xl:col-span-5 flex flex-col overflow-hidden">
        <div className="absolute inset-x-0 top-0 h-[1px] bg-gradient-to-r from-emerald-400/60 via-teal-400/25 to-transparent" />
        <div className="flex items-start justify-between gap-2 mb-4">
          <div>
            <h2 className="text-xs font-bold uppercase tracking-[0.15em] text-slate-100">
              Trusted IP Allowlist
            </h2>
            <p className="text-[11px] font-mono text-slate-400 mt-0.5">
              Allowlisted hosts skip alerting &amp; auto-blocking.
            </p>
          </div>
          <span className="rounded-full border border-emerald-500/35 bg-emerald-500/10 px-2.5 py-0.5 font-mono text-[10px] text-emerald-300">
            {allowlist.length} trusted
          </span>
        </div>

        <form onSubmit={handleAddAllowlist} className="space-y-2.5 mb-4">
          <div className="grid grid-cols-1 sm:grid-cols-2 gap-2">
            <input
              type="text"
              placeholder="e.g. 10.0.0.25"
              value={newIp}
              onChange={(e) => setNewIp(e.target.value)}
              className="rounded-lg border border-slate-700/80 bg-[#050b16] px-3 py-2 text-xs font-mono text-slate-100 placeholder:text-slate-600"
            />
            <input
              type="text"
              placeholder="Note (e.g. Backup server)"
              value={newNote}
              onChange={(e) => setNewNote(e.target.value)}
              className="rounded-lg border border-slate-700/80 bg-[#050b16] px-3 py-2 text-xs text-slate-100 placeholder:text-slate-600"
            />
          </div>
          <button
            type="submit"
            disabled={busy || !newIp.trim()}
            className="w-full rounded-lg border border-emerald-500/45 bg-emerald-500/15 px-3 py-2 text-xs font-semibold text-emerald-200 hover:bg-emerald-500/25 transition-colors cursor-pointer disabled:opacity-45"
          >
            + Add Trusted IP
          </button>
        </form>

        <div className="flex-1 soc-scroll overflow-auto max-h-[300px] rounded-xl border border-slate-800/80 bg-[#050b16]/70">
          {allowlist.length === 0 ? (
            <div className="p-8 text-center text-xs font-mono text-slate-500">
              No allowlisted IPs yet. Add internal scanners or backup hosts to suppress noise.
            </div>
          ) : (
            <ul className="divide-y divide-slate-800/60">
              {allowlist.map((entry) => (
                <li key={entry.ip} className="px-3.5 py-2.5 flex items-center justify-between gap-2">
                  <div className="min-w-0">
                    <div className="font-mono text-xs font-semibold text-emerald-300">
                      {entry.ip}
                    </div>
                    <div className="text-[11px] text-slate-400 truncate">
                      {entry.note} · {formatTime(entry.added_at)}
                    </div>
                  </div>
                  <button
                    type="button"
                    disabled={busy}
                    onClick={() => handleRemoveAllowlist(entry.ip)}
                    className="rounded-md border border-slate-700 bg-slate-800 px-2.5 py-1 text-[10px] font-mono text-slate-200 hover:border-red-400/60 hover:text-red-300 transition-colors cursor-pointer"
                  >
                    Remove
                  </button>
                </li>
              ))}
            </ul>
          )}
        </div>
      </section>

      {(message || error) && (
        <div
          role={error ? 'alert' : 'status'}
          className={`xl:col-span-12 rounded-xl border px-4 py-2.5 text-xs font-mono ${
            error
              ? 'border-red-500/45 bg-red-950/35 text-red-200'
              : 'border-emerald-500/40 bg-emerald-950/30 text-emerald-200'
          }`}
        >
          {error || message}
        </div>
      )}
    </div>
  );
}
