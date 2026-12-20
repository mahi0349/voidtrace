import { useEffect, useState } from 'react';
import {
  addAlertNote,
  getAlertEvidence,
  getAlertNotes,
  getAlertReportUrl,
  getThreatIntel,
} from '../api.js';
import {
  EVENT_STATUS_STYLES,
  SEVERITY_STYLES,
  STATUS_BADGES,
  formatAttackType,
  formatBytes,
  formatTime,
  sanitizePayload,
} from './utils.js';

function RiskGauge({ score, severity }) {
  const clamped = Math.max(0, Math.min(100, Number(score) || 0));
  const sev = SEVERITY_STYLES[severity] || SEVERITY_STYLES.low;
  const radius = 38;
  const circumference = Math.PI * radius; // semicircle
  const dashOffset = circumference - (clamped / 100) * circumference;

  return (
    <div className="flex flex-col items-center">
      <svg viewBox="0 0 100 58" className="w-36 h-20 overflow-visible" aria-label={`Risk score ${clamped} out of 100`}>
        <path
          d="M 12 50 A 38 38 0 0 1 88 50"
          fill="none"
          stroke="rgba(51, 65, 85, 0.7)"
          strokeWidth="9"
          strokeLinecap="round"
        />
        <path
          d="M 12 50 A 38 38 0 0 1 88 50"
          fill="none"
          stroke={sev.hex}
          strokeWidth="9"
          strokeLinecap="round"
          strokeDasharray={circumference}
          strokeDashoffset={dashOffset}
          style={{
            transition: 'stroke-dashoffset 0.35s ease',
            filter: severity === 'critical' ? 'drop-shadow(0 0 6px rgba(239,68,68,0.8))' : 'none',
          }}
        />
        <text
          x="50"
          y="46"
          textAnchor="middle"
          className="fill-slate-100 font-mono text-xl font-bold"
        >
          {clamped}
        </text>
      </svg>
      <span className={`text-[10px] font-mono font-bold tracking-widest ${sev.text}`}>
        {sev.label} RISK / 100
      </span>
    </div>
  );
}

function ScoreBreakdownBar({ breakdown }) {
  const rule = breakdown?.rule_points ?? 0;
  const anomaly = breakdown?.anomaly_points ?? 0;
  const rep = breakdown?.repetition_points ?? 0;
  const target = breakdown?.target_points ?? 0;

  const segments = [
    { label: 'Rule', value: rule, max: 50, color: 'bg-cyan-400', text: 'text-cyan-300' },
    { label: 'ML Anomaly', value: anomaly, max: 25, color: 'bg-violet-400', text: 'text-violet-300' },
    { label: 'Repetition', value: rep, max: 15, color: 'bg-amber-400', text: 'text-amber-300' },
    { label: 'Target Asset', value: target, max: 10, color: 'bg-orange-400', text: 'text-orange-300' },
  ];

  return (
    <div className="space-y-2">
      <div className="h-3 w-full rounded-full bg-slate-800/90 overflow-hidden flex">
        {segments.map((seg) => (
          <div
            key={seg.label}
            className={`${seg.color} h-full transition-all duration-300`}
            style={{ width: `${seg.value}%` }}
            title={`${seg.label}: ${seg.value}/${seg.max}`}
          />
        ))}
      </div>
      <div className="grid grid-cols-2 sm:grid-cols-4 gap-2 text-[11px] font-mono">
        {segments.map((seg) => (
          <div key={seg.label} className="rounded-md border border-slate-800 bg-[#070c17] px-2 py-1.5">
            <div className="flex items-center gap-1.5 text-slate-400">
              <span className={`w-2 h-2 rounded-sm ${seg.color}`} />
              <span className="truncate">{seg.label}</span>
            </div>
            <div className={`mt-0.5 font-bold ${seg.text}`}>
              {seg.value} <span className="text-slate-600 font-normal">/ {seg.max}</span>
            </div>
          </div>
        ))}
      </div>
    </div>
  );
}

/**
 * Renders either structured Phase 4 explanation sections or plain-text Phase 2 explanations cleanly.
 */
function ExplanationBlock({ explanation }) {
  if (!explanation) {
    return <p className="text-xs text-slate-500 font-mono">No explanation available.</p>;
  }
  const hasSections = /\*\*[^*]+:\*\*/.test(explanation);
  if (!hasSections) {
    return (
      <p className="text-xs leading-relaxed text-slate-200 whitespace-pre-line">
        {explanation}
      </p>
    );
  }
  const parts = explanation
    .split(/\n+/)
    .map((line) => line.trim())
    .filter(Boolean);

  return (
    <div className="space-y-2.5 text-xs leading-relaxed">
      {parts.map((line, idx) => {
        const match = line.match(/^\*\*([^*]+):\*\*\s*(.*)$/);
        if (match) {
          return (
            <div key={idx}>
              <span className="font-mono text-[10px] font-bold uppercase tracking-wider text-cyan-300">
                {match[1]}
              </span>
              <p className="text-slate-200 mt-0.5">{match[2]}</p>
            </div>
          );
        }
        return (
          <p key={idx} className="text-slate-300">
            {line}
          </p>
        );
      })}
    </div>
  );
}

export default function AlertDrawer({
  alert,
  onClose,
  onBlock,
  onResolve,
  onInvestigate,
  onFalsePositive,
  actionBusy = false,
  actionMessage = '',
}) {
  const [evidenceRows, setEvidenceRows] = useState([]);
  const [intel, setIntel] = useState(null);
  const [notes, setNotes] = useState([]);
  const [noteText, setNoteText] = useState('');
  const [noteBusy, setNoteBusy] = useState(false);

  useEffect(() => {
    if (!alert) {
      setEvidenceRows([]);
      setIntel(null);
      setNotes([]);
      setNoteText('');
      return;
    }
    let active = true;
    getAlertEvidence(alert.id)
      .then((rows) => {
        if (active) setEvidenceRows(Array.isArray(rows) ? rows : []);
      })
      .catch(() => {
        if (active) setEvidenceRows([]);
      });
    getThreatIntel(alert.src_ip)
      .then((info) => {
        if (active) setIntel(info);
      })
      .catch(() => {
        if (active) setIntel(null);
      });
    getAlertNotes(alert.id)
      .then((list) => {
        if (active) setNotes(Array.isArray(list) ? list : []);
      })
      .catch(() => {
        if (active) setNotes([]);
      });
    return () => {
      active = false;
    };
  }, [alert?.id, alert?.evidence_event_ids?.length, alert?.src_ip]);

  const handleAddNote = async (e) => {
    e.preventDefault();
    if (!alert || !noteText.trim()) return;
    setNoteBusy(true);
    try {
      const created = await addAlertNote(alert.id, noteText.trim());
      setNotes((prev) => [...prev, created]);
      setNoteText('');
    } catch {
      // Keep input on failure
    } finally {
      setNoteBusy(false);
    }
  };

  useEffect(() => {
    if (!alert) return;
    function onKey(e) {
      if (e.key === 'Escape') onClose();
    }
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, [alert, onClose]);

  if (!alert) return null;

  const sev = SEVERITY_STYLES[alert.severity] || SEVERITY_STYLES.low;
  const statusCls = STATUS_BADGES[alert.status] || STATUS_BADGES.open;

  return (
    <div
      className="fixed inset-0 z-50 flex justify-end bg-black/65 backdrop-blur-[2px]"
      role="dialog"
      aria-modal="true"
      aria-label={`Alert details for ${alert.id}`}
      onClick={(e) => {
        if (e.target === e.currentTarget) onClose();
      }}
    >
      <aside className="animate-drawer-in soc-scroll w-full max-w-xl h-full overflow-y-auto bg-[#060c18]/98 border-l border-cyan-500/25 shadow-2xl flex flex-col">
        {/* Severity-matched top accent line */}
        <div
          className="h-[3px] w-full shrink-0"
          style={{
            background: `linear-gradient(90deg, ${sev.hex}, rgba(34, 211, 238, 0.35), transparent)`,
          }}
        />
        {/* Header */}
        <div className="sticky top-0 z-10 bg-[#070d1a]/95 backdrop-blur border-b border-slate-800 px-5 py-4 flex items-start justify-between gap-4">
          <div className="min-w-0">
            <div className="flex flex-wrap items-center gap-2">
              <span className={`inline-flex rounded border px-2 py-0.5 font-mono text-[10px] font-bold ${sev.badge}`}>
                {sev.label}
              </span>
              <span className={`inline-flex rounded-full border px-2 py-0.5 font-mono text-[10px] uppercase ${statusCls}`}>
                {alert.status}
              </span>
              <span className="font-mono text-[11px] text-slate-500">{alert.id}</span>
            </div>
            <h2 className="mt-2 text-lg font-bold text-slate-100">
              {formatAttackType(alert.attack_type)}
            </h2>
            <p className="text-xs font-mono text-cyan-300 mt-0.5">
              Source: {alert.src_ip} · {formatTime(alert.created_at)}
            </p>
            {intel && (
              <div className="mt-2 flex flex-wrap items-center gap-1.5 text-[10px] font-mono">
                <span
                  className={`rounded-full border px-2 py-0.5 font-bold uppercase ${
                    intel.reputation === 'malicious'
                      ? 'border-red-500/50 bg-red-500/15 text-red-200'
                      : intel.reputation === 'suspicious'
                        ? 'border-amber-500/50 bg-amber-500/15 text-amber-200'
                        : intel.reputation === 'internal'
                          ? 'border-emerald-500/45 bg-emerald-500/15 text-emerald-200'
                          : 'border-slate-600 bg-slate-800 text-slate-300'
                  }`}
                >
                  {intel.badge}
                </span>
                <span className="rounded border border-slate-700/80 bg-slate-900/90 px-1.5 py-0.5 text-slate-300">
                  {intel.asn}
                </span>
                <span className="rounded border border-slate-700/80 bg-slate-900/90 px-1.5 py-0.5 text-slate-300">
                  {intel.country}
                </span>
                <span className="text-slate-500 truncate max-w-[180px]" title={intel.org}>
                  {intel.org}
                </span>
              </div>
            )}
          </div>
          <button
            type="button"
            aria-label="Close alert drawer"
            onClick={onClose}
            className="rounded-lg border border-slate-700 bg-slate-800/70 p-1.5 text-slate-300 hover:border-cyan-400 hover:text-cyan-200 transition-colors cursor-pointer"
          >
            <svg className="w-4 h-4" fill="none" viewBox="0 0 24 24" stroke="currentColor" strokeWidth={2}>
              <path strokeLinecap="round" strokeLinejoin="round" d="M6 18L18 6M6 6l12 12" />
            </svg>
          </button>
        </div>

        {/* Body */}
        <div className="p-5 space-y-5 flex-1">
          {/* Risk gauge + MITRE */}
          <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
            <div className="rounded-xl border border-slate-800 bg-[#0b1324] p-4 flex items-center justify-center">
              <RiskGauge score={alert.risk_score} severity={alert.severity} />
            </div>
            <div className="rounded-xl border border-slate-800 bg-[#0b1324] p-4 flex flex-col justify-center">
              <span className="text-[10px] font-mono font-bold uppercase tracking-[0.14em] text-slate-400">
                MITRE ATT&amp;CK Mapping
              </span>
              <div className="mt-2 font-mono text-lg font-bold text-cyan-300">
                {alert.mitre?.technique_id || 'T0000'}
              </div>
              <div className="text-xs font-semibold text-slate-100 mt-0.5">
                {alert.mitre?.technique_name || 'Unknown Technique'}
              </div>
              <div className="text-[11px] font-mono text-slate-400 mt-1">
                Tactic: <span className="text-slate-200">{alert.mitre?.tactic || 'Unknown'}</span>
              </div>
            </div>
          </div>

          {/* Score breakdown */}
          <div className="rounded-xl border border-slate-800 bg-[#0b1324] p-4 space-y-3">
            <h3 className="text-[11px] font-mono font-bold uppercase tracking-[0.14em] text-slate-300">
              Risk Score Breakdown
            </h3>
            <ScoreBreakdownBar breakdown={alert.score_breakdown} />
          </div>

          {/* AI Explanation */}
          <div className="rounded-xl border border-cyan-500/20 bg-cyan-950/15 p-4 space-y-2.5">
            <div className="flex items-center justify-between gap-2">
              <h3 className="text-[11px] font-mono font-bold uppercase tracking-[0.14em] text-cyan-300">
                Explainable Threat Analysis
              </h3>
              <span className="text-[10px] font-mono text-slate-500">
                Evidence-grounded
              </span>
            </div>
            <ExplanationBlock explanation={alert.explanation} />
          </div>

          {/* Recommended actions */}
          <div className="rounded-xl border border-slate-800 bg-[#0b1324] p-4 space-y-2.5">
            <h3 className="text-[11px] font-mono font-bold uppercase tracking-[0.14em] text-slate-300">
              Recommended Incident Response Playbook
            </h3>
            {(alert.recommended_actions || []).length === 0 ? (
              <p className="text-xs text-slate-500 font-mono">No playbook actions attached.</p>
            ) : (
              <ol className="space-y-2 text-xs text-slate-200">
                {alert.recommended_actions.map((action, i) => (
                  <li key={i} className="flex items-start gap-2.5">
                    <span className="mt-0.5 flex-shrink-0 w-5 h-5 rounded-md bg-cyan-500/15 border border-cyan-500/35 text-cyan-300 font-mono text-[10px] font-bold flex items-center justify-center">
                      {i + 1}
                    </span>
                    <span className="leading-relaxed">{action}</span>
                  </li>
                ))}
              </ol>
            )}
          </div>

          {/* Evidence events drilldown */}
          <div className="rounded-xl border border-slate-800 bg-[#0b1324] p-4 space-y-2.5">
            <div className="flex items-center justify-between">
              <h3 className="text-[11px] font-mono font-bold uppercase tracking-[0.14em] text-slate-300">
                Evidence Events
              </h3>
              <span className="text-[11px] font-mono text-slate-500">
                {(alert.evidence_event_ids || []).length} correlated
              </span>
            </div>
            {evidenceRows.length > 0 ? (
              <div className="soc-scroll overflow-auto max-h-48 rounded-lg border border-slate-800">
                <table className="w-full text-left border-collapse font-mono text-[10px]">
                  <thead className="sticky top-0 bg-[#070c17] text-slate-400 border-b border-slate-800">
                    <tr>
                      <th className="py-1.5 px-2">Time</th>
                      <th className="py-1.5 px-2">Dest</th>
                      <th className="py-1.5 px-2 text-right">Out</th>
                      <th className="py-1.5 px-2">Status</th>
                      <th className="py-1.5 px-2">Snippet</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-800/50">
                    {evidenceRows.map((ev) => (
                      <tr key={ev.id} className="hover:bg-slate-800/35">
                        <td className="py-1.5 px-2 text-slate-400 whitespace-nowrap">
                          {formatTime(ev.timestamp)}
                        </td>
                        <td className="py-1.5 px-2 text-slate-200 whitespace-nowrap">
                          {ev.dst_ip}:{ev.dst_port}
                        </td>
                        <td className="py-1.5 px-2 text-right text-slate-400 whitespace-nowrap">
                          {formatBytes(ev.bytes_out)}
                        </td>
                        <td className={`py-1.5 px-2 uppercase whitespace-nowrap ${EVENT_STATUS_STYLES[ev.status] || 'text-slate-300'}`}>
                          {ev.status}
                        </td>
                        <td className="py-1.5 px-2 text-slate-300 max-w-[160px] truncate" title={sanitizePayload(ev.payload_snippet)}>
                          {ev.payload_snippet ? sanitizePayload(ev.payload_snippet, 48) : '—'}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            ) : (
              <div className="flex flex-wrap gap-1.5 max-h-32 overflow-y-auto soc-scroll">
                {(alert.evidence_event_ids || []).map((eid) => (
                  <span
                    key={eid}
                    className="rounded border border-slate-700/80 bg-[#060b16] px-2 py-0.5 font-mono text-[10px] text-slate-300"
                  >
                    {eid}
                  </span>
                ))}
              </div>
            )}
          </div>

          {/* Analyst Investigation Notes */}
          <div className="rounded-xl border border-slate-800 bg-[#0b1324] p-4 space-y-3">
            <div className="flex items-center justify-between">
              <h3 className="text-[11px] font-mono font-bold uppercase tracking-[0.14em] text-slate-300">
                Analyst Investigation Notes
              </h3>
              <span className="text-[11px] font-mono text-slate-500">{notes.length} notes</span>
            </div>

            {notes.length > 0 && (
              <ul className="space-y-2 max-h-36 overflow-y-auto soc-scroll">
                {notes.map((n) => (
                  <li key={n.id} className="rounded-lg border border-slate-800/80 bg-[#060b16] px-3 py-2 text-xs">
                    <div className="flex items-center justify-between text-[10px] font-mono text-slate-400">
                      <span className="text-cyan-300 font-semibold">{n.author}</span>
                      <span>{formatTime(n.created_at)}</span>
                    </div>
                    <p className="mt-1 text-slate-200 leading-relaxed">{n.content}</p>
                  </li>
                ))}
              </ul>
            )}

            <form onSubmit={handleAddNote} className="flex gap-2">
              <input
                type="text"
                placeholder="Add triage note (included in exported report)…"
                value={noteText}
                onChange={(e) => setNoteText(e.target.value)}
                className="flex-1 rounded-lg border border-slate-700/80 bg-[#060b16] px-3 py-1.5 text-xs text-slate-100 placeholder:text-slate-600"
              />
              <button
                type="submit"
                disabled={noteBusy || !noteText.trim()}
                className="rounded-lg border border-cyan-500/45 bg-cyan-500/15 px-3 py-1.5 text-xs font-semibold text-cyan-200 hover:bg-cyan-500/25 transition-colors cursor-pointer disabled:opacity-45"
              >
                {noteBusy ? '…' : 'Save'}
              </button>
            </form>
          </div>

          {actionMessage && (
            <div className="rounded-lg border border-cyan-500/35 bg-cyan-950/30 px-3 py-2 text-xs font-mono text-cyan-200">
              {actionMessage}
            </div>
          )}
        </div>

        {/* Sticky action bar */}
        <div className="sticky bottom-0 bg-[#070d1a]/95 backdrop-blur border-t border-slate-800 px-5 py-3.5 flex flex-wrap items-center justify-between gap-2">
          <a
            href={getAlertReportUrl(alert.id, 'md')}
            download={`voidtrace-${alert.id}.md`}
            className="rounded-lg border border-cyan-500/40 bg-cyan-500/10 px-3 py-2 text-xs font-mono font-semibold text-cyan-200 hover:bg-cyan-500/20 transition-colors"
          >
            ↓ Export Report
          </a>
          <div className="flex flex-wrap items-center gap-2">
          {onInvestigate && (
            <button
              type="button"
              disabled={actionBusy || alert.status === 'investigating' || alert.status === 'resolved' || alert.status === 'blocked'}
              onClick={() => onInvestigate(alert.id)}
              className="rounded-lg border border-violet-500/50 bg-violet-500/15 px-3 py-2 text-xs font-semibold text-violet-200 hover:bg-violet-500/25 transition-colors cursor-pointer disabled:opacity-45"
            >
              {alert.status === 'investigating' ? 'Investigating…' : 'Investigate'}
            </button>
          )}
          {onFalsePositive && (
            <button
              type="button"
              disabled={actionBusy || alert.status === 'resolved'}
              onClick={() => onFalsePositive(alert.id)}
              className="rounded-lg border border-slate-600 bg-slate-800/80 px-3 py-2 text-xs font-semibold text-slate-300 hover:border-amber-400/60 hover:text-amber-200 transition-colors cursor-pointer disabled:opacity-45"
            >
              False Positive
            </button>
          )}
          <button
            type="button"
            disabled={actionBusy || alert.status === 'resolved'}
            onClick={() => onResolve(alert.id)}
            className="rounded-lg border border-emerald-500/50 bg-emerald-500/15 px-3.5 py-2 text-xs font-semibold text-emerald-200 hover:bg-emerald-500/25 transition-colors cursor-pointer disabled:opacity-45"
          >
            {alert.status === 'resolved' ? '✓ Resolved' : 'Mark resolved'}
          </button>
          <button
            type="button"
            disabled={actionBusy || alert.status === 'blocked'}
            onClick={() => onBlock(alert.id)}
            className="rounded-lg border border-red-500/60 bg-red-600/25 px-3.5 py-2 text-xs font-bold text-red-100 hover:bg-red-600/40 transition-colors cursor-pointer disabled:opacity-45"
          >
            {alert.status === 'blocked' ? 'IP Blocked (simulated)' : 'Block IP (simulated)'}
          </button>
          </div>
        </div>
      </aside>
    </div>
  );
}
