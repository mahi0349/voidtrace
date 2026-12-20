import { memo, useMemo, useState } from 'react';
import {
  SEVERITY_STYLES,
  STATUS_BADGES,
  formatAttackType,
  formatTime,
} from './utils.js';

const AlertsTable = memo(function AlertsTable({
  alerts,
  newAlertIds,
  selectedAlertId,
  onSelectAlert,
}) {
  const [severityFilter, setSeverityFilter] = useState('');
  const [statusFilter, setStatusFilter] = useState('');

  const filtered = useMemo(() => {
    return (alerts || []).filter((a) => {
      if (severityFilter && a.severity !== severityFilter) return false;
      if (statusFilter && a.status !== statusFilter) return false;
      return true;
    });
  }, [alerts, severityFilter, statusFilter]);

  return (
    <section aria-label="Security alerts table" className="soc-panel rounded-xl flex flex-col overflow-hidden">
      <div className="flex flex-wrap items-center justify-between gap-3 border-b border-slate-800/90 px-5 py-4">
        <div className="flex items-center gap-2.5">
          <h2 className="text-sm font-bold uppercase tracking-[0.12em] text-slate-100">
            Security Alerts
          </h2>
          <span className="rounded-full bg-slate-800 px-2.5 py-0.5 text-xs font-mono text-slate-300">
            {filtered.length}{filtered.length !== alerts.length ? ` / ${alerts.length}` : ''}
          </span>
        </div>

        <div className="flex items-center gap-2.5">
          <select
            aria-label="Filter alerts by severity"
            value={severityFilter}
            onChange={(e) => setSeverityFilter(e.target.value)}
            className="rounded-lg border border-slate-700/80 bg-[#070c17] px-3 py-1.5 text-xs font-mono text-slate-100"
          >
            <option value="">All severities</option>
            <option value="critical">Critical</option>
            <option value="high">High</option>
            <option value="medium">Medium</option>
            <option value="low">Low</option>
          </select>

          <select
            aria-label="Filter alerts by status"
            value={statusFilter}
            onChange={(e) => setStatusFilter(e.target.value)}
            className="rounded-lg border border-slate-700/80 bg-[#070c17] px-3 py-1.5 text-xs font-mono text-slate-100"
          >
            <option value="">All statuses</option>
            <option value="open">Open</option>
            <option value="investigating">Investigating</option>
            <option value="blocked">Blocked</option>
            <option value="resolved">Resolved</option>
          </select>
        </div>
      </div>

      <div className="soc-scroll overflow-auto max-h-[580px]">
        {filtered.length === 0 ? (
          <div className="p-12 text-center text-sm font-mono text-slate-400">
            {alerts.length === 0
              ? 'No alerts detected yet. Start a simulation or click Run Demo to monitor threats.'
              : 'No alerts match the selected filters.'}
          </div>
        ) : (
          <table className="w-full text-left border-collapse text-sm">
            <thead className="sticky top-0 bg-[#080d18] text-slate-300 font-mono text-xs border-b border-slate-800 z-10">
              <tr>
                <th className="py-3 px-4 font-semibold">Severity</th>
                <th className="py-3 px-3 font-semibold">Attack Type</th>
                <th className="py-3 px-3 font-semibold">Source IP</th>
                <th className="py-3 px-3 font-semibold w-36">Risk Score</th>
                <th className="py-3 px-3 font-semibold">MITRE</th>
                <th className="py-3 px-3 font-semibold">Time</th>
                <th className="py-3 px-4 font-semibold text-right">Status</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/50">
              {filtered.map((alert) => {
                const sev = SEVERITY_STYLES[alert.severity] || SEVERITY_STYLES.low;
                const statusCls = STATUS_BADGES[alert.status] || STATUS_BADGES.open;
                const isNew = newAlertIds?.has(alert.id);
                const isSelected = selectedAlertId === alert.id;

                const rowAccent =
                  alert.severity === 'critical'
                    ? 'border-l-2 border-l-red-500'
                    : alert.severity === 'high'
                      ? 'border-l-2 border-l-orange-400'
                      : 'border-l-2 border-l-transparent';

                return (
                  <tr
                    key={alert.id}
                    tabIndex={0}
                    role="button"
                    aria-label={`Inspect ${alert.severity} ${formatAttackType(alert.attack_type)} alert from ${alert.src_ip}`}
                    onClick={() => onSelectAlert(alert)}
                    onKeyDown={(e) => {
                      if (e.key === 'Enter' || e.key === ' ') {
                        e.preventDefault();
                        onSelectAlert(alert);
                      }
                    }}
                    className={`cursor-pointer transition-colors hover:bg-cyan-400/[0.07] ${rowAccent} ${
                      isSelected ? 'bg-cyan-500/15' : ''
                    } ${isNew ? 'animate-alert-in' : ''}`}
                  >
                    <td className="py-3 px-4 whitespace-nowrap">
                      <span
                        className={`inline-flex items-center rounded border px-2.5 py-0.5 font-mono text-[11px] font-bold tracking-wider ${sev.badge}`}
                      >
                        {sev.label}
                      </span>
                    </td>
                    <td className="py-3 px-3 font-semibold text-slate-100 whitespace-nowrap">
                      {formatAttackType(alert.attack_type)}
                    </td>
                    <td className="py-3 px-3 font-mono text-sm text-cyan-200 whitespace-nowrap">
                      {alert.src_ip}
                    </td>
                    <td className="py-3 px-3">
                      <div className="flex items-center gap-2.5">
                        <div className="w-20 h-2 rounded-full bg-slate-800 overflow-hidden">
                          <div
                            className={`h-full rounded-full ${sev.bar}`}
                            style={{ width: `${Math.min(100, Math.max(0, alert.risk_score))}%` }}
                          />
                        </div>
                        <span className={`font-mono text-xs font-bold ${sev.text}`}>
                          {alert.risk_score}
                        </span>
                      </div>
                    </td>
                    <td className="py-3 px-3 whitespace-nowrap">
                      <span className="inline-flex rounded border border-slate-700/80 bg-slate-900/90 px-2 py-0.5 font-mono text-xs text-slate-200">
                        {alert.mitre?.technique_id || '—'}
                      </span>
                    </td>
                    <td className="py-3 px-3 font-mono text-xs text-slate-400 whitespace-nowrap">
                      {formatTime(alert.created_at)}
                    </td>
                    <td className="py-3 px-4 text-right whitespace-nowrap">
                      <span
                        className={`inline-flex rounded-full border px-2.5 py-0.5 font-mono text-[11px] uppercase ${statusCls}`}
                      >
                        {alert.status}
                      </span>
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        )}
      </div>
    </section>
  );
});

export default AlertsTable;
