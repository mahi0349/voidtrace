import { SEVERITY_STYLES, STATUS_BADGES, formatAttackType, formatTime } from './utils.js';

export default function IncidentsPanel({ incidents, onSelectAlert, onRefresh }) {
  return (
    <section aria-label="Grouped multi-stage incidents" className="soc-panel rounded-2xl overflow-hidden">
      <div className="absolute inset-x-0 top-0 h-[1px] bg-gradient-to-r from-orange-400/50 via-cyan-400/40 to-transparent" />
      <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-800/90 px-4 py-3">
        <div>
          <h2 className="text-xs font-semibold uppercase tracking-[0.14em] text-slate-200">
            Correlated Incident Timelines
          </h2>
          <p className="text-[11px] font-mono text-slate-500 mt-0.5">
            Groups alerts from the same source IP within a 15-minute kill-chain window.
          </p>
        </div>

        <div className="flex items-center gap-2">
          <span className="rounded-full border border-slate-700 bg-slate-800/80 px-2.5 py-0.5 text-[11px] font-mono text-slate-300">
            {incidents.length} incidents
          </span>
          {onRefresh && (
            <button
              type="button"
              onClick={onRefresh}
              className="rounded-md border border-slate-700 bg-slate-800/80 px-2.5 py-1 text-[11px] font-mono text-slate-200 hover:border-cyan-500/50 hover:text-cyan-200 transition-colors cursor-pointer"
            >
              ↻ Refresh
            </button>
          )}
        </div>
      </div>

      {incidents.length === 0 ? (
        <div className="p-10 text-center text-xs font-mono text-slate-500">
          No incidents correlated yet. Run the <span className="text-cyan-300">mixed</span> demo to see multi-stage kill-chain timelines.
        </div>
      ) : (
        <div className="divide-y divide-slate-800/70">
          {incidents.map((inc) => {
            const sev = SEVERITY_STYLES[inc.severity] || SEVERITY_STYLES.low;
            const statusCls = STATUS_BADGES[inc.status] || STATUS_BADGES.open;
            return (
              <div key={inc.incident_id} className="p-4 space-y-3 hover:bg-slate-800/25 transition-colors">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="flex flex-wrap items-center gap-2">
                    <span className={`inline-flex rounded border px-2 py-0.5 font-mono text-[10px] font-bold ${sev.badge}`}>
                      {sev.label} · {inc.max_risk}
                    </span>
                    <span className="font-mono text-sm font-bold text-cyan-200">
                      {inc.src_ip}
                    </span>
                    {inc.is_multi_stage && (
                      <span className="rounded-full border border-orange-500/50 bg-orange-500/15 px-2 py-0.5 font-mono text-[10px] font-bold text-orange-200">
                        MULTI-STAGE KILL CHAIN
                      </span>
                    )}
                    <span className={`inline-flex rounded-full border px-2 py-0.5 font-mono text-[10px] uppercase ${statusCls}`}>
                      {inc.status}
                    </span>
                  </div>
                  <span className="font-mono text-[11px] text-slate-400">
                    {formatTime(inc.first_seen)} → {formatTime(inc.last_seen)} · {inc.alert_count} alerts
                  </span>
                </div>

                {/* Tactic chain */}
                <div className="flex flex-wrap items-center gap-1.5 text-[11px] font-mono">
                  {inc.tactics.map((tactic, idx) => (
                    <span key={tactic} className="inline-flex items-center gap-1.5">
                      {idx > 0 && <span className="text-cyan-400">→</span>}
                      <span className="rounded border border-cyan-500/30 bg-cyan-950/30 px-2 py-0.5 text-cyan-200">
                        {tactic}
                      </span>
                    </span>
                  ))}
                </div>

                {/* Alert chips */}
                <div className="flex flex-wrap gap-2">
                  {inc.alerts.map((alert) => (
                    <button
                      key={alert.id}
                      type="button"
                      onClick={() => onSelectAlert(alert)}
                      className="rounded-md border border-slate-700/80 bg-[#070c17] px-2.5 py-1 text-[11px] font-mono text-slate-200 hover:border-cyan-400 hover:text-cyan-200 transition-colors cursor-pointer"
                    >
                      {formatTime(alert.created_at)} · {formatAttackType(alert.attack_type)} ({alert.mitre?.technique_id})
                    </button>
                  ))}
                </div>
              </div>
            );
          })}
        </div>
      )}
    </section>
  );
}
