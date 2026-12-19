import { formatTime } from './utils.js';

const ACTION_BADGES = {
  block_ip: 'bg-red-500/15 text-red-300 border-red-500/40',
  auto_block_ip: 'bg-red-500/25 text-red-200 border-red-500/60 critical-glow',
  unblock_ip: 'bg-amber-500/15 text-amber-300 border-amber-500/40',
  resolve_alert: 'bg-emerald-500/15 text-emerald-300 border-emerald-500/40',
  toggle_auto_block: 'bg-cyan-500/15 text-cyan-300 border-cyan-500/40',
};

export default function AuditLog({ entries, onRefresh }) {
  return (
    <section aria-label="Incident response audit log" className="soc-panel rounded-2xl overflow-hidden">
      <div className="absolute inset-x-0 top-0 h-[1px] bg-gradient-to-r from-cyan-400/50 via-sky-400/25 to-transparent" />
      <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-800/90 px-4 py-3">
        <div>
          <h2 className="text-xs font-semibold uppercase tracking-[0.14em] text-slate-200">
            Response Audit Log
          </h2>
          <p className="text-[11px] font-mono text-slate-500 mt-0.5">
            Immutable trail of every simulated containment, unblock, resolution, and policy toggle.
          </p>
        </div>

        <div className="flex items-center gap-2">
          <span className="rounded-full border border-slate-700 bg-slate-800/80 px-2.5 py-0.5 text-[11px] font-mono text-slate-300">
            {entries.length} records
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

      {entries.length === 0 ? (
        <div className="p-10 text-center text-xs font-mono text-slate-500">
          No response actions recorded yet. Block an IP, resolve an alert, or toggle auto-block to populate the audit trail.
        </div>
      ) : (
        <div className="soc-scroll overflow-auto max-h-[540px]">
          <table className="w-full text-left border-collapse font-mono text-xs">
            <thead className="sticky top-0 bg-[#080d18] text-slate-400 border-b border-slate-800 z-10">
              <tr>
                <th className="py-2.5 px-4 font-medium">When</th>
                <th className="py-2.5 px-3 font-medium">Who</th>
                <th className="py-2.5 px-3 font-medium">Action</th>
                <th className="py-2.5 px-3 font-medium">Target</th>
                <th className="py-2.5 px-3 font-medium">Alert ID</th>
                <th className="py-2.5 px-4 font-medium">Details</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/60">
              {entries.map((row) => {
                const badge =
                  ACTION_BADGES[row.action] ||
                  'bg-slate-700/40 text-slate-200 border-slate-600/50';
                return (
                  <tr key={row.id} className="hover:bg-slate-800/35">
                    <td className="py-2.5 px-4 text-slate-400 whitespace-nowrap">
                      {formatTime(row.timestamp)}
                    </td>
                    <td className="py-2.5 px-3 whitespace-nowrap">
                      <span
                        className={`text-[11px] font-semibold ${
                          row.actor === 'auto-response' ? 'text-red-300' : 'text-cyan-300'
                        }`}
                      >
                        {row.actor}
                      </span>
                    </td>
                    <td className="py-2.5 px-3 whitespace-nowrap">
                      <span className={`inline-flex rounded border px-2 py-0.5 text-[10px] font-bold uppercase ${badge}`}>
                        {row.action}
                      </span>
                    </td>
                    <td className="py-2.5 px-3 text-slate-100 whitespace-nowrap">
                      {row.target}
                    </td>
                    <td className="py-2.5 px-3 text-cyan-300/80 whitespace-nowrap">
                      {row.alert_id || '—'}
                    </td>
                    <td className="py-2.5 px-4 text-slate-300 font-sans text-xs">
                      {row.details}
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      )}
    </section>
  );
}
