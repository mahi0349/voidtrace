import { formatTime } from './utils.js';

export default function Blocklist({ entries, onUnblock, busyIp = '' }) {
  return (
    <section aria-label="Simulated IP blocklist" className="soc-panel rounded-2xl overflow-hidden">
      <div className="absolute inset-x-0 top-0 h-[1px] bg-gradient-to-r from-red-500/50 via-rose-400/20 to-transparent" />
      <div className="flex items-center justify-between gap-2 border-b border-slate-800/90 px-4 py-3">
        <div>
          <h2 className="text-xs font-semibold uppercase tracking-[0.14em] text-slate-200">
            Simulated Blocklist
          </h2>
          <p className="text-[11px] font-mono text-slate-500 mt-0.5">
            Database-only containment — no real firewall rules are modified.
          </p>
        </div>
        <span className="rounded-full border border-red-500/35 bg-red-500/15 px-2.5 py-0.5 text-[11px] font-mono text-red-300">
          {entries.length} blocked
        </span>
      </div>

      {entries.length === 0 ? (
        <div className="p-8 text-center text-xs font-mono text-slate-500">
          No IPs are currently blocked. Open an alert and click <span className="text-red-300">Block IP (simulated)</span> to contain an attacker.
        </div>
      ) : (
        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse font-mono text-xs">
            <thead className="bg-[#080d18] text-slate-400 border-b border-slate-800">
              <tr>
                <th className="py-2.5 px-4 font-medium">Blocked IP</th>
                <th className="py-2.5 px-3 font-medium">Reason</th>
                <th className="py-2.5 px-3 font-medium">Alert ID</th>
                <th className="py-2.5 px-3 font-medium">Blocked At</th>
                <th className="py-2.5 px-4 font-medium text-right">Action</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/60">
              {entries.map((entry) => (
                <tr key={entry.ip} className="hover:bg-slate-800/35">
                  <td className="py-2.5 px-4 text-red-300 font-semibold whitespace-nowrap">
                    {entry.ip}
                  </td>
                  <td className="py-2.5 px-3 text-slate-300">{entry.reason}</td>
                  <td className="py-2.5 px-3 text-cyan-300/80 whitespace-nowrap">
                    {entry.alert_id || '—'}
                  </td>
                  <td className="py-2.5 px-3 text-slate-400 whitespace-nowrap">
                    {formatTime(entry.blocked_at)}
                  </td>
                  <td className="py-2.5 px-4 text-right whitespace-nowrap">
                    <button
                      type="button"
                      disabled={busyIp === entry.ip}
                      onClick={() => onUnblock(entry.ip)}
                      className="rounded-md border border-slate-600 bg-slate-800 px-2.5 py-1 text-[11px] font-semibold text-slate-200 hover:border-cyan-400 hover:text-cyan-200 transition-colors cursor-pointer disabled:opacity-50"
                    >
                      {busyIp === entry.ip ? 'Removing…' : 'Unblock'}
                    </button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </section>
  );
}
