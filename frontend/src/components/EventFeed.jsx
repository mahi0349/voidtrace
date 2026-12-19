import { memo } from 'react';
import { EVENT_STATUS_STYLES, formatBytes, formatTime, sanitizePayload } from './utils.js';

const EventFeed = memo(function EventFeed({ events, paused, onTogglePause }) {
  return (
    <section aria-label="Live event feed" className="soc-panel rounded-xl flex flex-col overflow-hidden">
      <div className="flex items-center justify-between gap-2 border-b border-slate-800/90 px-4 py-3">
        <div className="flex items-center gap-2">
          <span
            className={`w-2 h-2 rounded-full ${
              paused ? 'bg-amber-400' : 'bg-emerald-400 animate-pulse'
            }`}
          />
          <h2 className="text-xs font-semibold uppercase tracking-[0.14em] text-slate-200">
            Live Event Feed
          </h2>
          <span className="text-[11px] font-mono text-slate-500">
            ({events.length}/100)
          </span>
        </div>

        <button
          type="button"
          onClick={onTogglePause}
          className={`rounded-md border px-2.5 py-1 text-[11px] font-mono font-semibold transition-colors cursor-pointer ${
            paused
              ? 'border-amber-500/50 bg-amber-500/15 text-amber-200 hover:bg-amber-500/25'
              : 'border-slate-700 bg-slate-800/80 text-slate-300 hover:border-cyan-500/40 hover:text-cyan-200'
          }`}
        >
          {paused ? '▶ Resume' : '⏸ Pause'}
        </button>
      </div>

      <div className="soc-scroll overflow-auto max-h-[380px]">
        {events.length === 0 ? (
          <div className="p-8 text-center text-xs font-mono text-slate-500">
            No events captured yet. Click <span className="text-cyan-300">Run Demo</span> to stream simulated traffic.
          </div>
        ) : (
          <table className="w-full text-left border-collapse font-mono text-[11px]">
            <thead className="sticky top-0 bg-[#080d18] text-slate-400 border-b border-slate-800 z-10">
              <tr>
                <th className="py-2 px-3 font-medium">Time</th>
                <th className="py-2 px-2 font-medium">Source IP</th>
                <th className="py-2 px-2 font-medium">Dest</th>
                <th className="py-2 px-2 font-medium">Type</th>
                <th className="py-2 px-2 font-medium text-right">Out</th>
                <th className="py-2 px-3 font-medium text-right">Status</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/50">
              {events.map((ev) => {
                const statusClass = EVENT_STATUS_STYLES[ev.status] || 'text-slate-300';
                const rowTint =
                  ev.status === 'blocked'
                    ? 'bg-red-950/25'
                    : ev.status === 'fail'
                      ? 'bg-amber-950/15'
                      : '';
                return (
                  <tr
                    key={ev.id}
                    title={ev.payload_snippet ? sanitizePayload(ev.payload_snippet) : undefined}
                    className={`hover:bg-slate-800/40 ${rowTint}`}
                  >
                    <td className="py-1.5 px-3 text-slate-400 whitespace-nowrap">
                      {formatTime(ev.timestamp)}
                    </td>
                    <td className="py-1.5 px-2 text-cyan-200 whitespace-nowrap">
                      {ev.src_ip}
                    </td>
                    <td className="py-1.5 px-2 text-slate-300 whitespace-nowrap">
                      {ev.dst_ip}:{ev.dst_port}
                    </td>
                    <td className="py-1.5 px-2 text-slate-300 whitespace-nowrap">
                      {ev.event_type}
                    </td>
                    <td className="py-1.5 px-2 text-right text-slate-400 whitespace-nowrap">
                      {formatBytes(ev.bytes_out)}
                    </td>
                    <td className={`py-1.5 px-3 text-right uppercase whitespace-nowrap ${statusClass}`}>
                      <span className="inline-flex items-center justify-end gap-1.5">
                        <span
                          className={`w-1.5 h-1.5 rounded-full ${
                            ev.status === 'blocked'
                              ? 'bg-red-400'
                              : ev.status === 'fail'
                                ? 'bg-amber-400'
                                : 'bg-emerald-400'
                          }`}
                        />
                        {ev.status}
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

export default EventFeed;
