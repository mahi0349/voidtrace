import { memo, useMemo, useState } from 'react';
import { EVENT_STATUS_STYLES, formatBytes, formatTime, sanitizePayload } from './utils.js';

function downloadBlob(content, filename, mimeType) {
  const blob = new Blob([content], { type: mimeType });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  a.click();
  URL.revokeObjectURL(url);
}

const EventFeed = memo(function EventFeed({
  events,
  paused,
  onTogglePause,
  externalFilter = '',
  onClearExternalFilter,
}) {
  const [query, setQuery] = useState('');
  const [statusFilter, setStatusFilter] = useState('');
  const [typeFilter, setTypeFilter] = useState('');

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase();
    return (events || []).filter((ev) => {
      if (externalFilter && ev.src_ip !== externalFilter && ev.dst_ip !== externalFilter) {
        return false;
      }
      if (statusFilter && ev.status !== statusFilter) return false;
      if (typeFilter && ev.event_type !== typeFilter) return false;
      if (q) {
        const hay = `${ev.src_ip} ${ev.dst_ip} ${ev.dst_port} ${ev.event_type} ${ev.status} ${ev.payload_snippet || ''}`.toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });
  }, [events, query, statusFilter, typeFilter, externalFilter]);

  const handleExportJson = () => {
    downloadBlob(
      JSON.stringify(filtered, null, 2),
      'voidtrace-events.json',
      'application/json',
    );
  };

  const handleExportCsv = () => {
    const headers = ['id', 'timestamp', 'src_ip', 'dst_ip', 'dst_port', 'protocol', 'event_type', 'bytes_in', 'bytes_out', 'status', 'payload_snippet'];
    const esc = (v) => `"${String(v ?? '').replace(/"/g, '""')}"`;
    const rows = filtered.map((ev) => headers.map((h) => esc(ev[h])).join(','));
    downloadBlob(
      [headers.join(','), ...rows].join('\n'),
      'voidtrace-events.csv',
      'text/csv',
    );
  };

  return (
    <section aria-label="Live event feed and log explorer" className="soc-panel rounded-2xl flex flex-col overflow-hidden">
      <div className="absolute inset-x-0 top-0 h-[1px] bg-gradient-to-r from-cyan-400/50 via-sky-400/20 to-transparent" />
      {/* Header */}
      <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-800/90 px-5 py-3.5">
        <div className="flex items-center gap-2.5">
          <span
            className={`w-2.5 h-2.5 rounded-full ${
              paused ? 'bg-amber-400' : 'bg-emerald-400 animate-pulse'
            }`}
          />
          <h2 className="text-sm font-bold uppercase tracking-[0.12em] text-slate-100">
            Log Explorer
          </h2>
          <span className="rounded-full bg-slate-800 px-2.5 py-0.5 text-xs font-mono text-slate-300">
            {filtered.length}/{events.length}
          </span>
        </div>

        <div className="flex items-center gap-2">
          <button
            type="button"
            disabled={filtered.length === 0}
            onClick={handleExportCsv}
            title="Export filtered events as CSV"
            className="rounded-lg border border-slate-700 bg-slate-900/90 px-2.5 py-1 text-xs font-mono text-slate-200 hover:border-cyan-400 hover:text-cyan-200 transition-colors cursor-pointer disabled:opacity-40"
          >
            CSV
          </button>
          <button
            type="button"
            disabled={filtered.length === 0}
            onClick={handleExportJson}
            title="Export filtered events as JSON"
            className="rounded-lg border border-slate-700 bg-slate-900/90 px-2.5 py-1 text-xs font-mono text-slate-200 hover:border-cyan-400 hover:text-cyan-200 transition-colors cursor-pointer disabled:opacity-40"
          >
            JSON
          </button>
          <button
            type="button"
            onClick={onTogglePause}
            className={`rounded-lg border px-3 py-1 text-xs font-mono font-semibold transition-colors cursor-pointer ${
              paused
                ? 'border-amber-500/50 bg-amber-500/15 text-amber-200 hover:bg-amber-500/25'
                : 'border-slate-700 bg-slate-800/80 text-slate-200 hover:border-cyan-500/40 hover:text-cyan-200'
            }`}
          >
            {paused ? '▶ Resume' : '⏸ Pause'}
          </button>
        </div>
      </div>

      {/* Search & Filter Toolbar */}
      <div className="flex flex-wrap items-center gap-2.5 border-b border-slate-800/70 bg-[#050b16]/70 px-4 py-2.5">
        {externalFilter && (
          <button
            type="button"
            onClick={onClearExternalFilter}
            className="inline-flex items-center gap-1.5 rounded-full border border-cyan-400/50 bg-cyan-500/15 px-2.5 py-1 text-xs font-mono text-cyan-200 hover:bg-cyan-500/25 cursor-pointer"
          >
            Host: {externalFilter} ✕
          </button>
        )}
        <input
          type="search"
          aria-label="Search events by IP, port, or payload"
          placeholder="Search IP, port, status, or payload…"
          value={query}
          onChange={(e) => setQuery(e.target.value)}
          className="flex-1 min-w-[180px] rounded-lg border border-slate-700/80 bg-[#070d1a] px-3 py-1.5 text-xs font-mono text-slate-100 placeholder:text-slate-500"
        />
        <select
          aria-label="Filter events by type"
          value={typeFilter}
          onChange={(e) => setTypeFilter(e.target.value)}
          className="rounded-lg border border-slate-700/80 bg-[#070d1a] px-2.5 py-1.5 text-xs font-mono text-slate-200"
        >
          <option value="">All types</option>
          <option value="http_request">http_request</option>
          <option value="login_attempt">login_attempt</option>
          <option value="connection">connection</option>
          <option value="dns_query">dns_query</option>
        </select>
        <select
          aria-label="Filter events by status"
          value={statusFilter}
          onChange={(e) => setStatusFilter(e.target.value)}
          className="rounded-lg border border-slate-700/80 bg-[#070d1a] px-2.5 py-1.5 text-xs font-mono text-slate-200"
        >
          <option value="">All status</option>
          <option value="success">success</option>
          <option value="fail">fail</option>
          <option value="blocked">blocked</option>
        </select>
      </div>

      <div className="soc-scroll overflow-auto max-h-[520px]">
        {filtered.length === 0 ? (
          <div className="p-10 text-center text-sm font-mono text-slate-400">
            {events.length === 0
              ? 'No events captured yet. Click Run Demo to stream simulated traffic.'
              : 'No events match your search/filter.'}
          </div>
        ) : (
          <table className="w-full text-left border-collapse font-mono text-xs">
            <thead className="sticky top-0 bg-[#080d18] text-slate-300 border-b border-slate-800 z-10">
              <tr>
                <th className="py-2.5 px-4 font-semibold">Time</th>
                <th className="py-2.5 px-3 font-semibold">Source IP</th>
                <th className="py-2.5 px-3 font-semibold">Dest</th>
                <th className="py-2.5 px-3 font-semibold">Type</th>
                <th className="py-2.5 px-3 font-semibold">Payload</th>
                <th className="py-2.5 px-3 font-semibold text-right">Out</th>
                <th className="py-2.5 px-4 font-semibold text-right">Status</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/50">
              {filtered.map((ev) => {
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
                    <td className="py-2 px-4 text-slate-400 whitespace-nowrap">
                      {formatTime(ev.timestamp)}
                    </td>
                    <td className="py-2 px-3 text-cyan-200 whitespace-nowrap">
                      {ev.src_ip}
                    </td>
                    <td className="py-2 px-3 text-slate-200 whitespace-nowrap">
                      {ev.dst_ip}:{ev.dst_port}
                    </td>
                    <td className="py-2 px-3 text-slate-300 whitespace-nowrap">
                      {ev.event_type}
                    </td>
                    <td className="py-2 px-3 text-slate-400 max-w-[220px] truncate">
                      {ev.payload_snippet ? sanitizePayload(ev.payload_snippet, 56) : '—'}
                    </td>
                    <td className="py-2 px-3 text-right text-slate-300 whitespace-nowrap">
                      {formatBytes(ev.bytes_out)}
                    </td>
                    <td className={`py-2 px-4 text-right uppercase whitespace-nowrap ${statusClass}`}>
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
