import { useRef, useState } from 'react';
import { ingestEvents } from '../api.js';

export default function JsonlReplay({ onReplayed }) {
  const inputRef = useRef(null);
  const [dragging, setDragging] = useState(false);
  const [busy, setBusy] = useState(false);
  const [result, setResult] = useState(null);
  const [error, setError] = useState('');

  const processFile = async (file) => {
    if (!file) return;
    setBusy(true);
    setError('');
    setResult(null);

    try {
      const text = await file.text();
      const parsed = [];
      for (const line of text.split(/\r?\n/)) {
        const trimmed = line.trim();
        if (!trimmed) continue;
        parsed.push(JSON.parse(trimmed));
      }
      if (parsed.length === 0) {
        throw new Error('The selected file contains no JSONL event lines.');
      }

      let accepted = 0;
      let blocked = 0;
      let allowlisted = 0;
      let alertsTriggered = 0;

      for (let i = 0; i < parsed.length; i += 100) {
        const chunk = parsed.slice(i, i + 100);
        const res = await ingestEvents(chunk);
        accepted += res.accepted || 0;
        blocked += res.blocked || 0;
        allowlisted += res.allowlisted || 0;
        alertsTriggered += res.alerts_triggered || 0;
      }

      setResult({
        fileName: file.name,
        accepted,
        blocked,
        allowlisted,
        alertsTriggered,
      });
      if (onReplayed) onReplayed();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to replay JSONL file');
    } finally {
      setBusy(false);
      if (inputRef.current) inputRef.current.value = '';
    }
  };

  return (
    <section aria-label="Browser JSONL log replay" className="soc-panel rounded-2xl p-5 overflow-hidden">
      <div className="absolute inset-x-0 top-0 h-[1px] bg-gradient-to-r from-cyan-400/50 via-indigo-400/30 to-transparent" />
      <div className="flex flex-wrap items-center justify-between gap-3 mb-3">
        <div>
          <h2 className="text-sm font-bold uppercase tracking-[0.12em] text-slate-100">
            Replay JSONL Log
          </h2>
          <p className="text-xs font-mono text-slate-400 mt-0.5">
            Drop a synthetic log file (e.g. data/sample_events.jsonl) to ingest directly into VoidTrace.
          </p>
        </div>

        <button
          type="button"
          disabled={busy}
          onClick={() => inputRef.current?.click()}
          className="rounded-xl border border-cyan-500/45 bg-cyan-500/15 px-3.5 py-2 text-xs font-semibold text-cyan-200 hover:bg-cyan-500/25 transition-colors cursor-pointer disabled:opacity-50"
        >
          {busy ? 'Ingesting…' : '↑ Choose .jsonl File'}
        </button>
        <input
          ref={inputRef}
          type="file"
          accept=".jsonl,.json,.log,.txt"
          className="hidden"
          onChange={(e) => processFile(e.target.files?.[0])}
        />
      </div>

      <div
        onDragOver={(e) => {
          e.preventDefault();
          setDragging(true);
        }}
        onDragLeave={() => setDragging(false)}
        onDrop={(e) => {
          e.preventDefault();
          setDragging(false);
          processFile(e.dataTransfer.files?.[0]);
        }}
        onClick={() => inputRef.current?.click()}
        role="button"
        tabIndex={0}
        onKeyDown={(e) => {
          if (e.key === 'Enter' || e.key === ' ') {
            e.preventDefault();
            inputRef.current?.click();
          }
        }}
        className={`rounded-xl border-2 border-dashed px-4 py-5 text-center transition-colors cursor-pointer ${
          dragging
            ? 'border-cyan-400 bg-cyan-500/10 text-cyan-200'
            : 'border-slate-700/80 bg-[#050b16]/70 text-slate-400 hover:border-cyan-500/45 hover:text-slate-200'
        }`}
      >
        <p className="text-xs font-mono">
          {busy
            ? 'Streaming batches to POST /api/events/ingest…'
            : 'Drag & drop a .jsonl event log here, or click to browse'}
        </p>
      </div>

      {result && (
        <div className="mt-3 rounded-xl border border-emerald-500/35 bg-emerald-950/25 px-4 py-2.5 text-xs font-mono text-emerald-200 flex flex-wrap items-center justify-between gap-2">
          <span>
            Replayed <strong>{result.fileName}</strong>: {result.accepted} accepted · {result.alertsTriggered} alerts triggered · {result.blocked} blocked
          </span>
          {result.allowlisted > 0 && <span>{result.allowlisted} allowlisted</span>}
        </div>
      )}

      {error && (
        <div role="alert" className="mt-3 rounded-xl border border-red-500/45 bg-red-950/35 px-4 py-2.5 text-xs font-mono text-red-200">
          {error}
        </div>
      )}
    </section>
  );
}
