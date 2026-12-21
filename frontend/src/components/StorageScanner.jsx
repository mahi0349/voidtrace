import { useEffect, useRef, useState } from 'react';
import {
  getQuarantine,
  quarantineArtifact,
  restoreQuarantine,
  scanStagingStorage,
  scanUploadedFile,
} from '../api.js';
import { SEVERITY_STYLES, formatBytes, formatTime } from './utils.js';

function arrayBufferToBase64(buffer) {
  const bytes = new Uint8Array(buffer);
  let binary = '';
  for (let i = 0; i < bytes.byteLength; i += 1) {
    binary += String.fromCharCode(bytes[i]);
  }
  return btoa(binary);
}

export default function StorageScanner({ onAuditChanged }) {
  const fileInputRef = useRef(null);
  const [results, setResults] = useState([]);
  const [quarantine, setQuarantine] = useState([]);
  const [busy, setBusy] = useState(false);
  const [dragging, setDragging] = useState(false);
  const [message, setMessage] = useState('');
  const [error, setError] = useState('');

  const loadQuarantine = async () => {
    try {
      const q = await getQuarantine();
      setQuarantine(Array.isArray(q) ? q : []);
    } catch {
      // ignore transient fetch errors
    }
  };

  useEffect(() => {
    loadQuarantine();
  }, []);

  const handleScanStaging = async () => {
    setBusy(true);
    setError('');
    setMessage('');
    try {
      const res = await scanStagingStorage();
      setResults(res.results || []);
      setMessage(
        `Scanned ${res.scanned} staged artifact(s) in data/storage_sim/ — ${res.threats_found} suspicious file(s) flagged.`,
      );
      if (onAuditChanged) onAuditChanged();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Staging scan failed');
    } finally {
      setBusy(false);
    }
  };

  const handleUploadFiles = async (fileList) => {
    const files = Array.from(fileList || []);
    if (files.length === 0) return;
    setBusy(true);
    setError('');
    setMessage('');
    try {
      const uploadedResults = [];
      for (const file of files.slice(0, 10)) {
        const buf = await file.arrayBuffer();
        const b64 = arrayBufferToBase64(buf);
        const res = await scanUploadedFile(file.name, b64);
        uploadedResults.push(res);
      }
      setResults((prev) => [...uploadedResults, ...prev]);
      const threats = uploadedResults.filter((r) => r.risk_score >= 40).length;
      setMessage(
        `Scanned ${uploadedResults.length} uploaded file(s) in memory — ${threats} threat(s) detected.`,
      );
      if (onAuditChanged) onAuditChanged();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Upload scan failed');
    } finally {
      setBusy(false);
      if (fileInputRef.current) fileInputRef.current.value = '';
    }
  };

  const handleQuarantine = async (item) => {
    setBusy(true);
    setError('');
    try {
      await quarantineArtifact({
        sha256: item.sha256,
        filename: item.filename,
        reason: item.findings?.[0] || 'Suspicious artifact',
        risk_score: item.risk_score,
      });
      setResults((prev) =>
        prev.map((r) => (r.sha256 === item.sha256 ? { ...r, status: 'quarantined' } : r)),
      );
      await loadQuarantine();
      if (onAuditChanged) onAuditChanged();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Quarantine failed');
    } finally {
      setBusy(false);
    }
  };

  const handleRestore = async (sha256) => {
    setBusy(true);
    setError('');
    try {
      await restoreQuarantine(sha256);
      setResults((prev) =>
        prev.map((r) =>
          r.sha256 === sha256
            ? { ...r, status: r.risk_score >= 40 ? 'threat' : 'clean' }
            : r,
        ),
      );
      await loadQuarantine();
      if (onAuditChanged) onAuditChanged();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Restore failed');
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="space-y-5">
      {/* Scanner Control & Dropzone */}
      <section aria-label="Sandboxed storage threat scanner" className="soc-panel rounded-2xl p-5 overflow-hidden">
        <div className="absolute inset-x-0 top-0 h-[1px] bg-gradient-to-r from-cyan-400/60 via-amber-400/35 to-red-500/45" />
        <div className="flex flex-wrap items-center justify-between gap-3 mb-4">
          <div>
            <h2 className="text-sm font-bold uppercase tracking-[0.12em] text-slate-100">
              Sandboxed Storage &amp; Artifact Scanner
            </h2>
            <p className="text-xs font-mono text-slate-400 mt-0.5">
              Static SHA-256, Shannon entropy, YARA-style signatures &amp; secret-leak scan (zero execution, safe local sandbox).
            </p>
          </div>

          <div className="flex flex-wrap items-center gap-2">
            <button
              type="button"
              disabled={busy}
              onClick={handleScanStaging}
              className="rounded-xl bg-gradient-to-r from-cyan-400 to-sky-500 px-4 py-2 text-xs font-bold text-slate-950 cyan-glow hover:brightness-110 transition-all cursor-pointer disabled:opacity-50"
            >
              {busy ? 'Scanning…' : '▶ Scan Demo Storage'}
            </button>
            <button
              type="button"
              disabled={busy}
              onClick={() => fileInputRef.current?.click()}
              className="rounded-xl border border-cyan-500/45 bg-cyan-500/15 px-3.5 py-2 text-xs font-semibold text-cyan-200 hover:bg-cyan-500/25 transition-colors cursor-pointer disabled:opacity-50"
            >
              ↑ Scan Custom File
            </button>
            <input
              ref={fileInputRef}
              type="file"
              multiple
              className="hidden"
              onChange={(e) => handleUploadFiles(e.target.files)}
            />
          </div>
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
            handleUploadFiles(e.dataTransfer.files);
          }}
          onClick={() => fileInputRef.current?.click()}
          role="button"
          tabIndex={0}
          onKeyDown={(e) => {
            if (e.key === 'Enter' || e.key === ' ') {
              e.preventDefault();
              fileInputRef.current?.click();
            }
          }}
          className={`rounded-xl border-2 border-dashed px-4 py-6 text-center transition-colors cursor-pointer ${
            dragging
              ? 'border-cyan-400 bg-cyan-500/10 text-cyan-200'
              : 'border-slate-700/80 bg-[#050b16]/70 text-slate-400 hover:border-cyan-500/45 hover:text-slate-200'
          }`}
        >
          <p className="text-xs font-mono">
            Drag &amp; drop files here (max 1 MB each) for instant static threat inspection, or click <strong>Scan Demo Storage</strong> above.
          </p>
        </div>

        {message && (
          <div className="mt-3 rounded-xl border border-cyan-500/35 bg-cyan-950/25 px-4 py-2.5 text-xs font-mono text-cyan-200">
            {message}
          </div>
        )}
        {error && (
          <div role="alert" className="mt-3 rounded-xl border border-red-500/45 bg-red-950/35 px-4 py-2.5 text-xs font-mono text-red-200">
            {error}
          </div>
        )}
      </section>

      {/* Scan Results Table */}
      <section aria-label="Storage scan results" className="soc-panel rounded-2xl overflow-hidden">
        <div className="flex items-center justify-between border-b border-slate-800/90 px-5 py-3.5">
          <h3 className="text-sm font-bold uppercase tracking-[0.12em] text-slate-100">
            Scan Findings ({results.length})
          </h3>
        </div>

        {results.length === 0 ? (
          <div className="p-10 text-center text-sm font-mono text-slate-400">
            No scan run yet. Click <span className="text-cyan-300">▶ Scan Demo Storage</span> to inspect staged test artifacts.
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse text-xs">
              <thead className="bg-[#080d18] text-slate-300 font-mono border-b border-slate-800">
                <tr>
                  <th className="py-3 px-4 font-semibold">Artifact</th>
                  <th className="py-3 px-3 font-semibold">Risk</th>
                  <th className="py-3 px-3 font-semibold">Entropy</th>
                  <th className="py-3 px-3 font-semibold">MITRE</th>
                  <th className="py-3 px-3 font-semibold">Detections / Findings</th>
                  <th className="py-3 px-4 font-semibold text-right">Action</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/60">
                {results.map((item) => {
                  const sev = SEVERITY_STYLES[item.severity] || SEVERITY_STYLES.low;
                  const isQ = item.status === 'quarantined';
                  return (
                    <tr key={`${item.source}-${item.sha256}-${item.filename}`} className="hover:bg-slate-800/35">
                      <td className="py-3 px-4">
                        <div className="font-mono text-sm font-semibold text-slate-100">
                          {item.filename}
                        </div>
                        <div className="font-mono text-[11px] text-slate-500">
                          {formatBytes(item.size_bytes)} · sha256:{item.sha256.slice(0, 12)}… · {item.source}
                        </div>
                      </td>
                      <td className="py-3 px-3 whitespace-nowrap">
                        <span className={`inline-flex rounded border px-2 py-0.5 font-mono text-[11px] font-bold ${sev.badge}`}>
                          {item.risk_score}/100 · {sev.label}
                        </span>
                      </td>
                      <td className="py-3 px-3 font-mono text-slate-300 whitespace-nowrap">
                        {item.entropy.toFixed(2)}
                      </td>
                      <td className="py-3 px-3 font-mono whitespace-nowrap">
                        <span className="rounded border border-slate-700 bg-slate-900 px-2 py-0.5 text-[11px] text-cyan-300">
                          {item.mitre?.technique_id}
                        </span>
                      </td>
                      <td className="py-3 px-3 text-slate-300 max-w-md">
                        {item.findings.join(' · ')}
                      </td>
                      <td className="py-3 px-4 text-right whitespace-nowrap">
                        {isQ ? (
                          <span className="rounded-full border border-emerald-500/40 bg-emerald-500/15 px-2.5 py-1 font-mono text-[11px] text-emerald-300">
                            Quarantined
                          </span>
                        ) : item.risk_score >= 40 ? (
                          <button
                            type="button"
                            disabled={busy}
                            onClick={() => handleQuarantine(item)}
                            className="rounded-lg border border-red-500/50 bg-red-500/15 px-3 py-1.5 text-xs font-semibold text-red-200 hover:bg-red-500/25 transition-colors cursor-pointer"
                          >
                            Quarantine
                          </button>
                        ) : (
                          <span className="font-mono text-xs text-emerald-400">Clean</span>
                        )}
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </section>

      {/* Simulated Quarantine Vault */}
      <section aria-label="Simulated quarantine vault" className="soc-panel rounded-2xl overflow-hidden">
        <div className="flex items-center justify-between border-b border-slate-800/90 px-5 py-3.5">
          <h3 className="text-sm font-bold uppercase tracking-[0.12em] text-slate-100">
            Simulated Quarantine Vault ({quarantine.length})
          </h3>
        </div>

        {quarantine.length === 0 ? (
          <div className="p-8 text-center text-xs font-mono text-slate-500">
            No artifacts currently quarantined.
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse font-mono text-xs">
              <thead className="bg-[#080d18] text-slate-300 border-b border-slate-800">
                <tr>
                  <th className="py-2.5 px-4">Filename</th>
                  <th className="py-2.5 px-3">SHA-256</th>
                  <th className="py-2.5 px-3">Reason</th>
                  <th className="py-2.5 px-3">Quarantined At</th>
                  <th className="py-2.5 px-4 text-right">Action</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/60">
                {quarantine.map((q) => (
                  <tr key={q.sha256} className="hover:bg-slate-800/35">
                    <td className="py-2.5 px-4 text-red-300 font-semibold">{q.filename}</td>
                    <td className="py-2.5 px-3 text-slate-400">{q.sha256.slice(0, 16)}…</td>
                    <td className="py-2.5 px-3 text-slate-300 font-sans">{q.reason}</td>
                    <td className="py-2.5 px-3 text-slate-400">{formatTime(q.quarantined_at)}</td>
                    <td className="py-2.5 px-4 text-right">
                      <button
                        type="button"
                        disabled={busy}
                        onClick={() => handleRestore(q.sha256)}
                        className="rounded-md border border-slate-600 bg-slate-800 px-2.5 py-1 text-[11px] text-slate-200 hover:border-cyan-400 hover:text-cyan-200 cursor-pointer"
                      >
                        Restore
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>
    </div>
  );
}

