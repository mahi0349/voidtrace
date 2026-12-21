import { memo, useMemo } from 'react';

const MATRIX_COLUMNS = [
  {
    tactic: 'Initial Access',
    techniques: [{ id: 'T1190', name: 'Exploit Public-Facing App' }],
  },
  {
    tactic: 'Credential Access',
    techniques: [{ id: 'T1110', name: 'Brute Force / Spray' }],
  },
  {
    tactic: 'Discovery',
    techniques: [{ id: 'T1046', name: 'Network Service Discovery' }],
  },
  {
    tactic: 'Command & Control',
    techniques: [
      { id: 'T1071', name: 'C2 Beaconing' },
      { id: 'T1071.004', name: 'DNS Tunneling' },
    ],
  },
  {
    tactic: 'Exfiltration',
    techniques: [{ id: 'T1048', name: 'Exfil Over Alt Protocol' }],
  },
  {
    tactic: 'Impact',
    techniques: [{ id: 'T1498', name: 'Network DoS' }],
  },
];

const MitreMatrix = memo(function MitreMatrix({ alerts, onSelectAlert }) {
  const { counts, latestByTech } = useMemo(() => {
    const c = {};
    const latest = {};
    for (const a of alerts || []) {
      const tid = a.mitre?.technique_id;
      if (!tid) continue;
      c[tid] = (c[tid] || 0) + 1;
      if (!latest[tid]) latest[tid] = a;
    }
    return { counts: c, latestByTech: latest };
  }, [alerts]);

  const activeTechniques = Object.keys(counts).length;

  return (
    <section aria-label="MITRE ATT&CK coverage matrix" className="soc-panel rounded-2xl p-5 overflow-hidden">
      <div className="absolute inset-x-0 top-0 h-[1px] bg-gradient-to-r from-cyan-400/55 via-amber-400/35 to-red-500/45" />
      <div className="flex flex-wrap items-center justify-between gap-2 mb-3.5">
        <div>
          <h2 className="text-sm font-bold uppercase tracking-[0.12em] text-slate-100">
            MITRE ATT&amp;CK Coverage Matrix
          </h2>
          <p className="text-xs font-mono text-slate-400 mt-0.5">
            Live tactic heatmap — click any active technique to inspect its latest alert
          </p>
        </div>
        <span className="rounded-full border border-cyan-500/35 bg-cyan-500/10 px-3 py-1 text-xs font-mono text-cyan-200">
          {activeTechniques} / 7 techniques active
        </span>
      </div>

      <div className="grid grid-cols-2 sm:grid-cols-3 lg:grid-cols-6 gap-2.5">
        {MATRIX_COLUMNS.map((col) => (
          <div
            key={col.tactic}
            className="rounded-xl border border-slate-800/90 bg-[#050b16]/85 p-3 flex flex-col gap-2"
          >
            <div className="text-[11px] font-mono font-bold uppercase tracking-wider text-slate-400 border-b border-slate-800 pb-1.5">
              {col.tactic}
            </div>
            <div className="space-y-2">
              {col.techniques.map((tech) => {
                const hitCount = counts[tech.id] || 0;
                const active = hitCount > 0;
                const heatCls =
                  hitCount >= 3
                    ? 'border-red-500/60 bg-red-500/15 text-red-200 hover:bg-red-500/25'
                    : hitCount >= 1
                      ? 'border-amber-500/55 bg-amber-500/15 text-amber-200 hover:bg-amber-500/25'
                      : 'border-slate-800 bg-[#080f1d]/70 text-slate-500';
                return (
                  <button
                    key={tech.id}
                    type="button"
                    disabled={!active}
                    onClick={() => {
                      if (active && onSelectAlert && latestByTech[tech.id]) {
                        onSelectAlert(latestByTech[tech.id]);
                      }
                    }}
                    className={`w-full text-left rounded-lg border px-2.5 py-2 transition-colors ${
                      active ? 'cursor-pointer' : 'cursor-default'
                    } ${heatCls}`}
                  >
                    <div className="flex items-center justify-between gap-1 font-mono text-xs font-bold">
                      <span>{tech.id}</span>
                      {active && (
                        <span className="rounded-full bg-black/40 px-1.5 py-0.5 text-[10px] tabular-nums">
                          {hitCount}
                        </span>
                      )}
                    </div>
                    <div className="mt-0.5 text-[11px] leading-snug opacity-90">
                      {tech.name}
                    </div>
                  </button>
                );
              })}
            </div>
          </div>
        ))}
      </div>
    </section>
  );
});

export default MitreMatrix;
