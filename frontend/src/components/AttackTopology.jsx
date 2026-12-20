import { memo, useMemo } from 'react';
import { SEVERITY_STYLES } from './utils.js';

const CORE_ASSETS = [
  { ip: '10.0.0.5', label: 'WEB', role: '10.0.0.5', x: 560, y: 78 },
  { ip: '10.0.0.8', label: 'DB', role: '10.0.0.8', x: 640, y: 150 },
  { ip: '10.0.0.12', label: 'SSH', role: '10.0.0.12', x: 560, y: 222 },
  { ip: '10.0.0.2', label: 'DNS', role: '10.0.0.2', x: 460, y: 112 },
  { ip: '10.0.0.15', label: 'API', role: '10.0.0.15', x: 460, y: 188 },
];

const ASSET_MAP = new Map(CORE_ASSETS.map((a) => [a.ip, a]));

const AttackTopology = memo(function AttackTopology({ events, alerts }) {
  const { sources, edges, blockedIps } = useMemo(() => {
    const blocked = new Set();
    const edgeMap = new Map();
    const srcMap = new Map();

    // Seed severity from alerts
    const alertSeverity = new Map();
    for (const a of alerts || []) {
      const cur = alertSeverity.get(a.src_ip);
      if (!cur || a.risk_score > cur.risk) {
        alertSeverity.set(a.src_ip, { severity: a.severity, risk: a.risk_score, status: a.status });
      }
      if (a.status === 'blocked') blocked.add(a.src_ip);
    }

    // Aggregate recent events (last 80) into unique src -> dst links
    for (const ev of (events || []).slice(0, 80)) {
      if (ev.status === 'blocked') blocked.add(ev.src_ip);
      const isExternalSrc = !ev.src_ip.startsWith('10.');
      const isAlertSrc = alertSeverity.has(ev.src_ip);
      if (!isExternalSrc && !isAlertSrc) continue;

      const targetAsset = ASSET_MAP.get(ev.dst_ip) ? ev.dst_ip : '10.0.0.5';
      const key = `${ev.src_ip}->${targetAsset}`;
      const existing = edgeMap.get(key) || {
        key,
        src: ev.src_ip,
        dst: targetAsset,
        count: 0,
        status: ev.status,
      };
      existing.count += 1;
      if (ev.status === 'blocked') existing.status = 'blocked';
      edgeMap.set(key, existing);

      if (!srcMap.has(ev.src_ip)) {
        const meta = alertSeverity.get(ev.src_ip) || { severity: 'low', risk: 0, status: ev.status };
        srcMap.set(ev.src_ip, { ip: ev.src_ip, ...meta, count: 0 });
      }
      srcMap.get(ev.src_ip).count += 1;
    }

    // Also include alerted sources even if their events scrolled out of feed
    for (const [ip, meta] of alertSeverity.entries()) {
      if (!srcMap.has(ip)) {
        srcMap.set(ip, { ip, ...meta, count: 1 });
        edgeMap.set(`${ip}->10.0.0.5`, {
          key: `${ip}->10.0.0.5`,
          src: ip,
          dst: '10.0.0.5',
          count: 1,
          status: meta.status,
        });
      }
    }

    const srcList = Array.from(srcMap.values())
      .sort((a, b) => b.risk - a.risk || b.count - a.count)
      .slice(0, 6);

    const allowedSrc = new Set(srcList.map((s) => s.ip));
    const filteredEdges = Array.from(edgeMap.values()).filter((e) => allowedSrc.has(e.src));

    return { sources: srcList, edges: filteredEdges, blockedIps: blocked };
  }, [events, alerts]);

  const srcPositions = new Map();
  sources.forEach((s, idx) => {
    const span = Math.max(sources.length - 1, 1);
    const y = sources.length === 1 ? 150 : 52 + (idx / span) * 196;
    srcPositions.set(s.ip, { x: 118, y });
  });

  return (
    <section aria-label="Live attack topology map" className="soc-panel rounded-2xl p-4 overflow-hidden">
      <div className="absolute inset-x-0 top-0 h-[1px] bg-gradient-to-r from-red-500/50 via-cyan-400/45 to-emerald-400/35" />
      <div className="flex flex-wrap items-center justify-between gap-2 mb-2.5">
        <div>
          <h2 className="text-[11px] font-bold uppercase tracking-[0.15em] text-slate-200">
            Live Attack Topology
          </h2>
          <p className="text-[10px] font-mono text-slate-500">
            Active external / alerted sources → protected internal assets
          </p>
        </div>
        <div className="flex items-center gap-3 text-[10px] font-mono text-slate-400">
          <span className="flex items-center gap-1.5">
            <span className="w-2.5 h-0.5 bg-red-400 inline-block" /> High/Critical
          </span>
          <span className="flex items-center gap-1.5">
            <span className="w-2.5 h-0.5 bg-cyan-400 inline-block" /> Active
          </span>
          <span className="flex items-center gap-1.5">
            <span className="w-2.5 h-0.5 bg-emerald-400/70 inline-block border-t border-dashed border-emerald-400" /> Blocked
          </span>
        </div>
      </div>

      <div className="relative rounded-xl border border-slate-800/80 bg-[#040914]/90 overflow-hidden">
        <svg viewBox="0 0 740 300" className="w-full h-[210px] sm:h-[235px]" role="img" aria-label="Network attack topology graph">
          <defs>
            <radialGradient id="hubGlow" cx="50%" cy="50%" r="50%">
              <stop offset="0%" stopColor="rgba(34,211,238,0.18)" />
              <stop offset="100%" stopColor="rgba(34,211,238,0)" />
            </radialGradient>
            <style>{`
              @keyframes flowDash {
                to { stroke-dashoffset: -24; }
              }
              .topo-edge-anim {
                stroke-dasharray: 6 6;
                animation: flowDash 1.1s linear infinite;
              }
            `}</style>
          </defs>

          {/* Subtle internal network zone ring */}
          <circle cx="550" cy="150" r="118" fill="url(#hubGlow)" stroke="rgba(34,211,238,0.16)" strokeDasharray="4 6" />
          <text x="550" y="25" textAnchor="middle" className="fill-cyan-400/70 font-mono text-[10px] font-semibold tracking-widest">
            INTERNAL LAN (10.0.0.0/24)
          </text>
          <text x="118" y="25" textAnchor="middle" className="fill-slate-500 font-mono text-[10px] font-semibold tracking-widest">
            THREAT SOURCES
          </text>

          {/* Edges */}
          {edges.map((edge) => {
            const p1 = srcPositions.get(edge.src);
            const p2 = ASSET_MAP.get(edge.dst);
            if (!p1 || !p2) return null;
            const isBlocked = edge.status === 'blocked' || blockedIps.has(edge.src);
            const srcMeta = sources.find((s) => s.ip === edge.src);
            const sev = srcMeta?.severity || 'low';
            const stroke = isBlocked
              ? '#34d399'
              : sev === 'critical' || sev === 'high'
                ? '#ef4444'
                : sev === 'medium'
                  ? '#f59e0b'
                  : '#22d3ee';
            const mx = (p1.x + p2.x) / 2;
            const pathD = `M ${p1.x + 18} ${p1.y} C ${mx} ${p1.y}, ${mx} ${p2.y}, ${p2.x - 22} ${p2.y}`;
            return (
              <path
                key={edge.key}
                d={pathD}
                fill="none"
                stroke={stroke}
                strokeWidth={Math.min(3.5, 1.4 + edge.count * 0.15)}
                strokeOpacity={isBlocked ? 0.45 : 0.78}
                className={isBlocked ? '' : 'topo-edge-anim'}
              />
            );
          })}

          {/* Internal asset nodes */}
          {CORE_ASSETS.map((asset) => (
            <g key={asset.ip} transform={`translate(${asset.x}, ${asset.y})`}>
              <circle r="21" fill="#091224" stroke="#22d3ee" strokeWidth="1.6" strokeOpacity="0.65" />
              <text y="-2" textAnchor="middle" className="fill-cyan-200 font-mono text-[10px] font-bold">
                {asset.label}
              </text>
              <text y="10" textAnchor="middle" className="fill-slate-400 font-mono text-[7.5px]">
                {asset.ip.split('.').slice(2).join('.')}
              </text>
            </g>
          ))}

          {/* Source nodes */}
          {sources.length === 0 ? (
            <text x="190" y="154" textAnchor="middle" className="fill-slate-500 font-mono text-xs">
              Waiting for active hostile traffic…
            </text>
          ) : (
            sources.map((src) => {
              const pos = srcPositions.get(src.ip);
              const style = SEVERITY_STYLES[src.severity] || SEVERITY_STYLES.low;
              const isBlocked = blockedIps.has(src.ip);
              return (
                <g key={src.ip} transform={`translate(${pos.x}, ${pos.y})`}>
                  <rect
                    x="-82"
                    y="-14"
                    width="102"
                    height="28"
                    rx="7"
                    fill="#081020"
                    stroke={isBlocked ? '#34d399' : style.hex}
                    strokeWidth="1.5"
                    strokeOpacity={isBlocked ? 0.65 : 0.9}
                  />
                  <circle
                    cx="-70"
                    cy="0"
                    r="3.2"
                    fill={isBlocked ? '#34d399' : style.hex}
                  />
                  <text
                    x="-62"
                    y="3.5"
                    className="fill-slate-100 font-mono text-[9.5px] font-semibold"
                  >
                    {src.ip}
                  </text>
                </g>
              );
            })
          )}
        </svg>
      </div>
    </section>
  );
});

export default AttackTopology;
