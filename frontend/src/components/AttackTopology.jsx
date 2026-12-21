import { memo, useMemo } from 'react';
import { SEVERITY_STYLES } from './utils.js';

const CORE_ASSETS = [
  { ip: '10.0.0.5', label: 'WEB', port: ':443', x: 640, y: 66 },
  { ip: '10.0.0.2', label: 'DNS', port: ':53', x: 560, y: 112 },
  { ip: '10.0.0.8', label: 'DB', port: ':5432', x: 688, y: 155 },
  { ip: '10.0.0.15', label: 'API', port: ':8080', x: 560, y: 198 },
  { ip: '10.0.0.12', label: 'SSH', port: ':22', x: 640, y: 244 },
];

const ASSET_MAP = new Map(CORE_ASSETS.map((a) => [a.ip, a]));
const SHIELD_HUB = { x: 390, y: 155 };

const AttackTopology = memo(function AttackTopology({
  events,
  alerts,
  onSelectSource,
  onSelectAsset,
}) {
  const { sources, edges, blockedIps } = useMemo(() => {
    const blocked = new Set();
    const edgeMap = new Map();
    const srcMap = new Map();

    const alertSeverity = new Map();
    for (const a of alerts || []) {
      const cur = alertSeverity.get(a.src_ip);
      if (!cur || a.risk_score > cur.risk) {
        alertSeverity.set(a.src_ip, {
          severity: a.severity,
          risk: a.risk_score,
          status: a.status,
        });
      }
      if (a.status === 'blocked') blocked.add(a.src_ip);
    }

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
        const meta = alertSeverity.get(ev.src_ip) || {
          severity: 'low',
          risk: 0,
          status: ev.status,
        };
        srcMap.set(ev.src_ip, { ip: ev.src_ip, ...meta, count: 0 });
      }
      srcMap.get(ev.src_ip).count += 1;
    }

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
      .slice(0, 5);

    const allowedSrc = new Set(srcList.map((s) => s.ip));
    const filteredEdges = Array.from(edgeMap.values()).filter((e) => allowedSrc.has(e.src));

    return { sources: srcList, edges: filteredEdges, blockedIps: blocked };
  }, [events, alerts]);

  const srcPositions = new Map();
  sources.forEach((s, idx) => {
    const span = Math.max(sources.length - 1, 1);
    const y = sources.length === 1 ? 155 : 54 + (idx / span) * 202;
    srcPositions.set(s.ip, { x: 122, y });
  });

  // Deduplicate internal hub -> asset links for active edges
  const activeDsts = new Set(
    edges
      .filter((e) => e.status !== 'blocked' && !blockedIps.has(e.src))
      .map((e) => e.dst),
  );

  return (
    <section
      aria-label="Live attack topology map"
      className="soc-panel rounded-2xl p-5 overflow-hidden"
    >
      <div className="absolute inset-x-0 top-0 h-[1px] bg-gradient-to-r from-red-500/45 via-cyan-400/55 to-emerald-400/35" />

      <div className="flex flex-wrap items-center justify-between gap-2 mb-3">
        <div>
          <h2 className="text-sm font-bold uppercase tracking-[0.12em] text-slate-100">
            Threat Vector Topology
          </h2>
          <p className="text-xs font-mono text-slate-400 mt-0.5">
            External sources → VoidTrace inspection core → protected LAN assets (click any node to inspect)
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-4 text-xs font-mono text-slate-300">
          <span className="flex items-center gap-1.5">
            <span className="w-2.5 h-0.5 bg-red-400 inline-block" /> Critical / High
          </span>
          <span className="flex items-center gap-1.5">
            <span className="w-2.5 h-0.5 bg-amber-400 inline-block" /> Medium
          </span>
          <span className="flex items-center gap-1.5">
            <span className="w-2.5 h-0.5 bg-cyan-400 inline-block" /> Active Flow
          </span>
          <span className="flex items-center gap-1.5">
            <span className="w-2.5 h-0.5 bg-emerald-400/80 inline-block" /> Contained
          </span>
        </div>
      </div>

      <div className="relative rounded-xl border border-cyan-500/15 bg-[#030711] overflow-hidden">
        <svg
          viewBox="0 0 780 310"
          className="w-full h-[270px] sm:h-[305px]"
          role="img"
          aria-label="Minimal sci-fi network attack topology"
        >
          <defs>
            <radialGradient id="coreAura" cx="50%" cy="50%" r="50%">
              <stop offset="0%" stopColor="rgba(34,211,238,0.22)" />
              <stop offset="60%" stopColor="rgba(34,211,238,0.05)" />
              <stop offset="100%" stopColor="rgba(34,211,238,0)" />
            </radialGradient>
            <pattern id="hudDots" width="20" height="20" patternUnits="userSpaceOnUse">
              <circle cx="1.5" cy="1.5" r="0.7" fill="rgba(148,163,184,0.14)" />
            </pattern>
            <style>{`
              @keyframes sciFlow {
                to { stroke-dashoffset: -28; }
              }
              @keyframes slowSpin {
                from { transform: rotate(0deg); }
                to { transform: rotate(360deg); }
              }
              .sci-edge {
                stroke-dasharray: 5 9;
                animation: sciFlow 1.05s linear infinite;
              }
              .sci-ring {
                transform-origin: ${SHIELD_HUB.x}px ${SHIELD_HUB.y}px;
                animation: slowSpin 26s linear infinite;
              }
            `}</style>
          </defs>

          {/* Subtle dot matrix */}
          <rect width="780" height="310" fill="url(#hudDots)" />

          {/* Minimal HUD corner brackets */}
          <path d="M 14 26 L 14 14 L 28 14" fill="none" stroke="rgba(34,211,238,0.35)" strokeWidth="1.2" />
          <path d="M 752 14 L 766 14 L 766 26" fill="none" stroke="rgba(34,211,238,0.35)" strokeWidth="1.2" />
          <path d="M 14 284 L 14 296 L 28 296" fill="none" stroke="rgba(34,211,238,0.35)" strokeWidth="1.2" />
          <path d="M 752 296 L 766 296 L 766 284" fill="none" stroke="rgba(34,211,238,0.35)" strokeWidth="1.2" />

          {/* Zone Headers */}
          <text x="122" y="26" textAnchor="middle" className="fill-slate-500 font-mono text-[9.5px] font-semibold tracking-[0.22em]">
            INGRESS SOURCES
          </text>
          <text x={SHIELD_HUB.x} y="26" textAnchor="middle" className="fill-cyan-400/75 font-mono text-[9.5px] font-semibold tracking-[0.22em]">
            INSPECTION CORE
          </text>
          <text x="625" y="26" textAnchor="middle" className="fill-slate-400 font-mono text-[9.5px] font-semibold tracking-[0.22em]">
            LAN 10.0.0.0/24
          </text>

          {/* Concentric minimal radar rings around Inspection Core */}
          <circle cx={SHIELD_HUB.x} cy={SHIELD_HUB.y} r="96" fill="url(#coreAura)" />
          <circle
            cx={SHIELD_HUB.x}
            cy={SHIELD_HUB.y}
            r="82"
            fill="none"
            stroke="rgba(34,211,238,0.12)"
            strokeWidth="1"
            strokeDasharray="3 7"
            className="sci-ring"
          />
          <circle
            cx={SHIELD_HUB.x}
            cy={SHIELD_HUB.y}
            r="52"
            fill="none"
            stroke="rgba(34,211,238,0.20)"
            strokeWidth="1"
          />

          {/* Static faint backbone links from Core -> Assets */}
          {CORE_ASSETS.map((asset) => {
            const isTargeted = activeDsts.has(asset.ip);
            const pathD = `M ${SHIELD_HUB.x + 28} ${SHIELD_HUB.y} C ${SHIELD_HUB.x + 95} ${SHIELD_HUB.y}, ${asset.x - 95} ${asset.y}, ${asset.x - 28} ${asset.y}`;
            return (
              <path
                key={`link-${asset.ip}`}
                d={pathD}
                fill="none"
                stroke={isTargeted ? '#22d3ee' : 'rgba(148,163,184,0.14)'}
                strokeWidth={isTargeted ? 1.8 : 1}
                strokeOpacity={isTargeted ? 0.72 : 1}
                className={isTargeted ? 'sci-edge' : ''}
              />
            );
          })}

          {/* Dynamic threat source -> Inspection Core vectors */}
          {edges.map((edge) => {
            const p1 = srcPositions.get(edge.src);
            if (!p1) return null;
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
            const pathD = `M ${p1.x + 68} ${p1.y} C ${p1.x + 145} ${p1.y}, ${SHIELD_HUB.x - 105} ${SHIELD_HUB.y}, ${SHIELD_HUB.x - 30} ${SHIELD_HUB.y}`;
            return (
              <g key={edge.key}>
                {/* Soft base glow line */}
                <path
                  d={pathD}
                  fill="none"
                  stroke={stroke}
                  strokeWidth={isBlocked ? 1 : 1.5}
                  strokeOpacity={isBlocked ? 0.25 : 0.22}
                />
                {/* Animated data pulse */}
                {!isBlocked && (
                  <path
                    d={pathD}
                    fill="none"
                    stroke={stroke}
                    strokeWidth={Math.min(3, 1.5 + edge.count * 0.12)}
                    strokeOpacity={0.9}
                    className="sci-edge"
                  />
                )}
              </g>
            );
          })}

          {/* Central VoidTrace Hexagonal Shield Node */}
          <g transform={`translate(${SHIELD_HUB.x}, ${SHIELD_HUB.y})`}>
            <polygon
              points="0,-30 26,-15 26,15 0,30 -26,15 -26,-15"
              fill="#061020"
              stroke="#22d3ee"
              strokeWidth="1.6"
            />
            <polygon
              points="0,-22 19,-11 19,11 0,22 -19,11 -19,-11"
              fill="rgba(34,211,238,0.08)"
              stroke="rgba(34,211,238,0.35)"
              strokeWidth="1"
            />
            <text y="-2" textAnchor="middle" className="fill-cyan-200 font-mono text-[9px] font-bold tracking-wider">
              VOID
            </text>
            <text y="9" textAnchor="middle" className="fill-cyan-400 font-mono text-[8px] font-semibold tracking-wider">
              CORE
            </text>
          </g>

          {/* Protected LAN Asset Nodes */}
          {CORE_ASSETS.map((asset) => {
            const isTargeted = activeDsts.has(asset.ip);
            return (
              <g
                key={asset.ip}
                transform={`translate(${asset.x}, ${asset.y})`}
                role="button"
                tabIndex={0}
                aria-label={`Filter telemetry for ${asset.label} (${asset.ip})`}
                onClick={() => onSelectAsset && onSelectAsset(asset.ip)}
                onKeyDown={(e) => {
                  if (e.key === 'Enter' || e.key === ' ') {
                    e.preventDefault();
                    if (onSelectAsset) onSelectAsset(asset.ip);
                  }
                }}
                className="cursor-pointer group"
              >
                <rect
                  x="-28"
                  y="-17"
                  width="56"
                  height="34"
                  rx="8"
                  fill="#071021"
                  stroke={isTargeted ? '#22d3ee' : 'rgba(56,189,248,0.32)'}
                  strokeWidth={isTargeted ? '1.6' : '1.1'}
                />
                <text y="-2" textAnchor="middle" className="fill-slate-100 group-hover:fill-cyan-300 font-mono text-[10px] font-bold">
                  {asset.label}
                </text>
                <text y="10" textAnchor="middle" className="fill-cyan-300/75 font-mono text-[8px]">
                  {asset.ip.split('.').slice(2).join('.')}{asset.port}
                </text>
              </g>
            );
          })}

          {/* Threat Source Nodes */}
          {sources.length === 0 ? (
            <text x="165" y="159" textAnchor="middle" className="fill-slate-500 font-mono text-xs">
              No active threat vectors
            </text>
          ) : (
            sources.map((src) => {
              const pos = srcPositions.get(src.ip);
              const style = SEVERITY_STYLES[src.severity] || SEVERITY_STYLES.low;
              const isBlocked = blockedIps.has(src.ip);
              const accent = isBlocked ? '#34d399' : style.hex;
              return (
                <g
                  key={src.ip}
                  transform={`translate(${pos.x}, ${pos.y})`}
                  role="button"
                  tabIndex={0}
                  aria-label={`Inspect alerts from ${src.ip}`}
                  onClick={() => onSelectSource && onSelectSource(src.ip)}
                  onKeyDown={(e) => {
                    if (e.key === 'Enter' || e.key === ' ') {
                      e.preventDefault();
                      if (onSelectSource) onSelectSource(src.ip);
                    }
                  }}
                  className="cursor-pointer group"
                >
                  <rect
                    x="-78"
                    y="-15"
                    width="146"
                    height="30"
                    rx="7"
                    fill="#070e1c"
                    stroke={accent}
                    strokeWidth="1.3"
                    strokeOpacity={isBlocked ? 0.65 : 0.9}
                  />
                  <circle cx="-63" cy="0" r="3.5" fill={accent} />
                  <text x="-53" y="3.5" className="fill-slate-100 group-hover:fill-cyan-200 font-mono text-[10px] font-semibold">
                    {src.ip}
                  </text>
                  <text x="58" y="3.5" textAnchor="end" className="fill-slate-400 font-mono text-[8.5px]">
                    {isBlocked ? 'BLK' : src.risk > 0 ? `${src.risk}` : 'OK'}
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
