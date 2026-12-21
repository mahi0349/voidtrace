import { memo, useMemo } from 'react';

const POSTURE_META = {
  healthy: {
    label: 'HEALTHY',
    hex: '#10b981',
    text: 'text-emerald-300',
    badge: 'border-emerald-500/45 bg-emerald-500/15 text-emerald-200',
    stripe: 'from-emerald-400 via-teal-400/40 to-transparent',
  },
  guarded: {
    label: 'GUARDED',
    hex: '#f59e0b',
    text: 'text-amber-300',
    badge: 'border-amber-500/45 bg-amber-500/15 text-amber-200',
    stripe: 'from-amber-400 via-yellow-400/40 to-transparent',
  },
  degraded: {
    label: 'DEGRADED',
    hex: '#f97316',
    text: 'text-orange-300',
    badge: 'border-orange-500/50 bg-orange-500/15 text-orange-200',
    stripe: 'from-orange-500 via-amber-500/45 to-transparent',
  },
  critical: {
    label: 'AT RISK',
    hex: '#ef4444',
    text: 'text-red-300',
    badge: 'border-red-500/60 bg-red-500/20 text-red-200 critical-glow',
    stripe: 'from-red-500 via-rose-500/50 to-transparent',
  },
};

const SecurityPostureCard = memo(function SecurityPostureCard({ stats, alerts, onNavigateAlerts }) {
  const score = stats?.posture_score ?? 100;
  const statusKey = stats?.posture_status || 'healthy';
  const meta = POSTURE_META[statusKey] || POSTURE_META.healthy;

  const deductions = useMemo(() => {
    const counts = { critical: 0, high: 0, medium: 0, low: 0 };
    for (const a of alerts || []) {
      if (a.status === 'open' || a.status === 'investigating') {
        if (counts[a.severity] !== undefined) counts[a.severity] += 1;
      }
    }
    return counts;
  }, [alerts]);

  const activeTotal =
    deductions.critical + deductions.high + deductions.medium + deductions.low;

  const radius = 44;
  const circumference = Math.PI * radius;
  const dashOffset = circumference - (Math.max(0, Math.min(100, score)) / 100) * circumference;

  return (
    <section
      aria-label="Network Security Posture Score"
      className="soc-panel soc-panel-hover rounded-2xl p-5 overflow-hidden"
    >
      <div className={`absolute inset-x-0 top-0 h-[2px] bg-gradient-to-r ${meta.stripe}`} />

      <div className="flex flex-wrap items-center justify-between gap-4">
        {/* Left: Gauge + Status */}
        <div className="flex items-center gap-5">
          <div className="shrink-0">
            <svg viewBox="0 0 112 64" className="w-36 h-20 overflow-visible" aria-label={`Posture score ${score} out of 100`}>
              <path
                d="M 12 56 A 44 44 0 0 1 100 56"
                fill="none"
                stroke="rgba(51, 65, 85, 0.55)"
                strokeWidth="10"
                strokeLinecap="round"
              />
              <path
                d="M 12 56 A 44 44 0 0 1 100 56"
                fill="none"
                stroke={meta.hex}
                strokeWidth="10"
                strokeLinecap="round"
                strokeDasharray={circumference}
                strokeDashoffset={dashOffset}
                style={{
                  transition: 'stroke-dashoffset 0.45s ease, stroke 0.35s ease',
                  filter: `drop-shadow(0 0 8px ${meta.hex}88)`,
                }}
              />
              <text
                x="56"
                y="50"
                textAnchor="middle"
                className="fill-slate-100 font-mono text-2xl font-bold"
              >
                {score}
              </text>
            </svg>
          </div>

          <div>
            <div className="flex flex-wrap items-center gap-2.5">
              <h2 className="text-sm font-bold uppercase tracking-[0.12em] text-slate-100">
                Network Security Posture
              </h2>
              <span className={`rounded-full border px-2.5 py-0.5 font-mono text-[11px] font-bold ${meta.badge}`}>
                {meta.label} · {score}/100
              </span>
            </div>
            <p className="text-xs text-slate-400 mt-1.5 max-w-xl">
              {activeTotal === 0
                ? 'All threats contained or resolved. Network posture is at optimal baseline (100/100).'
                : `${activeTotal} uncontained alert(s) reducing posture. Block offending IPs or resolve alerts to recover toward 100.`}
            </p>
          </div>
        </div>

        {/* Right: Active Deduction Pills + Action */}
        <div className="flex flex-wrap items-center gap-2">
          <div className="flex flex-wrap items-center gap-1.5 font-mono text-xs">
            {deductions.critical > 0 && (
              <span className="rounded-lg border border-red-500/45 bg-red-500/15 px-2.5 py-1 text-red-200">
                {deductions.critical} Critical (-{deductions.critical * 20})
              </span>
            )}
            {deductions.high > 0 && (
              <span className="rounded-lg border border-orange-500/45 bg-orange-500/15 px-2.5 py-1 text-orange-200">
                {deductions.high} High (-{deductions.high * 12})
              </span>
            )}
            {deductions.medium > 0 && (
              <span className="rounded-lg border border-amber-500/40 bg-amber-500/15 px-2.5 py-1 text-amber-200">
                {deductions.medium} Med (-{deductions.medium * 5})
              </span>
            )}
            {deductions.low > 0 && (
              <span className="rounded-lg border border-emerald-500/40 bg-emerald-500/15 px-2.5 py-1 text-emerald-200">
                {deductions.low} Low (-{deductions.low * 2})
              </span>
            )}
          </div>

          {activeTotal > 0 && onNavigateAlerts && (
            <button
              type="button"
              onClick={onNavigateAlerts}
              className="rounded-xl border border-cyan-500/45 bg-cyan-500/15 px-3.5 py-2 text-xs font-semibold text-cyan-200 hover:bg-cyan-500/25 transition-colors cursor-pointer"
            >
              Contain Threats →
            </button>
          )}
        </div>
      </div>
    </section>
  );
});

export default SecurityPostureCard;

