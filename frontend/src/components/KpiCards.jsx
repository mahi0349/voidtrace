import { memo } from 'react';
import { SEVERITY_STYLES, deriveThreatLevel } from './utils.js';

function KpiCard({
  label,
  value,
  sublabel,
  accentClass = 'text-slate-100',
  stripeClass = 'from-cyan-400/70 via-sky-400/40 to-transparent',
  borderClass = '',
  icon,
}) {
  return (
    <div
      className={`soc-panel soc-panel-hover rounded-2xl px-4 py-4 flex flex-col justify-between overflow-hidden ${borderClass}`}
    >
      {/* Top machined accent hairline */}
      <div className={`absolute inset-x-0 top-0 h-[2px] bg-gradient-to-r ${stripeClass}`} />

      <div className="flex items-center justify-between gap-2">
        <span className="text-[10px] font-semibold uppercase tracking-[0.16em] text-slate-400">
          {label}
        </span>
        <span className="w-7 h-7 rounded-lg border border-slate-700/60 bg-slate-900/70 flex items-center justify-center">
          {icon}
        </span>
      </div>

      <div className={`mt-3 font-mono text-2xl xl:text-[28px] font-bold tracking-tight tabular-nums ${accentClass}`}>
        {value}
      </div>

      <div className="mt-1.5 text-[11px] text-slate-400/80 truncate">{sublabel}</div>
    </div>
  );
}

const KpiCards = memo(function KpiCards({ stats, alerts, loading }) {
  const threat = deriveThreatLevel(alerts);
  const tStyle = SEVERITY_STYLES[threat.key] || SEVERITY_STYLES.low;

  const dash = loading && !stats ? '—' : null;
  const openCount = stats?.open_alerts ?? 0;
  const blockedCount = stats?.blocked_ips ?? 0;

  const threatStripe =
    threat.key === 'critical'
      ? 'from-red-500 via-rose-500/70 to-transparent'
      : threat.key === 'high'
        ? 'from-orange-400 via-amber-500/60 to-transparent'
        : threat.key === 'medium'
          ? 'from-amber-400 via-yellow-400/50 to-transparent'
          : 'from-emerald-400 via-teal-400/40 to-transparent';

  return (
    <section
      aria-label="Key security metrics"
      className="grid grid-cols-2 sm:grid-cols-3 lg:grid-cols-5 gap-3.5"
    >
      <KpiCard
        label="Total Events"
        value={dash ?? (stats?.total_events ?? 0).toLocaleString()}
        sublabel="Ingested & simulated telemetry"
        accentClass="text-cyan-300"
        stripeClass="from-cyan-400 via-sky-500/50 to-transparent"
        icon={
          <svg className="w-3.5 h-3.5 text-cyan-400" fill="none" viewBox="0 0 24 24" stroke="currentColor" strokeWidth={2}>
            <path strokeLinecap="round" strokeLinejoin="round" d="M3 12h4l3-7 4 14 3-7h4" />
          </svg>
        }
      />
      <KpiCard
        label="Total Alerts"
        value={dash ?? (stats?.total_alerts ?? 0).toLocaleString()}
        sublabel="Deduped hybrid detections"
        accentClass="text-slate-100"
        stripeClass="from-indigo-400/80 via-blue-400/40 to-transparent"
        icon={
          <svg className="w-3.5 h-3.5 text-indigo-300" fill="none" viewBox="0 0 24 24" stroke="currentColor" strokeWidth={2}>
            <path strokeLinecap="round" strokeLinejoin="round" d="M12 9v4m0 4h.01M10.29 3.86L1.82 18a2 2 0 001.71 3h16.94a2 2 0 001.71-3L13.71 3.86a2 2 0 00-3.42 0z" />
          </svg>
        }
      />
      <KpiCard
        label="Open Alerts"
        value={dash ?? openCount.toLocaleString()}
        sublabel={openCount > 0 ? 'Awaiting analyst triage' : 'Queue clear'}
        accentClass={openCount > 0 ? 'text-amber-300' : 'text-emerald-400'}
        stripeClass={
          openCount > 0
            ? 'from-amber-400 via-orange-400/50 to-transparent'
            : 'from-emerald-400/80 via-teal-400/40 to-transparent'
        }
        icon={
          <svg className={`w-3.5 h-3.5 ${openCount > 0 ? 'text-amber-400' : 'text-emerald-400'}`} fill="none" viewBox="0 0 24 24" stroke="currentColor" strokeWidth={2}>
            <circle cx="12" cy="12" r="9" />
            <path strokeLinecap="round" strokeLinejoin="round" d="M12 8v4l2.5 2.5" />
          </svg>
        }
      />
      <KpiCard
        label="Blocked IPs"
        value={dash ?? blockedCount.toLocaleString()}
        sublabel="Active simulated containment"
        accentClass={blockedCount > 0 ? 'text-red-300' : 'text-slate-200'}
        stripeClass={
          blockedCount > 0
            ? 'from-red-500/90 via-rose-400/45 to-transparent'
            : 'from-slate-500/60 via-slate-600/30 to-transparent'
        }
        icon={
          <svg className={`w-3.5 h-3.5 ${blockedCount > 0 ? 'text-red-400' : 'text-slate-400'}`} fill="none" viewBox="0 0 24 24" stroke="currentColor" strokeWidth={2}>
            <path strokeLinecap="round" strokeLinejoin="round" d="M12 3l7 4v5c0 4.5-3 8.5-7 9-4-.5-7-4.5-7-9V7l7-4z" />
            <path strokeLinecap="round" strokeLinejoin="round" d="M9.5 12l2 2 3.5-4" />
          </svg>
        }
      />
      <KpiCard
        label="Threat Level"
        value={threat.label}
        sublabel={threat.detail}
        accentClass={tStyle.text}
        stripeClass={threatStripe}
        borderClass={
          threat.key === 'critical'
            ? 'border-red-500/60 critical-glow'
            : threat.key === 'high'
              ? 'border-orange-500/45'
              : ''
        }
        icon={
          <span
            className={`inline-block w-2.5 h-2.5 rounded-full ${tStyle.bar} ${
              threat.key === 'critical' || threat.key === 'high' ? 'animate-pulse' : ''
            }`}
          />
        }
      />
    </section>
  );
});

export default KpiCards;
