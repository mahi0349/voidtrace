import { memo } from 'react';
import { SEVERITY_STYLES, deriveThreatLevel } from './utils.js';

function KpiCard({ label, value, sublabel, accentClass = 'text-slate-100', borderClass = '', icon }) {
  return (
    <div
      className={`soc-panel rounded-xl px-4 py-3.5 flex flex-col justify-between transition-colors ${borderClass}`}
    >
      <div className="flex items-center justify-between gap-2">
        <span className="text-[11px] font-semibold uppercase tracking-[0.14em] text-slate-400">
          {label}
        </span>
        <span className="text-slate-500">{icon}</span>
      </div>
      <div className={`mt-2 font-mono text-2xl xl:text-3xl font-bold tracking-tight ${accentClass}`}>
        {value}
      </div>
      <div className="mt-1 text-[11px] text-slate-500 truncate">{sublabel}</div>
    </div>
  );
}

const KpiCards = memo(function KpiCards({ stats, alerts, loading }) {
  const threat = deriveThreatLevel(alerts);
  const tStyle = SEVERITY_STYLES[threat.key] || SEVERITY_STYLES.low;

  const dash = loading && !stats ? '—' : null;

  return (
    <section
      aria-label="Key security metrics"
      className="grid grid-cols-2 sm:grid-cols-3 lg:grid-cols-5 gap-3"
    >
      <KpiCard
        label="Total Events"
        value={dash ?? (stats?.total_events ?? 0).toLocaleString()}
        sublabel="Simulated local telemetry"
        accentClass="text-cyan-300"
        icon={
          <svg className="w-4 h-4 text-cyan-400/70" fill="none" viewBox="0 0 24 24" stroke="currentColor" strokeWidth={1.8}>
            <path strokeLinecap="round" strokeLinejoin="round" d="M3 12h4l3-7 4 14 3-7h4" />
          </svg>
        }
      />
      <KpiCard
        label="Total Alerts"
        value={dash ?? (stats?.total_alerts ?? 0).toLocaleString()}
        sublabel="Deduped hybrid detections"
        accentClass="text-slate-100"
        icon={
          <svg className="w-4 h-4 text-slate-400" fill="none" viewBox="0 0 24 24" stroke="currentColor" strokeWidth={1.8}>
            <path strokeLinecap="round" strokeLinejoin="round" d="M12 9v4m0 4h.01M10.29 3.86L1.82 18a2 2 0 001.71 3h16.94a2 2 0 001.71-3L13.71 3.86a2 2 0 00-3.42 0z" />
          </svg>
        }
      />
      <KpiCard
        label="Open Alerts"
        value={dash ?? (stats?.open_alerts ?? 0).toLocaleString()}
        sublabel="Awaiting triage / response"
        accentClass={(stats?.open_alerts ?? 0) > 0 ? 'text-amber-300' : 'text-emerald-400'}
        icon={
          <svg className="w-4 h-4 text-amber-400/70" fill="none" viewBox="0 0 24 24" stroke="currentColor" strokeWidth={1.8}>
            <circle cx="12" cy="12" r="9" />
            <path strokeLinecap="round" strokeLinejoin="round" d="M12 8v4l2.5 2.5" />
          </svg>
        }
      />
      <KpiCard
        label="Blocked IPs"
        value={dash ?? (stats?.blocked_ips ?? 0).toLocaleString()}
        sublabel="Simulated DB containment"
        accentClass={(stats?.blocked_ips ?? 0) > 0 ? 'text-red-300' : 'text-slate-200'}
        icon={
          <svg className="w-4 h-4 text-red-400/70" fill="none" viewBox="0 0 24 24" stroke="currentColor" strokeWidth={1.8}>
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
              threat.key === 'critical' ? 'animate-pulse' : ''
            }`}
          />
        }
      />
    </section>
  );
});

export default KpiCards;
