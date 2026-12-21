import { memo, useMemo } from 'react';
import {
  Chart as ChartJS,
  CategoryScale,
  LinearScale,
  PointElement,
  LineElement,
  BarElement,
  ArcElement,
  Filler,
  Tooltip,
  Legend,
} from 'chart.js';
import { Bar, Doughnut, Line } from 'react-chartjs-2';
import { formatAttackType, formatShortBucket } from './utils.js';

ChartJS.register(
  CategoryScale,
  LinearScale,
  PointElement,
  LineElement,
  BarElement,
  ArcElement,
  Filler,
  Tooltip,
  Legend,
);

const BASE_GRID = 'rgba(148, 163, 184, 0.07)';
const BASE_TICK = '#94a3b8';

const commonScaleX = {
  grid: { display: false },
  border: { display: false },
  ticks: {
    color: BASE_TICK,
    font: { family: '"JetBrains Mono", ui-monospace, monospace', size: 10 },
    maxRotation: 0,
  },
};

const commonScaleY = {
  beginAtZero: true,
  border: { display: false },
  grid: { color: BASE_GRID, drawTicks: false },
  ticks: {
    color: BASE_TICK,
    padding: 6,
    font: { family: '"JetBrains Mono", ui-monospace, monospace', size: 10 },
  },
};

const commonTooltip = {
  backgroundColor: 'rgba(5, 10, 22, 0.96)',
  borderColor: 'rgba(34, 211, 238, 0.4)',
  borderWidth: 1,
  titleColor: '#f1f5f9',
  bodyColor: '#cbd5e1',
  padding: 10,
  cornerRadius: 8,
  titleFont: { family: '"JetBrains Mono", ui-monospace, monospace', size: 11, weight: 'bold' },
  bodyFont: { family: '"JetBrains Mono", ui-monospace, monospace', size: 11 },
};

function ChartCard({
  title,
  subtitle,
  empty,
  emptyText = 'Waiting for telemetry…',
  children,
  className = '',
  accent = 'from-cyan-400/60 via-sky-400/20 to-transparent',
}) {
  return (
    <div className={`soc-panel soc-panel-hover rounded-2xl p-5 flex flex-col overflow-hidden ${className}`}>
      <div className={`absolute inset-x-0 top-0 h-[1px] bg-gradient-to-r ${accent}`} />
      <div className="flex items-center justify-between gap-2 mb-3.5">
        <h2 className="text-xs font-bold uppercase tracking-[0.14em] text-slate-100">
          {title}
        </h2>
        {subtitle && (
          <span className="rounded-md bg-slate-900/80 border border-slate-800 px-2.5 py-0.5 text-[11px] font-mono text-slate-300">
            {subtitle}
          </span>
        )}
      </div>
      <div className="relative flex-1 min-h-[210px]">
        {empty ? (
          <div className="absolute inset-0 flex flex-col items-center justify-center gap-1.5 text-xs font-mono text-slate-500 border border-dashed border-slate-800/80 rounded-xl bg-slate-950/30">
            <span className="w-2 h-2 rounded-full bg-slate-700 animate-pulse" />
            <span>{emptyText}</span>
          </div>
        ) : (
          children
        )}
      </div>
    </div>
  );
}

const Charts = memo(function Charts({ stats }) {
  const epm = stats?.events_per_minute || [];
  const riskTimeline = stats?.risk_timeline || [];
  const severityCounts = stats?.severity_counts || { low: 0, medium: 0, high: 0, critical: 0 };
  const attackCounts = stats?.attack_type_counts || {};
  const topSources = stats?.top_sources || [];

  const epmData = useMemo(
    () => ({
      labels: epm.map((p) => formatShortBucket(p.t)),
      datasets: [
        {
          label: 'Events / min',
          data: epm.map((p) => p.count),
          borderColor: '#22d3ee',
          borderWidth: 2.25,
          pointRadius: 3,
          pointHoverRadius: 5,
          pointBackgroundColor: '#060b16',
          pointBorderColor: '#22d3ee',
          pointBorderWidth: 2,
          tension: 0.38,
          fill: true,
          backgroundColor: (ctx) => {
            const { chart } = ctx;
            const { ctx: c, chartArea } = chart;
            if (!chartArea) return 'rgba(34, 211, 238, 0.14)';
            const grad = c.createLinearGradient(0, chartArea.top, 0, chartArea.bottom);
            grad.addColorStop(0, 'rgba(34, 211, 238, 0.30)');
            grad.addColorStop(1, 'rgba(34, 211, 238, 0.01)');
            return grad;
          },
        },
      ],
    }),
    [epm],
  );

  const riskData = useMemo(
    () => ({
      labels: riskTimeline.map((p) => formatShortBucket(p.t)),
      datasets: [
        {
          label: 'Max Risk',
          data: riskTimeline.map((p) => p.max_risk),
          borderColor: '#ef4444',
          borderWidth: 2.25,
          pointRadius: 3,
          pointHoverRadius: 5,
          pointBackgroundColor: '#060b16',
          pointBorderColor: '#ef4444',
          pointBorderWidth: 2,
          tension: 0.32,
          fill: true,
          backgroundColor: (ctx) => {
            const { chart } = ctx;
            const { ctx: c, chartArea } = chart;
            if (!chartArea) return 'rgba(239, 68, 68, 0.12)';
            const grad = c.createLinearGradient(0, chartArea.top, 0, chartArea.bottom);
            grad.addColorStop(0, 'rgba(239, 68, 68, 0.22)');
            grad.addColorStop(1, 'rgba(239, 68, 68, 0.01)');
            return grad;
          },
        },
        {
          label: 'Avg Risk',
          data: riskTimeline.map((p) => p.avg_risk),
          borderColor: '#f59e0b',
          borderWidth: 2,
          borderDash: [5, 4],
          pointRadius: 2.5,
          pointBackgroundColor: '#f59e0b',
          tension: 0.32,
          fill: false,
        },
      ],
    }),
    [riskTimeline],
  );

  const severityTotal =
    (severityCounts.low || 0) +
    (severityCounts.medium || 0) +
    (severityCounts.high || 0) +
    (severityCounts.critical || 0);

  const severityData = useMemo(
    () => ({
      labels: ['Low', 'Medium', 'High', 'Critical'],
      datasets: [
        {
          data: [
            severityCounts.low || 0,
            severityCounts.medium || 0,
            severityCounts.high || 0,
            severityCounts.critical || 0,
          ],
          backgroundColor: ['#10b981', '#f59e0b', '#f97316', '#ef4444'],
          borderColor: '#090f1d',
          borderWidth: 3,
          hoverOffset: 6,
        },
      ],
    }),
    [severityCounts],
  );

  const attackEntries = Object.entries(attackCounts);
  const attackData = useMemo(
    () => ({
      labels: attackEntries.map(([k]) => formatAttackType(k)),
      datasets: [
        {
          label: 'Alerts',
          data: attackEntries.map(([, v]) => v),
          backgroundColor: 'rgba(34, 211, 238, 0.72)',
          hoverBackgroundColor: 'rgba(34, 211, 238, 0.95)',
          borderColor: '#22d3ee',
          borderWidth: 1,
          borderRadius: 6,
          barPercentage: 0.62,
        },
      ],
    }),
    [attackEntries],
  );

  const topSourcesData = useMemo(
    () => ({
      labels: topSources.map((s) => s.ip),
      datasets: [
        {
          label: 'Alerts',
          data: topSources.map((s) => s.alert_count),
          backgroundColor: 'rgba(249, 115, 22, 0.72)',
          hoverBackgroundColor: 'rgba(249, 115, 22, 0.95)',
          borderColor: '#fb923c',
          borderWidth: 1,
          borderRadius: 6,
          barPercentage: 0.62,
        },
      ],
    }),
    [topSources],
  );

  const lineOptions = {
    responsive: true,
    maintainAspectRatio: false,
    animation: { duration: 220 },
    plugins: { legend: { display: false }, tooltip: commonTooltip },
    scales: { x: commonScaleX, y: commonScaleY },
  };

  const riskOptions = {
    responsive: true,
    maintainAspectRatio: false,
    animation: { duration: 220 },
    plugins: {
      legend: {
        display: true,
        position: 'top',
        align: 'end',
        labels: {
          color: '#cbd5e1',
          boxWidth: 10,
          usePointStyle: true,
          font: { family: '"JetBrains Mono", ui-monospace, monospace', size: 10 },
        },
      },
      tooltip: commonTooltip,
    },
    scales: {
      x: commonScaleX,
      y: { ...commonScaleY, suggestedMax: 100 },
    },
  };

  const doughnutOptions = {
    responsive: true,
    maintainAspectRatio: false,
    cutout: '70%',
    animation: { duration: 260 },
    plugins: {
      legend: {
        position: 'right',
        labels: {
          color: '#cbd5e1',
          boxWidth: 9,
          usePointStyle: true,
          padding: 12,
          font: { family: '"JetBrains Mono", ui-monospace, monospace', size: 10 },
        },
      },
      tooltip: commonTooltip,
    },
  };

  const barOptions = {
    responsive: true,
    maintainAspectRatio: false,
    animation: { duration: 220 },
    plugins: { legend: { display: false }, tooltip: commonTooltip },
    scales: {
      x: { ...commonScaleX, ticks: { ...commonScaleX.ticks, autoSkip: false } },
      y: { ...commonScaleY, ticks: { ...commonScaleY.ticks, precision: 0 } },
    },
  };

  const hBarOptions = {
    indexAxis: 'y',
    responsive: true,
    maintainAspectRatio: false,
    animation: { duration: 220 },
    plugins: { legend: { display: false }, tooltip: commonTooltip },
    scales: {
      x: { ...commonScaleY, ticks: { ...commonScaleY.ticks, precision: 0 } },
      y: commonScaleX,
    },
  };

  return (
    <section aria-label="Security analytics charts" className="grid grid-cols-1 lg:grid-cols-12 gap-3.5">
      <ChartCard
        title="Events Per Minute"
        subtitle="Live throughput"
        empty={epm.length === 0}
        className="lg:col-span-6"
        accent="from-cyan-400/70 via-sky-400/20 to-transparent"
      >
        <Line data={epmData} options={lineOptions} />
      </ChartCard>

      <ChartCard
        title="Risk Score Timeline"
        subtitle="Avg & Max (0–100)"
        empty={riskTimeline.length === 0}
        emptyText="No alerts scored yet"
        className="lg:col-span-6"
        accent="from-red-500/70 via-amber-400/25 to-transparent"
      >
        <Line data={riskData} options={riskOptions} />
      </ChartCard>

      <ChartCard
        title="Severity Mix"
        subtitle={`${severityTotal} total`}
        empty={severityTotal === 0}
        emptyText="No alerts yet"
        className="lg:col-span-4"
        accent="from-emerald-400/50 via-amber-400/30 to-red-500/40"
      >
        <div className="relative h-full">
          <Doughnut data={severityData} options={doughnutOptions} />
          <div className="pointer-events-none absolute inset-y-0 left-0 right-[86px] flex flex-col items-center justify-center">
            <span className="font-mono text-2xl font-bold text-slate-100 tabular-nums">
              {severityTotal}
            </span>
            <span className="font-mono text-[9px] uppercase tracking-widest text-slate-500">
              Alerts
            </span>
          </div>
        </div>
      </ChartCard>

      <ChartCard
        title="Attack Types"
        subtitle="Rule + ML hits"
        empty={attackEntries.length === 0}
        emptyText="No attacks detected"
        className="lg:col-span-4"
        accent="from-cyan-400/55 via-indigo-400/25 to-transparent"
      >
        <Bar data={attackData} options={hBarOptions} />
      </ChartCard>

      <ChartCard
        title="Top Attacking IPs"
        subtitle="By alert count"
        empty={topSources.length === 0}
        emptyText="No hostile sources yet"
        className="lg:col-span-4"
        accent="from-orange-400/65 via-amber-400/20 to-transparent"
      >
        <Bar data={topSourcesData} options={hBarOptions} />
      </ChartCard>
    </section>
  );
});

export default Charts;
