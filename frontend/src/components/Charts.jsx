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

const BASE_GRID = 'rgba(148, 163, 184, 0.08)';
const BASE_TICK = '#94a3b8';

const commonScaleX = {
  grid: { color: BASE_GRID },
  ticks: { color: BASE_TICK, font: { family: 'ui-monospace, monospace', size: 10 }, maxRotation: 0 },
};

const commonScaleY = {
  beginAtZero: true,
  grid: { color: BASE_GRID },
  ticks: { color: BASE_TICK, font: { family: 'ui-monospace, monospace', size: 10 } },
};

const commonTooltip = {
  backgroundColor: 'rgba(6, 11, 23, 0.96)',
  borderColor: 'rgba(34, 211, 238, 0.35)',
  borderWidth: 1,
  titleColor: '#e2e8f0',
  bodyColor: '#cbd5e1',
  padding: 10,
  titleFont: { family: 'ui-monospace, monospace', size: 11 },
  bodyFont: { family: 'ui-monospace, monospace', size: 11 },
};

function ChartCard({ title, subtitle, empty, emptyText = 'Waiting for telemetry…', children, className = '' }) {
  return (
    <div className={`soc-panel rounded-xl p-4 flex flex-col ${className}`}>
      <div className="flex items-baseline justify-between gap-2 mb-3">
        <h2 className="text-xs font-semibold uppercase tracking-[0.14em] text-slate-200">
          {title}
        </h2>
        {subtitle && <span className="text-[11px] font-mono text-slate-500">{subtitle}</span>}
      </div>
      <div className="relative flex-1 min-h-[175px]">
        {empty ? (
          <div className="absolute inset-0 flex items-center justify-center text-xs font-mono text-slate-500 border border-dashed border-slate-800/80 rounded-lg">
            {emptyText}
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
          backgroundColor: 'rgba(34, 211, 238, 0.14)',
          borderWidth: 2,
          pointRadius: 3,
          pointBackgroundColor: '#22d3ee',
          tension: 0.35,
          fill: true,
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
          backgroundColor: 'rgba(239, 68, 68, 0.10)',
          borderWidth: 2,
          pointRadius: 3,
          tension: 0.3,
          fill: false,
        },
        {
          label: 'Avg Risk',
          data: riskTimeline.map((p) => p.avg_risk),
          borderColor: '#f59e0b',
          backgroundColor: 'rgba(245, 158, 11, 0.10)',
          borderWidth: 2,
          borderDash: [4, 3],
          pointRadius: 2.5,
          tension: 0.3,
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
          borderColor: '#070c17',
          borderWidth: 2,
          hoverOffset: 5,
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
          backgroundColor: 'rgba(34, 211, 238, 0.65)',
          borderColor: '#22d3ee',
          borderWidth: 1,
          borderRadius: 5,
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
          backgroundColor: 'rgba(249, 115, 22, 0.68)',
          borderColor: '#f97316',
          borderWidth: 1,
          borderRadius: 5,
        },
      ],
    }),
    [topSources],
  );

  const lineOptions = {
    responsive: true,
    maintainAspectRatio: false,
    animation: { duration: 220 },
    plugins: {
      legend: { display: false },
      tooltip: commonTooltip,
    },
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
        labels: { color: '#cbd5e1', boxWidth: 10, font: { family: 'ui-monospace, monospace', size: 10 } },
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
    cutout: '64%',
    animation: { duration: 260 },
    plugins: {
      legend: {
        position: 'right',
        labels: { color: '#cbd5e1', boxWidth: 10, padding: 10, font: { family: 'ui-monospace, monospace', size: 10 } },
      },
      tooltip: commonTooltip,
    },
  };

  const barOptions = {
    responsive: true,
    maintainAspectRatio: false,
    animation: { duration: 220 },
    plugins: {
      legend: { display: false },
      tooltip: commonTooltip,
    },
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
    plugins: {
      legend: { display: false },
      tooltip: commonTooltip,
    },
    scales: {
      x: { ...commonScaleY, ticks: { ...commonScaleY.ticks, precision: 0 } },
      y: commonScaleX,
    },
  };

  return (
    <section aria-label="Security analytics charts" className="grid grid-cols-1 lg:grid-cols-12 gap-3">
      <ChartCard
        title="Events Per Minute"
        subtitle="Live throughput"
        empty={epm.length === 0}
        className="lg:col-span-6"
      >
        <Line data={epmData} options={lineOptions} />
      </ChartCard>

      <ChartCard
        title="Risk Score Timeline"
        subtitle="Avg & Max (0–100)"
        empty={riskTimeline.length === 0}
        emptyText="No alerts scored yet"
        className="lg:col-span-6"
      >
        <Line data={riskData} options={riskOptions} />
      </ChartCard>

      <ChartCard
        title="Severity Mix"
        subtitle={`${severityTotal} alerts`}
        empty={severityTotal === 0}
        emptyText="No alerts yet"
        className="lg:col-span-4"
      >
        <Doughnut data={severityData} options={doughnutOptions} />
      </ChartCard>

      <ChartCard
        title="Attack Types"
        subtitle="Rule + ML hits"
        empty={attackEntries.length === 0}
        emptyText="No attacks detected"
        className="lg:col-span-4"
      >
        <Bar data={attackData} options={barOptions} />
      </ChartCard>

      <ChartCard
        title="Top Attacking IPs"
        subtitle="By alert count"
        empty={topSources.length === 0}
        emptyText="No hostile sources yet"
        className="lg:col-span-4"
      >
        <Bar data={topSourcesData} options={hBarOptions} />
      </ChartCard>
    </section>
  );
});

export default Charts;
