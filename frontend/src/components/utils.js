/**
 * Shared formatting helpers and SOC severity styles for VoidTrace.
 */

export const SEVERITY_STYLES = {
  low: {
    label: 'LOW',
    badge: 'bg-emerald-500/15 text-emerald-300 border-emerald-500/40',
    bar: 'bg-emerald-400',
    text: 'text-emerald-400',
    hex: '#10b981',
    glow: '',
  },
  medium: {
    label: 'MEDIUM',
    badge: 'bg-amber-500/15 text-amber-300 border-amber-500/40',
    bar: 'bg-amber-400',
    text: 'text-amber-400',
    hex: '#f59e0b',
    glow: '',
  },
  high: {
    label: 'HIGH',
    badge: 'bg-orange-500/15 text-orange-300 border-orange-500/45',
    bar: 'bg-orange-400',
    text: 'text-orange-400',
    hex: '#f97316',
    glow: '',
  },
  critical: {
    label: 'CRITICAL',
    badge: 'bg-red-500/20 text-red-200 border-red-500/60 critical-glow',
    bar: 'bg-red-500',
    text: 'text-red-400',
    hex: '#ef4444',
    glow: 'critical-glow',
  },
};

export const STATUS_BADGES = {
  open: 'bg-cyan-500/15 text-cyan-300 border-cyan-500/35',
  investigating: 'bg-violet-500/15 text-violet-300 border-violet-500/40',
  blocked: 'bg-red-500/15 text-red-300 border-red-500/35',
  resolved: 'bg-emerald-500/15 text-emerald-300 border-emerald-500/35',
};

export const EVENT_STATUS_STYLES = {
  success: 'text-emerald-400',
  fail: 'text-amber-400',
  blocked: 'text-red-400 font-semibold',
};

export const ATTACK_LABELS = {
  brute_force: 'Brute Force',
  port_scan: 'Port Scan',
  dos_flood: 'DoS Flood',
  data_exfil: 'Data Exfiltration',
  web_attack: 'Web Attack',
  dns_tunneling: 'DNS Tunneling',
  c2_beaconing: 'C2 Beaconing',
  anomaly: 'ML Anomaly',
};

export function formatAttackType(type) {
  if (!type) return 'Unknown';
  return ATTACK_LABELS[type] || type.replace(/_/g, ' ').replace(/\b\w/g, (c) => c.toUpperCase());
}

export function formatTime(iso) {
  if (!iso) return '—';
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return iso;
  return d.toLocaleTimeString([], { hour12: false, hour: '2-digit', minute: '2-digit', second: '2-digit' });
}

export function formatShortBucket(iso) {
  if (!iso) return '';
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return iso.slice(11, 16);
  return d.toLocaleTimeString([], { hour12: false, hour: '2-digit', minute: '2-digit' });
}

export function formatBytes(bytes) {
  const n = Number(bytes) || 0;
  if (n >= 1_000_000) return `${(n / 1_000_000).toFixed(2)} MB`;
  if (n >= 1_000) return `${(n / 1_000).toFixed(1)} KB`;
  return `${n} B`;
}

/**
 * Defense-in-depth text sanitizer for untrusted payload_snippet strings.
 * React escapes JSX automatically; this also strips control characters and
 * truncates overly long snippets before rendering or tooltip display.
 */
export function sanitizePayload(value, maxLen = 140) {
  if (!value) return '';
  const cleaned = String(value)
    .replace(/[\u0000-\u001f\u007f]+/g, ' ')
    .replace(/</g, '\u2039')
    .replace(/>/g, '\u203a')
    .trim();
  return cleaned.length > maxLen ? `${cleaned.slice(0, maxLen)}…` : cleaned;
}

export function deriveThreatLevel(alerts) {
  const open = (alerts || []).filter((a) => a.status === 'open' || a.status === 'investigating');
  if (open.length === 0) {
    return { key: 'low', label: 'GUARDED', score: 0, detail: 'No open alerts' };
  }
  const highest = open.reduce((max, a) => (a.risk_score > max.risk_score ? a : max), open[0]);
  const key = highest.severity || 'low';
  const labelMap = {
    critical: 'CRITICAL',
    high: 'HIGH',
    medium: 'ELEVATED',
    low: 'LOW',
  };
  return {
    key,
    label: labelMap[key] || 'LOW',
    score: highest.risk_score,
    detail: `Peak: ${formatAttackType(highest.attack_type)} (${highest.risk_score})`,
  };
}
