/**
 * VoidTrace REST API client.
 * Provides one clean function per endpoint in the API contract.
 */

const API_BASE =
  import.meta.env.VITE_API_BASE_URL || 'http://localhost:8000';

async function request(path, options = {}) {
  const res = await fetch(`${API_BASE}${path}`, {
    headers: {
      'Content-Type': 'application/json',
      ...(options.headers || {}),
    },
    ...options,
  });

  if (!res.ok) {
    let detail = `${res.status} ${res.statusText}`;
    try {
      const body = await res.json();
      if (body && body.detail) {
        detail = typeof body.detail === 'string'
          ? body.detail
          : JSON.stringify(body.detail);
      }
    } catch {
      // Keep status text fallback
    }
    throw new Error(detail);
  }

  return res.json();
}

/** GET /api/health */
export function getHealth() {
  return request('/api/health');
}

/** POST /api/simulate/start */
export function startSimulation(scenario = 'normal', intensity = 1) {
  return request('/api/simulate/start', {
    method: 'POST',
    body: JSON.stringify({ scenario, intensity }),
  });
}

/** POST /api/simulate/stop */
export function stopSimulation() {
  return request('/api/simulate/stop', { method: 'POST' });
}

/** GET /api/simulate/status */
export function getSimulationStatus() {
  return request('/api/simulate/status');
}

/** GET /api/events?limit=100 */
export function getEvents(limit = 100) {
  return request(`/api/events?limit=${encodeURIComponent(limit)}`);
}

/** POST /api/events/ingest */
export function ingestEvents(events) {
  return request('/api/events/ingest', {
    method: 'POST',
    body: JSON.stringify({ events }),
  });
}

/** GET /api/alerts?severity=&status=&limit= */
export function getAlerts({ severity = '', status = '', limit = 100 } = {}) {
  const params = new URLSearchParams();
  if (severity) params.set('severity', severity);
  if (status) params.set('status', status);
  if (limit != null) params.set('limit', String(limit));
  const qs = params.toString();
  return request(`/api/alerts${qs ? `?${qs}` : ''}`);
}

/** GET /api/alerts/{id} */
export function getAlertById(id) {
  return request(`/api/alerts/${encodeURIComponent(id)}`);
}

/** GET /api/alerts/{id}/evidence */
export function getAlertEvidence(id) {
  return request(`/api/alerts/${encodeURIComponent(id)}/evidence`);
}

/** URL helper for GET /api/alerts/{id}/report?format=md|json */
export function getAlertReportUrl(id, format = 'md') {
  return `${API_BASE}/api/alerts/${encodeURIComponent(id)}/report?format=${encodeURIComponent(format)}`;
}

/** GET /api/incidents */
export function getIncidents() {
  return request('/api/incidents');
}

/** POST /api/alerts/{id}/block (simulated containment) */
export function blockAlert(id) {
  return request(`/api/alerts/${encodeURIComponent(id)}/block`, {
    method: 'POST',
  });
}

/** POST /api/alerts/{id}/resolve */
export function resolveAlert(id) {
  return request(`/api/alerts/${encodeURIComponent(id)}/resolve`, {
    method: 'POST',
  });
}

/** POST /api/alerts/{id}/false-positive */
export function markFalsePositive(id) {
  return request(`/api/alerts/${encodeURIComponent(id)}/false-positive`, {
    method: 'POST',
  });
}

/** POST /api/alerts/{id}/investigate */
export function markInvestigating(id) {
  return request(`/api/alerts/${encodeURIComponent(id)}/investigate`, {
    method: 'POST',
  });
}

/** GET /api/alerts/{id}/notes */
export function getAlertNotes(id) {
  return request(`/api/alerts/${encodeURIComponent(id)}/notes`);
}

/** POST /api/alerts/{id}/notes */
export function addAlertNote(id, content, author = 'analyst') {
  return request(`/api/alerts/${encodeURIComponent(id)}/notes`, {
    method: 'POST',
    body: JSON.stringify({ author, content }),
  });
}

/** GET /api/intel/{ip} */
export function getThreatIntel(ip) {
  return request(`/api/intel/${encodeURIComponent(ip)}`);
}

/** GET /api/allowlist */
export function getAllowlist() {
  return request('/api/allowlist');
}

/** POST /api/allowlist */
export function addAllowlistIp(ip, note = 'Trusted internal host') {
  return request('/api/allowlist', {
    method: 'POST',
    body: JSON.stringify({ ip, note }),
  });
}

/** DELETE /api/allowlist/{ip} */
export function removeAllowlistIp(ip) {
  return request(`/api/allowlist/${encodeURIComponent(ip)}`, {
    method: 'DELETE',
  });
}

/** GET /api/settings/rules */
export function getRuleSettings() {
  return request('/api/settings/rules');
}

/** PUT /api/settings/rules */
export function updateRuleSettings(overrides) {
  return request('/api/settings/rules', {
    method: 'PUT',
    body: JSON.stringify(overrides),
  });
}

/** POST /api/scanner/scan-staging */
export function scanStagingStorage() {
  return request('/api/scanner/scan-staging', { method: 'POST' });
}

/** POST /api/scanner/scan-upload */
export function scanUploadedFile(filename, contentBase64) {
  return request('/api/scanner/scan-upload', {
    method: 'POST',
    body: JSON.stringify({ filename, content_base64: contentBase64 }),
  });
}

/** GET /api/scanner/quarantine */
export function getQuarantine() {
  return request('/api/scanner/quarantine');
}

/** POST /api/scanner/quarantine */
export function quarantineArtifact({ sha256, filename, reason, risk_score }) {
  return request('/api/scanner/quarantine', {
    method: 'POST',
    body: JSON.stringify({ sha256, filename, reason, risk_score }),
  });
}

/** DELETE /api/scanner/quarantine/{sha256} */
export function restoreQuarantine(sha256) {
  return request(`/api/scanner/quarantine/${encodeURIComponent(sha256)}`, {
    method: 'DELETE',
  });
}

/** GET /api/blocklist */
export function getBlocklist() {
  return request('/api/blocklist');
}

/** DELETE /api/blocklist/{ip} */
export function unblockIp(ip) {
  return request(`/api/blocklist/${encodeURIComponent(ip)}`, {
    method: 'DELETE',
  });
}

/** GET /api/stats */
export function getStats() {
  return request('/api/stats');
}

/** GET /api/audit?limit=200 */
export function getAuditLog(limit = 200) {
  return request(`/api/audit?limit=${encodeURIComponent(limit)}`);
}

/** GET /api/settings/auto-block */
export function getAutoBlockSetting() {
  return request('/api/settings/auto-block');
}

/** POST /api/settings/auto-block */
export function setAutoBlockSetting(enabled) {
  return request('/api/settings/auto-block', {
    method: 'POST',
    body: JSON.stringify({ enabled: Boolean(enabled) }),
  });
}

/** POST /api/reset */
export function resetDemo() {
  return request('/api/reset', { method: 'POST' });
}

export { API_BASE };
