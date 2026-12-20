import { useCallback, useEffect, useRef, useState } from 'react';
import {
  blockAlert,
  getAlertById,
  getAlerts,
  getAuditLog,
  getAutoBlockSetting,
  getBlocklist,
  getEvents,
  getHealth,
  getIncidents,
  getSimulationStatus,
  getStats,
  markFalsePositive,
  markInvestigating,
  resetDemo,
  resolveAlert,
  setAutoBlockSetting,
  startSimulation,
  stopSimulation,
  unblockIp,
} from './api.js';
import { useStream } from './useStream.js';
import KpiCards from './components/KpiCards.jsx';
import Charts from './components/Charts.jsx';
import SimulatorPanel from './components/SimulatorPanel.jsx';
import EventFeed from './components/EventFeed.jsx';
import AlertsTable from './components/AlertsTable.jsx';
import AlertDrawer from './components/AlertDrawer.jsx';
import Blocklist from './components/Blocklist.jsx';
import AuditLog from './components/AuditLog.jsx';
import IncidentsPanel from './components/IncidentsPanel.jsx';
import SettingsPanel from './components/SettingsPanel.jsx';
import AttackTopology from './components/AttackTopology.jsx';
import ToastNotifications, { playAlertChime } from './components/ToastNotifications.jsx';

const MAX_FEED_EVENTS = 100;
const BATCH_FLUSH_MS = 250;

export default function App() {
  const [health, setHealth] = useState(null);
  const [simStatus, setSimStatus] = useState({ running: false, events_generated: 0 });
  const [stats, setStats] = useState(null);
  const [events, setEvents] = useState([]);
  const [alerts, setAlerts] = useState([]);
  const [blocklist, setBlocklist] = useState([]);
  const [auditLogs, setAuditLogs] = useState([]);
  const [incidents, setIncidents] = useState([]);
  const [autoBlockCritical, setAutoBlockCritical] = useState(false);
  const [activeTab, setActiveTab] = useState('dashboard'); // 'dashboard' | 'incidents' | 'audit' | 'settings'
  const [toasts, setToasts] = useState([]);
  const [soundEnabled, setSoundEnabled] = useState(false);
  const soundEnabledRef = useRef(soundEnabled);
  useEffect(() => {
    soundEnabledRef.current = soundEnabled;
  }, [soundEnabled]);
  const [selectedAlert, setSelectedAlert] = useState(null);
  const [newAlertIds, setNewAlertIds] = useState(() => new Set());
  const [feedPaused, setFeedPaused] = useState(false);
  const [loading, setLoading] = useState(true);
  const [simBusy, setSimBusy] = useState(false);
  const [simError, setSimError] = useState('');
  const [actionBusy, setActionBusy] = useState(false);
  const [actionMessage, setActionMessage] = useState('');
  const [unblockBusyIp, setUnblockBusyIp] = useState('');
  const [clock, setClock] = useState(() => new Date());

  // Refs for batched WebSocket updates so high-intensity bursts stay silky smooth.
  const eventQueueRef = useRef([]);
  const alertQueueRef = useRef([]);
  const pendingStatsRef = useRef(null);
  const pausedRef = useRef(feedPaused);

  useEffect(() => {
    pausedRef.current = feedPaused;
  }, [feedPaused]);

  // Live clock
  useEffect(() => {
    const t = setInterval(() => setClock(new Date()), 1000);
    return () => clearInterval(t);
  }, []);

  // Load initial snapshot from backend REST API
  const refreshAll = useCallback(async () => {
    try {
      const [h, s, st, evs, alts, bl, aud, ab, inc] = await Promise.all([
        getHealth(),
        getSimulationStatus(),
        getStats(),
        getEvents(MAX_FEED_EVENTS),
        getAlerts({ limit: 150 }),
        getBlocklist(),
        getAuditLog(200),
        getAutoBlockSetting(),
        getIncidents(),
      ]);
      setHealth(h);
      setSimStatus(s);
      setStats(st);
      setEvents(evs || []);
      setAlerts(alts || []);
      setBlocklist(bl || []);
      setAuditLogs(aud || []);
      setAutoBlockCritical(Boolean(ab?.enabled));
      setIncidents(inc || []);
      setSimError('');
    } catch (err) {
      setHealth(null);
      setSimError(err instanceof Error ? err.message : 'Unable to reach backend API');
    } finally {
      setLoading(false);
    }
  }, []);

  const refreshAuditAndBlocklist = useCallback(async () => {
    try {
      const [bl, aud, inc] = await Promise.all([getBlocklist(), getAuditLog(200), getIncidents()]);
      setBlocklist(bl || []);
      setAuditLogs(aud || []);
      setIncidents(inc || []);
    } catch {
      // Keep current snapshot on transient error
    }
  }, []);

  useEffect(() => {
    refreshAll();
  }, [refreshAll]);

  // Auto-start mixed demo scenario when ?demo=1 is present in the URL.
  const demoStartedRef = useRef(false);
  useEffect(() => {
    if (loading || demoStartedRef.current) return;
    const params = new URLSearchParams(window.location.search);
    if (params.get('demo') === '1' && health?.status === 'ok') {
      demoStartedRef.current = true;
      startSimulation('mixed', 4)
        .then((res) => setSimStatus(res))
        .catch(() => {});
    }
  }, [loading, health]);

  // Poll health, sim status, blocklist & audit lightly so auto-block changes appear live
  useEffect(() => {
    const timer = setInterval(async () => {
      try {
        const [h, s, bl, aud] = await Promise.all([
          getHealth(),
          getSimulationStatus(),
          getBlocklist(),
          getAuditLog(200),
        ]);
        setHealth(h);
        setSimStatus(s);
        setBlocklist(bl || []);
        setAuditLogs(aud || []);
      } catch {
        setHealth(null);
      }
    }, 4000);
    return () => clearInterval(timer);
  }, []);

  // Queue incoming WS messages (no direct setState per frame!)
  const handleWsMessage = useCallback((msg) => {
    if (!msg || !msg.type) return;
    if (msg.type === 'event' && msg.data) {
      if (!pausedRef.current) {
        eventQueueRef.current.push(msg.data);
      }
    } else if (msg.type === 'alert' && msg.data) {
      alertQueueRef.current.push(msg.data);
    } else if (msg.type === 'stats' && msg.data) {
      pendingStatsRef.current = msg.data;
    }
  }, []);

  const { status: wsStatus } = useStream({ onMessage: handleWsMessage });

  // Batch-flush queued WS updates every 250ms
  useEffect(() => {
    const flusher = setInterval(() => {
      if (eventQueueRef.current.length > 0 && !pausedRef.current) {
        const batch = eventQueueRef.current.splice(0);
        setEvents((prev) => [...batch.reverse(), ...prev].slice(0, MAX_FEED_EVENTS));
      }

      if (alertQueueRef.current.length > 0) {
        const batch = alertQueueRef.current.splice(0);
        const arrivedIds = [];

        setAlerts((prev) => {
          const byId = new Map(prev.map((a) => [a.id, a]));
          for (const incoming of batch) {
            if (!byId.has(incoming.id)) arrivedIds.push(incoming.id);
            byId.set(incoming.id, incoming);
          }
          return Array.from(byId.values())
            .sort((a, b) => (a.created_at < b.created_at ? 1 : -1))
            .slice(0, 200);
        });

        setSelectedAlert((cur) => {
          if (!cur) return cur;
          const updated = batch.find((a) => a.id === cur.id);
          return updated || cur;
        });

        if (arrivedIds.length > 0) {
          setNewAlertIds((prev) => {
            const next = new Set(prev);
            arrivedIds.forEach((id) => next.add(id));
            return next;
          });
          setTimeout(() => {
            setNewAlertIds((prev) => {
              const next = new Set(prev);
              arrivedIds.forEach((id) => next.delete(id));
              return next;
            });
          }, 1300);

          // Slide-in toast notifications for newly arrived high/critical alerts
          const important = batch.filter(
            (a) =>
              arrivedIds.includes(a.id) &&
              (a.severity === 'high' || a.severity === 'critical'),
          );
          if (important.length > 0) {
            if (soundEnabledRef.current) {
              const hasCrit = important.some((a) => a.severity === 'critical');
              playAlertChime(hasCrit ? 'critical' : 'high');
            }
            const added = important.map((a) => ({
              ...a,
              toastId: `${a.id}-${Date.now()}-${Math.random().toString(36).slice(2, 6)}`,
            }));
            setToasts((prev) => [...added, ...prev].slice(0, 3));
            setTimeout(() => {
              const removeIds = new Set(added.map((t) => t.toastId));
              setToasts((prev) => prev.filter((t) => !removeIds.has(t.toastId)));
            }, 6500);
          }
        }
      }

      if (pendingStatsRef.current) {
        const nextStats = pendingStatsRef.current;
        pendingStatsRef.current = null;
        setStats(nextStats);
      }
    }, BATCH_FLUSH_MS);

    return () => clearInterval(flusher);
  }, []);

  const handleStartSim = async (scenario, intensity) => {
    setSimBusy(true);
    setSimError('');
    try {
      const res = await startSimulation(scenario, intensity);
      setSimStatus(res);
    } catch (err) {
      setSimError(err instanceof Error ? err.message : 'Failed to start simulation');
    } finally {
      setSimBusy(false);
    }
  };

  const handleStopSim = async () => {
    setSimBusy(true);
    setSimError('');
    try {
      const res = await stopSimulation();
      setSimStatus(res);
    } catch (err) {
      setSimError(err instanceof Error ? err.message : 'Failed to stop simulation');
    } finally {
      setSimBusy(false);
    }
  };

  const handleToggleAutoBlock = async (nextVal) => {
    setSimBusy(true);
    setSimError('');
    try {
      const res = await setAutoBlockSetting(nextVal);
      setAutoBlockCritical(Boolean(res?.enabled));
      await refreshAuditAndBlocklist();
    } catch (err) {
      setSimError(err instanceof Error ? err.message : 'Failed to update auto-block setting');
    } finally {
      setSimBusy(false);
    }
  };

  const handleResetDemo = async () => {
    setSimBusy(true);
    setSimError('');
    try {
      await resetDemo();
      eventQueueRef.current = [];
      alertQueueRef.current = [];
      pendingStatsRef.current = null;
      setSelectedAlert(null);
      setActionMessage('');
      setNewAlertIds(new Set());
      await refreshAll();
    } catch (err) {
      setSimError(err instanceof Error ? err.message : 'Failed to reset demo');
    } finally {
      setSimBusy(false);
    }
  };

  const handleSelectAlert = async (alert) => {
    setSelectedAlert(alert);
    setActionMessage('');
    try {
      const fresh = await getAlertById(alert.id);
      setSelectedAlert(fresh);
    } catch {
      // Keep row snapshot if detail fetch fails
    }
  };

  const handleBlockAlert = async (alertId) => {
    setActionBusy(true);
    setActionMessage('');
    try {
      const res = await blockAlert(alertId);
      setActionMessage(res.note || 'Source IP added to simulated blocklist.');
      const [alts, bl, st, aud] = await Promise.all([
        getAlerts({ limit: 150 }),
        getBlocklist(),
        getStats(),
        getAuditLog(200),
      ]);
      setAlerts(alts);
      setBlocklist(bl);
      setStats(st);
      setAuditLogs(aud);
      const updated = alts.find((a) => a.id === alertId);
      if (updated) setSelectedAlert(updated);
      else setSelectedAlert((cur) => (cur ? { ...cur, status: 'blocked' } : cur));
    } catch (err) {
      setActionMessage(`Block failed: ${err instanceof Error ? err.message : 'Unknown error'}`);
    } finally {
      setActionBusy(false);
    }
  };

  const handleResolveAlert = async (alertId) => {
    setActionBusy(true);
    setActionMessage('');
    try {
      const res = await resolveAlert(alertId);
      setActionMessage(res.note || 'Alert marked resolved.');
      const [alts, st, aud] = await Promise.all([
        getAlerts({ limit: 150 }),
        getStats(),
        getAuditLog(200),
      ]);
      setAlerts(alts);
      setStats(st);
      setAuditLogs(aud);
      const updated = alts.find((a) => a.id === alertId);
      if (updated) setSelectedAlert(updated);
      else setSelectedAlert((cur) => (cur ? { ...cur, status: 'resolved' } : cur));
    } catch (err) {
      setActionMessage(`Resolve failed: ${err instanceof Error ? err.message : 'Unknown error'}`);
    } finally {
      setActionBusy(false);
    }
  };

  const handleInvestigate = async (alertId) => {
    setActionBusy(true);
    setActionMessage('');
    try {
      const res = await markInvestigating(alertId);
      setActionMessage(res.note || 'Alert moved to investigating.');
      const [alts, st, aud] = await Promise.all([
        getAlerts({ limit: 150 }),
        getStats(),
        getAuditLog(200),
      ]);
      setAlerts(alts);
      setStats(st);
      setAuditLogs(aud);
      const updated = alts.find((a) => a.id === alertId);
      if (updated) setSelectedAlert(updated);
      else setSelectedAlert((cur) => (cur ? { ...cur, status: 'investigating' } : cur));
    } catch (err) {
      setActionMessage(`Update failed: ${err instanceof Error ? err.message : 'Unknown error'}`);
    } finally {
      setActionBusy(false);
    }
  };

  const handleFalsePositive = async (alertId) => {
    setActionBusy(true);
    setActionMessage('');
    try {
      const res = await markFalsePositive(alertId);
      setActionMessage(res.note || 'Alert marked as false positive.');
      const [alts, st, aud] = await Promise.all([
        getAlerts({ limit: 150 }),
        getStats(),
        getAuditLog(200),
      ]);
      setAlerts(alts);
      setStats(st);
      setAuditLogs(aud);
      const updated = alts.find((a) => a.id === alertId);
      if (updated) setSelectedAlert(updated);
      else setSelectedAlert((cur) => (cur ? { ...cur, status: 'resolved' } : cur));
    } catch (err) {
      setActionMessage(`Feedback failed: ${err instanceof Error ? err.message : 'Unknown error'}`);
    } finally {
      setActionBusy(false);
    }
  };

  const handleUnblockIp = async (ip) => {
    setUnblockBusyIp(ip);
    try {
      await unblockIp(ip);
      const [bl, st, aud] = await Promise.all([
        getBlocklist(),
        getStats(),
        getAuditLog(200),
      ]);
      setBlocklist(bl);
      setStats(st);
      setAuditLogs(aud);
    } catch (err) {
      setSimError(`Unblock failed: ${err instanceof Error ? err.message : 'Unknown error'}`);
    } finally {
      setUnblockBusyIp('');
    }
  };

  const backendOk = health?.status === 'ok';
  const wsConnected = wsStatus === 'open';

  return (
    <div className="min-h-screen flex flex-col text-slate-100">
      {/* Top Bar */}
      <header className="sticky top-0 z-30 border-b border-slate-800/80 bg-[#040812]/85 backdrop-blur-xl">
        <div className="absolute inset-x-0 bottom-0 h-[1px] bg-gradient-to-r from-transparent via-cyan-400/35 to-transparent" />
        <div className="mx-auto max-w-[1600px] px-4 py-3 flex flex-wrap items-center justify-between gap-3">
          {/* Logo & Tagline */}
          <div className="flex items-center gap-3">
            <div className="w-10 h-10 rounded-xl bg-gradient-to-br from-cyan-400/25 via-sky-500/20 to-indigo-600/25 border border-cyan-400/45 flex items-center justify-center cyan-glow">
              <svg className="w-5 h-5 text-cyan-300" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth={2}>
                <path strokeLinecap="round" strokeLinejoin="round" d="M12 2l8 4v6c0 5.2-3.4 9.5-8 10-4.6-.5-8-4.8-8-10V6l8-4z" />
                <path strokeLinecap="round" strokeLinejoin="round" d="M9 12l2 2 4-4" />
              </svg>
            </div>
            <div>
              <div className="flex items-center gap-2">
                <h1 className="text-lg font-extrabold tracking-tight text-white">
                  Void<span className="bg-gradient-to-r from-cyan-300 to-sky-400 bg-clip-text text-transparent">Trace</span>
                </h1>
                <span className="hidden sm:inline-block rounded-full border border-cyan-400/30 bg-cyan-500/10 px-2 py-0.5 font-mono text-[9px] font-bold uppercase tracking-widest text-cyan-300">
                  SOC Console
                </span>
              </div>
              <p className="text-[11px] text-slate-400 leading-tight">
                Intelligent Network Intrusion Detection &amp; Threat Analysis
              </p>
            </div>
          </div>

          {/* System Status Strip + Live Clock */}
          <div className="flex flex-wrap items-center gap-2.5">
            <div className="flex items-center gap-2.5 rounded-full border border-slate-700/70 bg-[#080f1d]/90 px-3.5 py-1.5 text-[11px] font-mono shadow-inner">
              <span className="flex items-center gap-1.5">
                <span className={`w-2 h-2 rounded-full ${backendOk ? 'bg-emerald-400 shadow-[0_0_8px_#34d399]' : 'bg-red-400'}`} />
                <span className={backendOk ? 'text-emerald-300' : 'text-red-300'}>
                  {backendOk ? 'API OK' : 'API Offline'}
                </span>
              </span>
              <span className="h-3 w-[1px] bg-slate-700/80" />
              <span className="flex items-center gap-1.5">
                <span
                  className={`w-2 h-2 rounded-full ${
                    simStatus?.running ? 'bg-cyan-400 animate-pulse shadow-[0_0_8px_#22d3ee]' : 'bg-slate-500'
                  }`}
                />
                <span className={simStatus?.running ? 'text-cyan-300' : 'text-slate-400'}>
                  {simStatus?.running ? 'Sim Live' : 'Sim Idle'}
                </span>
              </span>
              <span className="h-3 w-[1px] bg-slate-700/80" />
              <span className="flex items-center gap-1.5">
                <span
                  className={`w-2 h-2 rounded-full ${
                    wsConnected
                      ? 'bg-emerald-400 shadow-[0_0_8px_#34d399]'
                      : wsStatus === 'connecting'
                        ? 'bg-amber-400 animate-pulse'
                        : 'bg-red-400'
                  }`}
                />
                <span className={wsConnected ? 'text-emerald-300' : 'text-amber-300'}>
                  {wsConnected ? 'WS Live' : `WS ${wsStatus}`}
                </span>
              </span>
            </div>

            <button
              type="button"
              onClick={() => setSoundEnabled((s) => !s)}
              title={soundEnabled ? 'Mute alert chime' : 'Enable subtle sound alert on high/critical detections'}
              aria-pressed={soundEnabled}
              className={`rounded-xl border px-2.5 py-1.5 font-mono text-[11px] transition-colors cursor-pointer ${
                soundEnabled
                  ? 'border-cyan-400/50 bg-cyan-500/15 text-cyan-200'
                  : 'border-slate-700/60 bg-[#080f1d]/90 text-slate-400 hover:text-slate-200'
              }`}
            >
              {soundEnabled ? '🔔' : '🔕'}
            </button>

            <div className="rounded-xl border border-slate-700/60 bg-[#080f1d]/90 px-3 py-1.5 font-mono text-xs font-medium text-cyan-200 tabular-nums">
              {clock.toLocaleTimeString([], { hour12: false })}
            </div>
          </div>
        </div>
      </header>

      {/* Main Content */}
      <main className="mx-auto w-full max-w-[1600px] px-4 py-4 space-y-4 flex-1">
        <SimulatorPanel
          simStatus={simStatus}
          onStart={handleStartSim}
          onStop={handleStopSim}
          onReset={handleResetDemo}
          busy={simBusy}
          error={simError}
          autoBlockCritical={autoBlockCritical}
          onToggleAutoBlock={handleToggleAutoBlock}
        />

        {/* Workspace Tabs */}
        <div
          role="tablist"
          aria-label="Dashboard views"
          className="inline-flex items-center gap-1 rounded-xl border border-slate-800/90 bg-[#060c18]/90 p-1"
        >
          <button
            type="button"
            role="tab"
            aria-selected={activeTab === 'dashboard'}
            onClick={() => setActiveTab('dashboard')}
            className={`rounded-lg px-4 py-1.5 text-xs font-semibold transition-all cursor-pointer ${
              activeTab === 'dashboard'
                ? 'bg-gradient-to-r from-cyan-500/20 to-sky-500/15 text-cyan-200 border border-cyan-400/40 shadow-[0_0_12px_rgba(34,211,238,0.16)]'
                : 'text-slate-400 hover:text-slate-200 border border-transparent'
            }`}
          >
            SOC Overview
          </button>
          <button
            type="button"
            role="tab"
            aria-selected={activeTab === 'incidents'}
            onClick={() => {
              setActiveTab('incidents');
              refreshAuditAndBlocklist();
            }}
            className={`rounded-lg px-4 py-1.5 text-xs font-semibold transition-all cursor-pointer flex items-center gap-2 ${
              activeTab === 'incidents'
                ? 'bg-gradient-to-r from-cyan-500/20 to-sky-500/15 text-cyan-200 border border-cyan-400/40 shadow-[0_0_12px_rgba(34,211,238,0.16)]'
                : 'text-slate-400 hover:text-slate-200 border border-transparent'
            }`}
          >
            Incidents
            <span className="rounded-full bg-slate-800/90 px-1.5 py-0.5 font-mono text-[10px] text-slate-300 tabular-nums">
              {incidents.length}
            </span>
          </button>
          <button
            type="button"
            role="tab"
            aria-selected={activeTab === 'audit'}
            onClick={() => {
              setActiveTab('audit');
              refreshAuditAndBlocklist();
            }}
            className={`rounded-lg px-4 py-1.5 text-xs font-semibold transition-all cursor-pointer flex items-center gap-2 ${
              activeTab === 'audit'
                ? 'bg-gradient-to-r from-cyan-500/20 to-sky-500/15 text-cyan-200 border border-cyan-400/40 shadow-[0_0_12px_rgba(34,211,238,0.16)]'
                : 'text-slate-400 hover:text-slate-200 border border-transparent'
            }`}
          >
            Audit Log
            <span className="rounded-full bg-slate-800/90 px-1.5 py-0.5 font-mono text-[10px] text-slate-300 tabular-nums">
              {auditLogs.length}
            </span>
          </button>
          <button
            type="button"
            role="tab"
            aria-selected={activeTab === 'settings'}
            onClick={() => setActiveTab('settings')}
            className={`rounded-lg px-4 py-1.5 text-xs font-semibold transition-all cursor-pointer ${
              activeTab === 'settings'
                ? 'bg-gradient-to-r from-cyan-500/20 to-sky-500/15 text-cyan-200 border border-cyan-400/40 shadow-[0_0_12px_rgba(34,211,238,0.16)]'
                : 'text-slate-400 hover:text-slate-200 border border-transparent'
            }`}
          >
            Settings &amp; Allowlist
          </button>
        </div>

        {activeTab === 'dashboard' ? (
          <>
            <KpiCards stats={stats} alerts={alerts} loading={loading} />

            <Charts stats={stats} />

            <AttackTopology events={events} alerts={alerts} />

            <div className="grid grid-cols-1 xl:grid-cols-12 gap-3.5">
              <div className="xl:col-span-7">
                <AlertsTable
                  alerts={alerts}
                  newAlertIds={newAlertIds}
                  selectedAlertId={selectedAlert?.id}
                  onSelectAlert={handleSelectAlert}
                />
              </div>
              <div className="xl:col-span-5">
                <EventFeed
                  events={events}
                  paused={feedPaused}
                  onTogglePause={() => setFeedPaused((p) => !p)}
                />
              </div>
            </div>

            <Blocklist
              entries={blocklist}
              onUnblock={handleUnblockIp}
              busyIp={unblockBusyIp}
            />
          </>
        ) : activeTab === 'incidents' ? (
          <IncidentsPanel
            incidents={incidents}
            onSelectAlert={handleSelectAlert}
            onRefresh={refreshAuditAndBlocklist}
          />
        ) : activeTab === 'audit' ? (
          <AuditLog entries={auditLogs} onRefresh={refreshAuditAndBlocklist} />
        ) : (
          <SettingsPanel onChanged={refreshAuditAndBlocklist} />
        )}
      </main>

      {/* Footer safety badge */}
      <footer className="border-t border-slate-800/80 bg-[#060b16]/90 px-4 py-3 mt-4">
        <div className="mx-auto max-w-[1600px] flex flex-wrap items-center justify-between gap-2 text-[11px] font-mono">
          <span className="inline-flex items-center gap-2 rounded-full border border-emerald-500/35 bg-emerald-500/10 px-3 py-1 text-emerald-300">
            <span className="w-1.5 h-1.5 rounded-full bg-emerald-400" />
            Simulation mode - no real network traffic is monitored or attacked.
          </span>
          <span className="text-slate-500">
            VoidTrace SOC Console · Synthetic telemetry only · Safe by design
          </span>
        </div>
      </footer>

      <AlertDrawer
        alert={selectedAlert}
        onClose={() => {
          setSelectedAlert(null);
          setActionMessage('');
        }}
        onBlock={handleBlockAlert}
        onResolve={handleResolveAlert}
        onInvestigate={handleInvestigate}
        onFalsePositive={handleFalsePositive}
        actionBusy={actionBusy}
        actionMessage={actionMessage}
      />

      <ToastNotifications
        toasts={toasts}
        onInspect={handleSelectAlert}
        onDismiss={(tid) => setToasts((prev) => prev.filter((t) => t.toastId !== tid))}
      />
    </div>
  );
}
