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
import JsonlReplay from './components/JsonlReplay.jsx';
import MitreMatrix from './components/MitreMatrix.jsx';
import CommandPalette from './components/CommandPalette.jsx';
import SecurityPostureCard from './components/SecurityPostureCard.jsx';
import StorageScanner from './components/StorageScanner.jsx';

const MAX_FEED_EVENTS = 100;
const BATCH_FLUSH_MS = 250;

const PAGES = [
  {
    id: 'overview',
    label: 'Overview',
    subtitle: 'Executive KPIs, live throughput, risk trends & attack simulation controls',
    icon: (
      <svg className="w-4 h-4" fill="none" viewBox="0 0 24 24" stroke="currentColor" strokeWidth={1.8}>
        <path strokeLinecap="round" strokeLinejoin="round" d="M3 13h8V3H3v10zm0 8h8v-6H3v6zm10 0h8V11h-8v10zm0-18v6h8V3h-8z" />
      </svg>
    ),
  },
  {
    id: 'alerts',
    label: 'Alerts & Triage',
    subtitle: 'Prioritized threat detections, risk breakdowns, AI explanations & response',
    icon: (
      <svg className="w-4 h-4" fill="none" viewBox="0 0 24 24" stroke="currentColor" strokeWidth={1.8}>
        <path strokeLinecap="round" strokeLinejoin="round" d="M12 9v4m0 4h.01M10.29 3.86L1.82 18a2 2 0 001.71 3h16.94a2 2 0 001.71-3L13.71 3.86a2 2 0 00-3.42 0z" />
      </svg>
    ),
  },
  {
    id: 'telemetry',
    label: 'Telemetry & Topology',
    subtitle: 'Live attack graph, searchable network log explorer & CSV/JSON export',
    icon: (
      <svg className="w-4 h-4" fill="none" viewBox="0 0 24 24" stroke="currentColor" strokeWidth={1.8}>
        <path strokeLinecap="round" strokeLinejoin="round" d="M3 12h4l3-7 4 14 3-7h4" />
      </svg>
    ),
  },
  {
    id: 'incidents',
    label: 'Incidents',
    subtitle: 'Multi-stage kill-chain timelines grouped by source IP & MITRE tactics',
    icon: (
      <svg className="w-4 h-4" fill="none" viewBox="0 0 24 24" stroke="currentColor" strokeWidth={1.8}>
        <path strokeLinecap="round" strokeLinejoin="round" d="M13 10V3L4 14h7v7l9-11h-7z" />
      </svg>
    ),
  },
  {
    id: 'scanner',
    label: 'Storage Scanner',
    subtitle: 'Sandboxed static artifact scanner (SHA-256, entropy, YARA signatures & secret leaks)',
    icon: (
      <svg className="w-4 h-4" fill="none" viewBox="0 0 24 24" stroke="currentColor" strokeWidth={1.8}>
        <path strokeLinecap="round" strokeLinejoin="round" d="M9 12h6m-6 4h6m2 5H7a2 2 0 01-2-2V5a2 2 0 012-2h5.586a1 1 0 01.707.293l5.414 5.414a1 1 0 01.293.707V19a2 2 0 01-2 2z" />
      </svg>
    ),
  },
  {
    id: 'containment',
    label: 'Containment & Audit',
    subtitle: 'Simulated IP blocklist enforcement and immutable response audit trail',
    icon: (
      <svg className="w-4 h-4" fill="none" viewBox="0 0 24 24" stroke="currentColor" strokeWidth={1.8}>
        <path strokeLinecap="round" strokeLinejoin="round" d="M12 3l7 4v5c0 4.5-3 8.5-7 9-4-.5-7-4.5-7-9V7l7-4z" />
      </svg>
    ),
  },
  {
    id: 'settings',
    label: 'Settings & Allowlist',
    subtitle: 'Hot-reloadable detection rule thresholds and trusted IP allowlist',
    icon: (
      <svg className="w-4 h-4" fill="none" viewBox="0 0 24 24" stroke="currentColor" strokeWidth={1.8}>
        <path strokeLinecap="round" strokeLinejoin="round" d="M10.325 4.317c.426-1.756 2.924-1.756 3.35 0a1.724 1.724 0 002.573 1.066c1.543-.94 3.31.826 2.37 2.37a1.724 1.724 0 001.065 2.572c1.756.426 1.756 2.924 0 3.35a1.724 1.724 0 00-1.066 2.573c.94 1.543-.826 3.31-2.37 2.37a1.724 1.724 0 00-2.572 1.065c-.426 1.756-2.924 1.756-3.35 0a1.724 1.724 0 00-2.573-1.066c-1.543.94-3.31-.826-2.37-2.37a1.724 1.724 0 00-1.065-2.572c-1.756-.426-1.756-2.924 0-3.35a1.724 1.724 0 001.066-2.573c-.94-1.543.826-3.31 2.37-2.37.996.608 2.296.07 2.572-1.065z" />
        <circle cx="12" cy="12" r="3" />
      </svg>
    ),
  },
];

const VALID_PAGE_IDS = new Set(PAGES.map((p) => p.id));

function readPageFromHash() {
  const raw = window.location.hash.replace(/^#\/?/, '').trim().toLowerCase();
  return VALID_PAGE_IDS.has(raw) ? raw : 'overview';
}

export default function App() {
  const [activePage, setActivePage] = useState(() => readPageFromHash());
  const [health, setHealth] = useState(null);
  const [simStatus, setSimStatus] = useState({ running: false, events_generated: 0 });
  const [stats, setStats] = useState(null);
  const [events, setEvents] = useState([]);
  const [alerts, setAlerts] = useState([]);
  const [blocklist, setBlocklist] = useState([]);
  const [auditLogs, setAuditLogs] = useState([]);
  const [incidents, setIncidents] = useState([]);
  const [autoBlockCritical, setAutoBlockCritical] = useState(false);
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
  const [toasts, setToasts] = useState([]);
  const [soundEnabled, setSoundEnabled] = useState(false);
  const [paletteOpen, setPaletteOpen] = useState(false);
  const [telemetryFilterIp, setTelemetryFilterIp] = useState('');

  const eventQueueRef = useRef([]);
  const alertQueueRef = useRef([]);
  const pendingStatsRef = useRef(null);
  const pausedRef = useRef(feedPaused);
  const soundEnabledRef = useRef(soundEnabled);

  useEffect(() => {
    pausedRef.current = feedPaused;
  }, [feedPaused]);

  useEffect(() => {
    soundEnabledRef.current = soundEnabled;
  }, [soundEnabled]);

  // Sync page navigation with browser hash (#/overview, #/alerts, etc.)
  const navigateTo = useCallback((pageId) => {
    const target = VALID_PAGE_IDS.has(pageId) ? pageId : 'overview';
    setActivePage(target);
    const desiredHash = `#/${target}`;
    if (window.location.hash !== desiredHash) {
      window.location.hash = desiredHash;
    }
  }, []);

  useEffect(() => {
    const onHashChange = () => setActivePage(readPageFromHash());
    window.addEventListener('hashchange', onHashChange);
    return () => window.removeEventListener('hashchange', onHashChange);
  }, []);

  // Global Ctrl+K / Cmd+K shortcut for Command Palette
  useEffect(() => {
    const onKeyDown = (e) => {
      if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'k') {
        e.preventDefault();
        setPaletteOpen((prev) => !prev);
      }
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, []);

  // Live clock
  useEffect(() => {
    const t = setInterval(() => setClock(new Date()), 1000);
    return () => clearInterval(t);
  }, []);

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

  const refreshSecondary = useCallback(async () => {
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

  // Light polling for health, sim status, blocklist, audit, incidents
  useEffect(() => {
    const timer = setInterval(async () => {
      try {
        const [h, s, bl, aud, inc] = await Promise.all([
          getHealth(),
          getSimulationStatus(),
          getBlocklist(),
          getAuditLog(200),
          getIncidents(),
        ]);
        setHealth(h);
        setSimStatus(s);
        setBlocklist(bl || []);
        setAuditLogs(aud || []);
        setIncidents(inc || []);
      } catch {
        setHealth(null);
      }
    }, 4000);
    return () => clearInterval(timer);
  }, []);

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
      await refreshSecondary();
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
      setToasts([]);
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
      const [alts, bl, st, aud, inc] = await Promise.all([
        getAlerts({ limit: 150 }),
        getBlocklist(),
        getStats(),
        getAuditLog(200),
        getIncidents(),
      ]);
      setAlerts(alts);
      setBlocklist(bl);
      setStats(st);
      setAuditLogs(aud);
      setIncidents(inc);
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
      const [alts, st, aud, inc] = await Promise.all([
        getAlerts({ limit: 150 }),
        getStats(),
        getAuditLog(200),
        getIncidents(),
      ]);
      setAlerts(alts);
      setStats(st);
      setAuditLogs(aud);
      setIncidents(inc);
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
      const [alts, st, aud, inc] = await Promise.all([
        getAlerts({ limit: 150 }),
        getStats(),
        getAuditLog(200),
        getIncidents(),
      ]);
      setAlerts(alts);
      setStats(st);
      setAuditLogs(aud);
      setIncidents(inc);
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
      const [alts, st, aud, inc] = await Promise.all([
        getAlerts({ limit: 150 }),
        getStats(),
        getAuditLog(200),
        getIncidents(),
      ]);
      setAlerts(alts);
      setStats(st);
      setAuditLogs(aud);
      setIncidents(inc);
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
      const [bl, st, aud] = await Promise.all([getBlocklist(), getStats(), getAuditLog(200)]);
      setBlocklist(bl);
      setStats(st);
      setAuditLogs(aud);
    } catch (err) {
      setSimError(`Unblock failed: ${err instanceof Error ? err.message : 'Unknown error'}`);
    } finally {
      setUnblockBusyIp('');
    }
  };

  const handleSelectTopologySource = useCallback(
    (ip) => {
      const match = alerts.find((a) => a.src_ip === ip);
      if (match) {
        navigateTo('alerts');
        handleSelectAlert(match);
      } else {
        setTelemetryFilterIp(ip);
        navigateTo('telemetry');
      }
    },
    [alerts, navigateTo],
  );

  const handleSelectTopologyAsset = useCallback(
    (ip) => {
      setTelemetryFilterIp(ip);
      navigateTo('telemetry');
    },
    [navigateTo],
  );

  const backendOk = health?.status === 'ok';
  const wsConnected = wsStatus === 'open';
  const openAlertCount = alerts.filter((a) => a.status === 'open' || a.status === 'investigating').length;
  const pageMeta = PAGES.find((p) => p.id === activePage) || PAGES[0];

  const navBadge = (id) => {
    if (id === 'alerts') return openAlertCount > 0 ? openAlertCount : alerts.length;
    if (id === 'telemetry') return events.length;
    if (id === 'incidents') return incidents.length;
    if (id === 'containment') return blocklist.length;
    return null;
  };

  return (
    <div className="min-h-screen flex flex-col text-slate-100">
      {/* Unified Two-Tier Sticky Top Navbar */}
      <header className="sticky top-0 z-30 border-b border-slate-800/80 bg-[#040812]/90 backdrop-blur-xl">
        {/* Row 1: Brand, Status Strip & Quick Controls */}
        <div className="mx-auto max-w-[1680px] px-5 pt-3 pb-2.5 flex flex-wrap items-center justify-between gap-3">
          {/* Logo & Tagline */}
          <div className="flex items-center gap-3.5">
            <div className="w-10 h-10 rounded-xl bg-gradient-to-br from-cyan-400/25 via-sky-500/20 to-indigo-600/25 border border-cyan-400/45 flex items-center justify-center cyan-glow">
              <svg className="w-5 h-5 text-cyan-300" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth={2}>
                <path strokeLinecap="round" strokeLinejoin="round" d="M12 2l8 4v6c0 5.2-3.4 9.5-8 10-4.6-.5-8-4.8-8-10V6l8-4z" />
                <path strokeLinecap="round" strokeLinejoin="round" d="M9 12l2 2 4-4" />
              </svg>
            </div>
            <div>
              <div className="flex items-center gap-2">
                <h1 className="text-xl font-extrabold tracking-tight text-white">
                  Void<span className="bg-gradient-to-r from-cyan-300 to-sky-400 bg-clip-text text-transparent">Trace</span>
                </h1>
                <span className="hidden sm:inline-block rounded-full border border-cyan-400/30 bg-cyan-500/10 px-2.5 py-0.5 font-mono text-[10px] font-bold uppercase tracking-widest text-cyan-300">
                  SOC Console
                </span>
              </div>
              <p className="text-xs text-slate-400 leading-tight">
                Intelligent Network Intrusion Detection &amp; Threat Analysis
              </p>
            </div>
          </div>

          {/* Status Strip + Quick Controls + Sound + Clock */}
          <div className="flex flex-wrap items-center gap-2.5">
            <div className="flex items-center gap-2.5 rounded-full border border-slate-700/70 bg-[#080f1d]/90 px-3.5 py-1.5 text-xs font-mono">
              <span className="flex items-center gap-1.5">
                <span className={`w-2 h-2 rounded-full ${backendOk ? 'bg-emerald-400 shadow-[0_0_8px_#34d399]' : 'bg-red-400'}`} />
                <span className={backendOk ? 'text-emerald-300' : 'text-red-300'}>
                  {backendOk ? 'API OK' : 'API Offline'}
                </span>
              </span>
              <span className="h-3.5 w-[1px] bg-slate-700/80" />
              <span className="flex items-center gap-1.5">
                <span
                  className={`w-2 h-2 rounded-full ${
                    simStatus?.running ? 'bg-cyan-400 animate-pulse shadow-[0_0_8px_#22d3ee]' : 'bg-slate-500'
                  }`}
                />
                <span className={simStatus?.running ? 'text-cyan-300' : 'text-slate-400'}>
                  {simStatus?.running ? `Sim: ${simStatus.scenario}` : 'Sim Idle'}
                </span>
              </span>
              <span className="h-3.5 w-[1px] bg-slate-700/80" />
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

            {simStatus?.running ? (
              <button
                type="button"
                disabled={simBusy}
                onClick={handleStopSim}
                className="rounded-xl border border-red-500/50 bg-red-500/15 px-3 py-1.5 text-xs font-semibold text-red-200 hover:bg-red-500/25 transition-colors cursor-pointer disabled:opacity-50"
              >
                ■ Stop Sim
              </button>
            ) : (
              <button
                type="button"
                disabled={simBusy}
                onClick={() => handleStartSim('mixed', 4)}
                className="rounded-xl bg-gradient-to-r from-cyan-400 to-sky-500 px-3.5 py-1.5 text-xs font-bold text-slate-950 cyan-glow hover:brightness-110 transition-all cursor-pointer disabled:opacity-50"
              >
                ▶ Run Demo
              </button>
            )}

            <button
              type="button"
              onClick={() => setPaletteOpen(true)}
              title="Open Quick Command Palette (Ctrl+K)"
              className="hidden sm:inline-flex items-center gap-1.5 rounded-xl border border-slate-700/60 bg-[#080f1d]/90 px-3 py-1.5 font-mono text-xs text-slate-300 hover:border-cyan-400/50 hover:text-cyan-200 transition-colors cursor-pointer"
            >
              <span>Search</span>
              <kbd className="rounded bg-slate-800 px-1.5 py-0.5 text-[10px] text-slate-400">Ctrl+K</kbd>
            </button>

            <button
              type="button"
              onClick={() => setSoundEnabled((s) => !s)}
              title={soundEnabled ? 'Mute alert chime' : 'Enable subtle sound alert on high/critical detections'}
              aria-pressed={soundEnabled}
              className={`rounded-xl border px-3 py-1.5 font-mono text-xs transition-colors cursor-pointer ${
                soundEnabled
                  ? 'border-cyan-400/50 bg-cyan-500/15 text-cyan-200'
                  : 'border-slate-700/60 bg-[#080f1d]/90 text-slate-400 hover:text-slate-200'
              }`}
            >
              {soundEnabled ? '🔔 On' : '🔕 Mute'}
            </button>

            <div className="rounded-xl border border-slate-700/60 bg-[#080f1d]/90 px-3.5 py-1.5 font-mono text-xs font-medium text-cyan-200 tabular-nums">
              {clock.toLocaleTimeString([], { hour12: false })}
            </div>
          </div>
        </div>

        {/* Row 2: Full-Width Underlined Tab Strip */}
        <div className="border-t border-slate-800/60 bg-[#030711]/70">
          <nav
            aria-label="Primary SOC navigation"
            className="mx-auto max-w-[1680px] px-5 flex items-center gap-1 overflow-x-auto soc-scroll"
          >
            {PAGES.map((p) => {
              const active = activePage === p.id;
              const badge = navBadge(p.id);
              return (
                <button
                  key={p.id}
                  type="button"
                  onClick={() => navigateTo(p.id)}
                  className={`relative shrink-0 flex items-center gap-2 px-4 py-2.5 text-sm font-semibold transition-colors cursor-pointer ${
                    active
                      ? 'text-cyan-200'
                      : 'text-slate-400 hover:text-slate-100'
                  }`}
                >
                  <span className={active ? 'text-cyan-300' : 'text-slate-500'}>{p.icon}</span>
                  <span>{p.label}</span>
                  {badge !== null && (
                    <span
                      className={`rounded-full px-2 py-0.5 font-mono text-[11px] tabular-nums ${
                        p.id === 'alerts' && openAlertCount > 0
                          ? 'bg-amber-500/20 text-amber-300 border border-amber-500/40'
                          : active
                            ? 'bg-cyan-500/20 text-cyan-200 border border-cyan-500/35'
                            : 'bg-slate-800/90 text-slate-300'
                      }`}
                    >
                      {badge}
                    </span>
                  )}
                  {active && (
                    <span className="absolute inset-x-2 bottom-0 h-[2px] rounded-full bg-gradient-to-r from-cyan-400 via-sky-400 to-cyan-300 shadow-[0_0_10px_#22d3ee]" />
                  )}
                </button>
              );
            })}
          </nav>
        </div>
      </header>

      {/* Full-Width Page Viewport */}
      <main key={activePage} className="animate-page-in mx-auto w-full max-w-[1680px] px-5 py-5 space-y-5 flex-1">
        {/* Page Header */}
        <div className="flex flex-wrap items-end justify-between gap-3 border-b border-slate-800/70 pb-3">
          <div>
            <h2 className="text-xl font-bold tracking-tight text-white">{pageMeta.label}</h2>
            <p className="text-sm text-slate-400 mt-0.5">{pageMeta.subtitle}</p>
          </div>
          {activePage === 'overview' && (
            <div className="flex items-center gap-2">
              <button
                type="button"
                onClick={() => navigateTo('alerts')}
                className="rounded-xl border border-slate-700/80 bg-slate-900/80 px-3.5 py-2 text-xs font-semibold text-slate-200 hover:border-cyan-400/50 hover:text-cyan-200 transition-colors cursor-pointer"
              >
                View Alerts ({alerts.length}) →
              </button>
              <button
                type="button"
                onClick={() => navigateTo('telemetry')}
                className="rounded-xl border border-slate-700/80 bg-slate-900/80 px-3.5 py-2 text-xs font-semibold text-slate-200 hover:border-cyan-400/50 hover:text-cyan-200 transition-colors cursor-pointer"
              >
                Live Topology &amp; Logs →
              </button>
            </div>
          )}
        </div>

        {activePage === 'overview' && (
          <div className="space-y-5">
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
            <KpiCards stats={stats} alerts={alerts} loading={loading} />
            <SecurityPostureCard
              stats={stats}
              alerts={alerts}
              onNavigateAlerts={() => navigateTo('alerts')}
            />
            <AttackTopology
              events={events}
              alerts={alerts}
              onSelectSource={handleSelectTopologySource}
              onSelectAsset={handleSelectTopologyAsset}
            />
            <Charts stats={stats} />
          </div>
        )}

        {activePage === 'alerts' && (
          <div className="space-y-5">
            <MitreMatrix alerts={alerts} onSelectAlert={handleSelectAlert} />
            <AlertsTable
              alerts={alerts}
              newAlertIds={newAlertIds}
              selectedAlertId={selectedAlert?.id}
              onSelectAlert={handleSelectAlert}
            />
          </div>
        )}

        {activePage === 'telemetry' && (
          <div className="space-y-5">
            <AttackTopology
              events={events}
              alerts={alerts}
              onSelectSource={handleSelectTopologySource}
              onSelectAsset={handleSelectTopologyAsset}
            />
            <JsonlReplay onReplayed={refreshAll} />
            <EventFeed
              events={events}
              paused={feedPaused}
              onTogglePause={() => setFeedPaused((p) => !p)}
              externalFilter={telemetryFilterIp}
              onClearExternalFilter={() => setTelemetryFilterIp('')}
            />
          </div>
        )}

        {activePage === 'incidents' && (
          <IncidentsPanel
            incidents={incidents}
            onSelectAlert={handleSelectAlert}
            onRefresh={refreshSecondary}
          />
        )}

        {activePage === 'scanner' && (
          <StorageScanner onAuditChanged={refreshSecondary} />
        )}

        {activePage === 'containment' && (
          <div className="space-y-5">
            <Blocklist
              entries={blocklist}
              onUnblock={handleUnblockIp}
              busyIp={unblockBusyIp}
            />
            <AuditLog entries={auditLogs} onRefresh={refreshSecondary} />
          </div>
        )}

        {activePage === 'settings' && <SettingsPanel onChanged={refreshSecondary} />}
      </main>

      {/* Footer safety badge */}
      <footer className="border-t border-slate-800/80 bg-[#040812]/90 px-5 py-3.5 mt-4">
        <div className="mx-auto max-w-[1680px] flex flex-wrap items-center justify-between gap-2 text-xs font-mono">
          <span className="inline-flex items-center gap-2 rounded-full border border-emerald-500/35 bg-emerald-500/10 px-3.5 py-1 text-emerald-300">
            <span className="w-2 h-2 rounded-full bg-emerald-400" />
            Simulation mode - no real network traffic is monitored or attacked.
          </span>
          <span className="text-slate-400">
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
        onInspect={(toastAlert) => {
          navigateTo('alerts');
          handleSelectAlert(toastAlert);
        }}
        onDismiss={(tid) => setToasts((prev) => prev.filter((t) => t.toastId !== tid))}
      />

      <CommandPalette
        open={paletteOpen}
        onClose={() => setPaletteOpen(false)}
        pages={PAGES}
        alerts={alerts}
        simRunning={Boolean(simStatus?.running)}
        onNavigate={navigateTo}
        onRunDemo={() => handleStartSim('mixed', 4)}
        onStopSim={handleStopSim}
        onReset={handleResetDemo}
        onToggleSound={() => setSoundEnabled((s) => !s)}
        onInspectAlert={(a) => {
          navigateTo('alerts');
          handleSelectAlert(a);
        }}
      />
    </div>
  );
}
