import { SEVERITY_STYLES, formatAttackType } from './utils.js';

/**
 * Play a subtle synthesized Web Audio chime on high/critical alerts (no external asset needed).
 */
export function playAlertChime(severity = 'high') {
  try {
    const AudioCtx = window.AudioContext || window.webkitAudioContext;
    if (!AudioCtx) return;
    const ctx = new AudioCtx();
    const osc = ctx.createOscillator();
    const gain = ctx.createGain();
    osc.type = 'sine';
    osc.frequency.setValueAtTime(severity === 'critical' ? 780 : 540, ctx.currentTime);
    osc.frequency.exponentialRampToValueAtTime(
      severity === 'critical' ? 520 : 390,
      ctx.currentTime + 0.16,
    );
    gain.gain.setValueAtTime(0.06, ctx.currentTime);
    gain.gain.exponentialRampToValueAtTime(0.001, ctx.currentTime + 0.19);
    osc.connect(gain);
    gain.connect(ctx.destination);
    osc.start();
    osc.stop(ctx.currentTime + 0.2);
  } catch {
    // Browser autoplay policy may block audio until first user gesture
  }
}

export default function ToastNotifications({ toasts, onInspect, onDismiss }) {
  if (!toasts || toasts.length === 0) return null;

  return (
    <div
      aria-live="polite"
      className="fixed bottom-4 right-4 z-40 flex flex-col gap-2.5 max-w-sm w-[calc(100vw-2rem)] pointer-events-none"
    >
      {toasts.map((toast) => {
        const sev = SEVERITY_STYLES[toast.severity] || SEVERITY_STYLES.high;
        return (
          <div
            key={toast.toastId}
            className={`pointer-events-auto animate-alert-in soc-panel rounded-xl px-4 py-3 border ${
              toast.severity === 'critical'
                ? 'border-red-500/70 critical-glow'
                : 'border-orange-500/50'
            }`}
          >
            <div className="flex items-start justify-between gap-2">
              <div className="min-w-0">
                <div className="flex items-center gap-2">
                  <span className={`inline-flex rounded border px-1.5 py-0.5 font-mono text-[9px] font-bold ${sev.badge}`}>
                    {sev.label}
                  </span>
                  <span className="font-mono text-[10px] text-slate-400">
                    Risk {toast.risk_score}/100
                  </span>
                </div>
                <div className="mt-1 text-xs font-bold text-slate-100 truncate">
                  {formatAttackType(toast.attack_type)} detected
                </div>
                <div className="text-[11px] font-mono text-cyan-300 truncate">
                  Source: {toast.src_ip}
                  {toast.status === 'blocked' ? ' · AUTO-BLOCKED' : ''}
                </div>
              </div>
              <button
                type="button"
                aria-label="Dismiss notification"
                onClick={() => onDismiss(toast.toastId)}
                className="text-slate-500 hover:text-slate-200 cursor-pointer text-xs px-1"
              >
                ✕
              </button>
            </div>
            <div className="mt-2 flex justify-end">
              <button
                type="button"
                onClick={() => {
                  onInspect(toast);
                  onDismiss(toast.toastId);
                }}
                className="rounded-md border border-cyan-500/45 bg-cyan-500/15 px-2.5 py-1 text-[10px] font-mono font-semibold text-cyan-200 hover:bg-cyan-500/25 transition-colors cursor-pointer"
              >
                Inspect Alert →
              </button>
            </div>
          </div>
        );
      })}
    </div>
  );
}
