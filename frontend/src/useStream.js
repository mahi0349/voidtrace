import { useEffect, useRef, useState } from 'react';

const DEFAULT_WS_URL =
  import.meta.env.VITE_WS_URL || 'ws://localhost:8000/ws/stream';

/**
 * WebSocket hook for /ws/stream with automatic reconnect and exponential backoff.
 * Messages follow: { type: "event" | "alert" | "stats", data: ... }
 */
export function useStream({ url = DEFAULT_WS_URL, onMessage } = {}) {
  const [status, setStatus] = useState('connecting'); // 'connecting' | 'open' | 'closed' | 'error'
  const [lastMessage, setLastMessage] = useState(null);
  const onMessageRef = useRef(onMessage);

  useEffect(() => {
    onMessageRef.current = onMessage;
  }, [onMessage]);

  useEffect(() => {
    let socket = null;
    let reconnectTimer = null;
    let attempt = 0;
    let cancelled = false;

    function connect() {
      if (cancelled) return;
      setStatus('connecting');

      socket = new WebSocket(url);

      socket.onopen = () => {
        if (cancelled) return;
        attempt = 0;
        setStatus('open');
      };

      socket.onmessage = (evt) => {
        if (cancelled) return;
        try {
          const parsed = JSON.parse(evt.data);
          setLastMessage(parsed);
          if (onMessageRef.current) {
            onMessageRef.current(parsed);
          }
        } catch {
          // Ignore malformed JSON frames safely
        }
      };

      socket.onerror = () => {
        if (cancelled) return;
        setStatus('error');
      };

      socket.onclose = () => {
        if (cancelled) return;
        setStatus('closed');
        // Exponential backoff capped at 10 seconds
        const delayMs = Math.min(1000 * 2 ** attempt, 10000);
        attempt += 1;
        reconnectTimer = setTimeout(connect, delayMs);
      };
    }

    connect();

    return () => {
      cancelled = true;
      if (reconnectTimer) clearTimeout(reconnectTimer);
      if (socket) socket.close();
    };
  }, [url]);

  return { status, lastMessage };
}
