const h = React.createElement;

import { prepareFrames, createPlayback, keystrokeLog, formatClock } from '../lib/terminal.js';

const SPEEDS = [0.5, 1, 2, 4, 8];

function TTYPlayer(props) {
  const { recording, sessionId, index } = props;
  const header = recording.header || {};
  const [idleLimit, setIdleLimit] = React.useState(2);
  const frames = React.useMemo(() => prepareFrames(recording.frames, idleLimit), [recording, idleLimit]);
  const playback = React.useMemo(
    () => createPlayback(frames, { localEcho: Boolean(header.x_local_echo) }),
    [frames, header.x_local_echo]
  );
  const keys = React.useMemo(() => keystrokeLog(frames), [frames]);
  const duration = playback.duration;

  const [t, setT] = React.useState(0);
  const [playing, setPlaying] = React.useState(false);
  const [speed, setSpeed] = React.useState(1);
  const screenRef = React.useRef(null);
  const tRef = React.useRef(0);
  tRef.current = t;

  // Restart from the beginning when the frame set changes (idle limit).
  React.useEffect(() => {
    setT(0);
    setPlaying(false);
  }, [frames]);

  React.useEffect(() => {
    if (!playing) return undefined;
    let raf = 0;
    let last = performance.now();
    const tick = (now) => {
      const next = tRef.current + ((now - last) / 1000) * speed;
      last = now;
      if (next >= duration) {
        setT(duration);
        setPlaying(false);
        return;
      }
      setT(next);
      raf = requestAnimationFrame(tick);
    };
    raf = requestAnimationFrame(tick);
    return () => cancelAnimationFrame(raf);
  }, [playing, speed, duration]);

  const text = React.useMemo(() => playback.seek(t), [playback, t]);

  React.useEffect(() => {
    if (screenRef.current) screenRef.current.scrollTop = screenRef.current.scrollHeight;
  }, [text]);

  const togglePlay = () => {
    if (!playing && t >= duration) setT(0);
    setPlaying(!playing);
  };

  const meta = recording.meta || {};
  return h(
    "div",
    { className: "tty-player" },
    h(
      "div",
      { className: "tty-toolbar" },
      h("button", { type: "button", className: "button small", onClick: togglePlay }, playing ? "Pause" : "Play"),
      h("button", { type: "button", className: "button secondary small", onClick: () => { setPlaying(false); setT(0); } }, "Restart"),
      h(
        "select",
        { className: "tty-select", "aria-label": "Playback speed", value: String(speed), onChange: (e) => setSpeed(Number(e.target.value)) },
        SPEEDS.map((s) => h("option", { key: s, value: String(s) }, `${s}x`))
      ),
      h(
        "label",
        { className: "tty-check" },
        h("input", { type: "checkbox", checked: idleLimit > 0, onChange: (e) => setIdleLimit(e.target.checked ? 2 : 0) }),
        " Skip pauses > 2s"
      ),
      h("span", { className: "tty-clock" }, `${formatClock(t)} / ${formatClock(duration)}`),
      h(
        "a",
        {
          className: "button secondary small",
          href: `/api/sessions/${encodeURIComponent(sessionId)}/tty?download=${index}`,
          download: `session-${sessionId}-${index}.cast`,
        },
        "Download .cast"
      )
    ),
    h("input", {
      type: "range",
      className: "tty-seek",
      min: 0,
      max: duration || 0,
      step: 0.01,
      value: Math.min(t, duration),
      onChange: (e) => { setPlaying(false); setT(Number(e.target.value)); },
    }),
    h("pre", { className: "tty-screen", ref: screenRef }, text || " "),
    meta.truncated ? h("div", { className: "tty-note" }, "Recording was truncated at 1 MiB.") : null,
    h(
      "div",
      { className: "tty-keys" },
      h("div", { className: "tty-keys-title" }, `Keystrokes (${keys.length}) — every key, including deleted ones`),
      keys.length === 0
        ? h("div", { className: "tty-note" }, "No input on this channel.")
        : keys.map((k, i) =>
            h(
              "button",
              {
                key: i,
                type: "button",
                className: "tty-key" + (k.t <= t ? " seen" : ""),
                title: `at ${formatClock(k.real)} (real time)`,
                onClick: () => { setPlaying(false); setT(k.t); },
              },
              k.keys.map((tok, j) => h("span", { key: j, className: tok.special ? "tty-key-special" : null }, tok.text))
            )
          )
    )
  );
}

function stepText(evt) {
  if (evt.command) return evt.command;
  if (evt.event_type === "login_attempt" || evt.event_type === "login_success") {
    const user = evt.username != null ? String(evt.username) : "";
    const pass = evt.password != null ? String(evt.password) : "";
    return `${user} / ${pass}`;
  }
  return evt.summary || "";
}

function SessionSteps(props) {
  const events = props.events || [];
  const start = events.length ? Date.parse(events[0].timestamp) : 0;
  let prev = start;
  return h(
    "ol",
    { className: "session-steps" },
    events.map((evt) => {
      const ts = Date.parse(evt.timestamp);
      const delta = (ts - prev) / 1000;
      prev = ts;
      return h(
        "li",
        { key: evt.id, className: "session-step type-" + String(evt.event_type).replace(/[^a-z_]/g, "") },
        h("span", { className: "step-time", title: evt.timestamp }, `+${formatClock((ts - start) / 1000)}`),
        h("span", { className: "step-delta" }, delta >= 1 ? `Δ${formatClock(delta)}` : ""),
        h("span", { className: "step-type" }, evt.event_type),
        h("span", { className: "step-text" }, stepText(evt))
      );
    })
  );
}

export function SessionReplay(props) {
  const { sessionId, onClose } = props;
  const [detail, setDetail] = React.useState(null);
  const [tty, setTty] = React.useState(null);
  const [error, setError] = React.useState("");
  const [active, setActive] = React.useState(0);

  React.useEffect(() => {
    let cancelled = false;
    (async () => {
      try {
        const d = await window.requestJson(`/api/sessions/${encodeURIComponent(sessionId)}`);
        if (cancelled) return;
        setDetail(d);
        if (d.recordings && d.recordings.length) {
          const r = await window.requestJson(`/api/sessions/${encodeURIComponent(sessionId)}/tty`);
          if (!cancelled) setTty(r.recordings || []);
        } else {
          setTty([]);
        }
      } catch (e) {
        if (!cancelled) setError(e.message || String(e));
      }
    })();
    return () => { cancelled = true; };
  }, [sessionId]);

  React.useEffect(() => {
    const onKey = (e) => { if (e.key === "Escape") onClose(); };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [onClose]);

  const s = detail && detail.session;
  const facts = s
    ? [
        ["Source", `${detail.src_ip || "?"}:${s.src_port ?? "?"}`],
        ["Service", s.service],
        ["Started", s.start],
        ["Duration", s.duration_ms != null ? formatClock(s.duration_ms / 1000) : "open"],
        ["User", s.username || "-"],
        ["Client", s.client_version || "-"],
        ["HASSH", s.hassh || "-"],
        ["Commands", String(s.commands)],
      ]
    : [];

  let playerArea;
  if (tty === null) {
    playerArea = h("div", { className: "tty-note" }, "Loading recording…");
  } else if (tty.length === 0) {
    playerArea = h("div", { className: "tty-note" }, "No terminal recording for this session. Only interactive SSH and Telnet shells are recorded.");
  } else {
    const idx = Math.min(active, tty.length - 1);
    playerArea = h(
      React.Fragment,
      null,
      tty.length > 1
        ? h(
            "div",
            { className: "tty-tabs" },
            tty.map((r, i) =>
              h("button", { key: i, type: "button", className: "button small" + (i === idx ? "" : " secondary"), onClick: () => setActive(i) },
                `${(r.header && r.header.title) || "channel"} #${i + 1}`)
            )
          )
        : null,
      h(TTYPlayer, { key: idx, recording: tty[idx], sessionId, index: idx })
    );
  }

  return h(
    "div",
    { className: "user-modal-overlay", onClick: onClose },
    h(
      "div",
      { className: "replay-card", onClick: (e) => e.stopPropagation(), role: "dialog", "aria-label": "Session replay" },
      h(
        "div",
        { className: "user-modal-header" },
        h("h3", null, `Session ${sessionId}`),
        h("button", { type: "button", className: "user-modal-close-icon", onClick: onClose, "aria-label": "Close" }, "✕")
      ),
      error
        ? h("div", { className: "replay-body" }, h("div", { className: "tty-note" }, error))
        : !detail
        ? h("div", { className: "replay-body" }, h("div", { className: "tty-note" }, "Loading session…"))
        : h(
            "div",
            { className: "replay-body" },
            h(
              "dl",
              { className: "replay-facts" },
              facts.map(([k, v]) => h("div", { key: k, className: "replay-fact" }, h("dt", null, k), h("dd", null, v)))
            ),
            h(
              "div",
              { className: "replay-grid" },
              h("section", { className: "replay-player" }, h("h4", null, "Terminal"), playerArea),
              h(
                "section",
                { className: "replay-steps" },
                h("h4", null, `Steps (${detail.events.length}${detail.truncated ? "+" : ""})`),
                h(SessionSteps, { events: detail.events })
              )
            )
          )
    )
  );
}
