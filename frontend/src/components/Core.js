const h = React.createElement;
const { useEffect, useState, useRef, useMemo } = React;
import { SessionReplay } from './SessionReplay.js';
import { NAV_ITEMS, SETTINGS_ITEMS, isSettingsPage, APPEARANCE_THEMES } from '../utils.js';
import { parseCounterValue, geoPointLabel } from '../lib/display.js';
export function Skeleton(props) {
  return h("div", { 
    className: `skeleton ${props.className || ""}`, 
    style: { width: "100%", height: "20px", ...props.style } 
  });
}

export function PageSkeleton() {
  return h(
    "div",
    null,
    h("header", { className: "topbar", style: { marginBottom: "18px" } }, 
      h(Skeleton, { style: { width: "250px", height: "38px", borderRadius: "12px" } })
    ),
    h("section", { className: "metric-grid" },
      Array.from({ length: 4 }).map((_, i) => 
        h("article", { key: i, className: "metric-card" }, 
          h(Skeleton, { style: { width: "40%", height: "14px", marginBottom: "12px" } }),
          h(Skeleton, { style: { width: "70%", height: "28px", marginBottom: "12px" } }),
          h(Skeleton, { style: { width: "100%", height: "12px" } })
        )
      )
    ),
    h("section", { className: "panel", style: { marginTop: "18px" } }, 
      h(Skeleton, { style: { width: "100%", height: "300px", borderRadius: "16px" } })
    )
  );
}

export function NavLink(props) {
  return h(
    "a",
    {
      className: `nav-link${props.active ? " active" : ""}`,
      href: props.href,
      onClick: props.onClick,
    },
    props.label
  );
}

export function AnimatedCounter(props) {
  // Hooks are always called in the same order (rules of hooks); the numeric
  // check only decides what is rendered and whether the effect animates.
  const numeric = props.animate === false ? null : parseCounterValue(props.value);
  const [count, setCount] = useState(0);
  const countRef = useRef(0);

  useEffect(() => {
    if (numeric === null) return undefined;
    let animId;
    const start = countRef.current;
    const end = numeric;
    if (start === end) {
      setCount(end);
      return undefined;
    }
    
    const duration = 1000;
    let startTimestamp = null;
    
    const step = (timestamp) => {
      if (!startTimestamp) startTimestamp = timestamp;
      const progress = Math.min((timestamp - startTimestamp) / duration, 1);
      const easeProgress = 1 - Math.pow(1 - progress, 4);
      const current = Math.floor(start + easeProgress * (end - start));
      countRef.current = current;
      setCount(current);
      
      if (progress < 1) {
        animId = window.requestAnimationFrame(step);
      } else {
        countRef.current = end;
        setCount(end);
      }
    };
    
    animId = window.requestAnimationFrame(step);
    return () => {
      if (animId) window.cancelAnimationFrame(animId);
    };
  }, [numeric]);

  if (numeric === null) {
    const raw = props.value;
    const shown = raw === null || raw === undefined || raw === "" ? "-" : (typeof raw === "object" ? JSON.stringify(raw) : String(raw));
    return h("strong", { title: shown }, shown);
  }
  return h("strong", null, count.toString());
}

export function MetricCard(props) {
  return h(
    "article",
    { className: "metric-card" },
    h("span", null, props.label),
    h(AnimatedCounter, { value: props.value, animate: props.animate }),
    h("small", null, props.note)
  );
}

export function AppLayout(props) {
  const [settingsOpen, setSettingsOpen] = useState(isSettingsPage(props.page));
  const [mobileMenuOpen, setMobileMenuOpen] = useState(false);

  useEffect(() => {
    if (isSettingsPage(props.page)) {
      setSettingsOpen(true);
    }
  }, [props.page]);

  return h(
    "div",
    { className: "app-frame" },
    h(
      "header",
      { className: "mobile-header" },
      h(
        "button",
        {
          type: "button",
          className: "hamburger-btn",
          onClick: () => setMobileMenuOpen(!mobileMenuOpen),
          "aria-label": "Toggle Menu",
        },
        h("span", { className: `hamburger-icon${mobileMenuOpen ? " open" : ""}` })
      ),
      h(
        "a",
        {
          className: "mobile-brand",
          href: "/dashboard",
          onClick: (e) => {
            setMobileMenuOpen(false);
        props.navigateClick("/dashboard")(e);
      },
    },
    h(
      "span",
      { className: "brand-mark" },
      h(
        "svg",
        {
          viewBox: "0 0 100 100",
          fill: "none",
          stroke: "currentColor",
          strokeWidth: "8px",
          style: { width: "18px", height: "18px", display: "block" }
        },
        h("polygon", { points: "50,14 65.6,23 65.6,41 50,50 34.4,41 34.4,23" }),
        h("polygon", { points: "34.4,41 50,50 50,68 34.4,77 18.8,68 18.8,50" }),
        h("polygon", { points: "65.6,41 81.2,50 81.2,68 65.6,77 50,68 50,50" })
      )
    ),
    h("span", { className: "brand-text" }, "Honeypot Director")
      )
    ),
    mobileMenuOpen
      ? h("div", {
          className: "sidebar-backdrop",
          onClick: () => setMobileMenuOpen(false),
        })
      : null,
    h(
      "aside",
      { className: `sidebar${mobileMenuOpen ? " mobile-open" : ""}` },
      h(
        "a",
        {
          className: "brand",
          href: "/dashboard",
          onClick: (e) => {
            setMobileMenuOpen(false);
        props.navigateClick("/dashboard")(e);
      },
      "aria-label": "Honeypot Director dashboard",
    },
    h(
      "span",
      { className: "brand-mark" },
      h(
        "svg",
        {
          viewBox: "0 0 100 100",
          fill: "none",
          stroke: "currentColor",
          strokeWidth: "8px",
          style: { width: "18px", height: "18px", display: "block" }
        },
        h("polygon", { points: "50,14 65.6,23 65.6,41 50,50 34.4,41 34.4,23" }),
        h("polygon", { points: "34.4,41 50,50 50,68 34.4,77 18.8,68 18.8,50" }),
        h("polygon", { points: "65.6,41 81.2,50 81.2,68 65.6,77 50,68 50,50" })
      )
    ),
    h("span", { className: "brand-text" }, "Honeypot Director")
      ),
      h(
        "nav",
        { className: "nav-stack", "aria-label": "Primary navigation" },
        NAV_ITEMS.map((item) =>
          h(NavLink, {
            key: item.key,
            href: item.path,
            label: item.label,
            active: props.page === item.key,
            onClick: (e) => {
              setMobileMenuOpen(false);
              props.navigateClick(item.path)(e);
            },
          })
        ),
        h(
          "div",
          { className: "nav-group" },
          h(
            "button",
            {
              type: "button",
              className: `nav-link nav-category-button${isSettingsPage(props.page) ? " active" : ""}`,
              onClick: () => setSettingsOpen(!settingsOpen),
              "aria-expanded": settingsOpen ? "true" : "false",
            },
            h("span", null, "Settings"),
            h("span", { className: "nav-caret", "aria-hidden": "true" })
          ),
          settingsOpen
            ? h(
                "div",
                { className: "nav-submenu" },
                SETTINGS_ITEMS.map((item) =>
                  h(NavLink, {
                    key: item.key,
                    href: item.path,
                    label: item.label,
                    active: props.page === item.key,
                    onClick: (e) => {
                      setMobileMenuOpen(false);
                      props.navigateClick(item.path)(e);
                    },
                  })
                )
              )
            : null
        )
      )
    ),
    h(
      "main",
      { className: "main-content" },
      props.children,
      h("div", { id: "toast", className: "toast", hidden: true })
    ),
    h(NotificationBellPortal, { page: props.page })
  );
}

export function NotificationBellPortal(props) {
  const [portalTarget, setPortalTarget] = useState(null);

  useEffect(() => {
    const updateTarget = () => {
      const target = document.querySelector(".topbar-icons-slot");
      setPortalTarget(target);
    };

    updateTarget();
    const animId = window.requestAnimationFrame(updateTarget);

    const observer = new MutationObserver(() => {
      updateTarget();
    });
    observer.observe(document.body, { childList: true, subtree: true });

    return () => {
      window.cancelAnimationFrame(animId);
      observer.disconnect();
    };
  }, [props.page]);

  if (!portalTarget) return null;

  return ReactDOM.createPortal(h(NotificationBell, null), portalTarget);
}

export function NotificationBell() {
  const [alerts, setAlerts] = useState(() => {
    try {
      const saved = localStorage.getItem("honeypot_alerts");
      return saved ? JSON.parse(saved) : [];
    } catch (e) {
      return [];
    }
  });
  const [unreadCount, setUnreadCount] = useState(() => {
    try {
      const saved = localStorage.getItem("honeypot_unread_count");
      return saved ? parseInt(saved, 10) : 0;
    } catch (e) {
      return 0;
    }
  });
  const [open, setOpen] = useState(false);
  const [themeOpen, setThemeOpen] = useState(false);
  const [scheme, setScheme] = useState(() => window.currentScheme());
  const [theme, setTheme] = useState(() => window.currentTheme());

  function toggleScheme() {
    const nextScheme = scheme === "dark" ? "light" : "dark";
    window.applyScheme(nextScheme);
    setScheme(nextScheme);
  }

  function selectTheme(nextTheme) {
    window.applyTheme(nextTheme);
    setTheme(nextTheme);
    setThemeOpen(false);
  }

  useEffect(() => {
    try {
      localStorage.setItem("honeypot_alerts", JSON.stringify(alerts));
    } catch (e) {}
  }, [alerts]);

  useEffect(() => {
    try {
      localStorage.setItem("honeypot_unread_count", String(unreadCount));
    } catch (e) {}
  }, [unreadCount]);

  useEffect(() => {
    const es = new EventSource("/api/alerts/stream");
    es.onmessage = (e) => {
      try {
        const data = JSON.parse(e.data);
        if (data.type === "ping") return;
        if (data.alerts && data.alerts.length > 0) {
          setAlerts(prev => {
            const newAlerts = [...data.alerts, ...prev].slice(0, 50); // keep last 50
            return newAlerts;
          });
          setUnreadCount(prev => prev + data.alerts.length);
          
          const latest = data.alerts[0];
          window.showToast(`🚨 ${latest.summary}`, "error");
        }
      } catch (err) {
        console.error("SSE parse error", err);
      }
    };
    return () => es.close();
  }, []);

  return h("div", { className: "top-controls-group", style: { display: "flex", alignItems: "center", gap: "6px", position: "relative", zIndex: 999, flexShrink: 0 } },
    /* 1. Dark/Light Mode Toggle Button (Line SVG Icon) */
    h("button", { 
      type: "button",
      className: "bell-btn mode-toggle-btn", 
      title: scheme === "dark" ? "Switch to Light Mode" : "Switch to Dark Mode",
      onClick: toggleScheme,
      style: { background: "transparent", border: "none", width: "38px", height: "38px", cursor: "pointer", display: "flex", alignItems: "center", justifyContent: "center", flexShrink: 0, color: "var(--accent, #0075ff)", padding: 0 }
    },
      scheme === "dark" 
        ? h("svg", {
            width: "20",
            height: "20",
            viewBox: "0 0 24 24",
            fill: "none",
            stroke: "currentColor",
            strokeWidth: "2.2",
            strokeLinecap: "round",
            strokeLinejoin: "round",
            style: { display: "block" }
          },
            h("circle", { cx: "12", cy: "12", r: "5" }),
            h("line", { x1: "12", y1: "1", x2: "12", y2: "3" }),
            h("line", { x1: "12", y1: "21", x2: "12", y2: "23" }),
            h("line", { x1: "4.22", y1: "4.22", x2: "5.64", y2: "5.64" }),
            h("line", { x1: "18.36", y1: "18.36", x2: "19.78", y2: "19.78" }),
            h("line", { x1: "1", y1: "12", x2: "3", y2: "12" }),
            h("line", { x1: "21", y1: "12", x2: "23", y2: "12" }),
            h("line", { x1: "4.22", y1: "19.78", x2: "5.64", y2: "18.36" }),
            h("line", { x1: "18.36", y1: "5.64", x2: "19.78", y2: "4.22" })
          )
        : h("svg", {
            width: "20",
            height: "20",
            viewBox: "0 0 24 24",
            fill: "none",
            stroke: "currentColor",
            strokeWidth: "2.2",
            strokeLinecap: "round",
            strokeLinejoin: "round",
            style: { display: "block" }
          },
            h("path", { d: "M21 12.79A9 9 0 1 1 11.21 3 7 7 0 0 0 21 12.79z" })
          )
    ),

    /* 2. Color Theme Picker Button (Line SVG Palette Icon) */
    h("div", { style: { position: "relative" } },
      h("button", { 
        type: "button",
        className: "bell-btn color-theme-btn", 
        title: "Change Color Accent",
        onClick: () => { setThemeOpen(!themeOpen); setOpen(false); },
        style: { background: "transparent", border: "none", width: "38px", height: "38px", cursor: "pointer", display: "flex", alignItems: "center", justifyContent: "center", flexShrink: 0, color: "var(--accent, #0075ff)", padding: 0 }
      },
        h("svg", {
          width: "20",
          height: "20",
          viewBox: "0 0 24 24",
          fill: "none",
          stroke: "currentColor",
          strokeWidth: "2.2",
          strokeLinecap: "round",
          strokeLinejoin: "round",
          style: { display: "block" }
        },
          h("circle", { cx: "13.5", cy: "6.5", r: ".5", fill: "currentColor" }),
          h("circle", { cx: "17.5", cy: "10.5", r: ".5", fill: "currentColor" }),
          h("circle", { cx: "8.5", cy: "7.5", r: ".5", fill: "currentColor" }),
          h("circle", { cx: "6.5", cy: "12.5", r: ".5", fill: "currentColor" }),
          h("path", { d: "M12 2C6.5 2 2 6.5 2 12s4.5 10 10 10c.92 0 1.7-.72 1.7-1.65 0-.43-.17-.83-.44-1.13-.27-.3-.44-.7-.44-1.13 0-.93.77-1.69 1.7-1.69h1.98C19.42 16.4 22 13.8 22 10.5 22 5.8 17.5 2 12 2z" })
        )
      ),
      themeOpen ? h("div", { 
        className: "dropdown-menu theme-picker-menu", 
        style: { position: "absolute", top: "48px", right: "0", width: "190px", background: "var(--surface-strong, #131c44)", border: "1px solid var(--border)", borderRadius: "10px", padding: "6px 0", boxShadow: "var(--shadow)", zIndex: 1000 } 
      },
        h("div", { style: { padding: "8px 14px", borderBottom: "1px solid var(--border)", fontWeight: "700", fontSize: "11px", color: "var(--muted)", textTransform: "uppercase", letterSpacing: "0.5px" } }, "Color Palette"),
        APPEARANCE_THEMES.map((t) => {
          const isSel = t.key === theme;
          return h("button", {
            key: t.key,
            type: "button",
            onClick: () => selectTheme(t.key),
            style: { 
              display: "flex", 
              alignItems: "center", 
              justifyContent: "space-between", 
              width: "100%", 
              padding: "9px 14px", 
              background: isSel ? "var(--accent-soft)" : "transparent", 
              border: "none", 
              color: isSel ? "var(--accent)" : "var(--text)", 
              cursor: "pointer", 
              fontSize: "13px", 
              fontWeight: isSel ? "700" : "500",
              textAlign: "left" 
            }
          },
            h("span", null, t.label),
            isSel ? h("span", { style: { fontSize: "12px", color: "var(--accent)" } }, "✓") : null
          );
        })
      ) : null
    ),

    /* 3. Notification Bell Button */
    h("div", { style: { position: "relative" } },
      h("button", { 
        className: "bell-btn", 
        onClick: () => { setOpen(!open); setThemeOpen(false); },
        style: { background: "var(--surface-strong, rgba(255, 255, 255, 0.05))", border: "1px solid var(--border)", borderRadius: "8px", width: "36px", height: "36px", cursor: "pointer", position: "relative", display: "flex", alignItems: "center", justifyContent: "center", flexShrink: 0, color: "var(--accent, #0075ff)", padding: 0 }
      },
        h("svg", {
          width: "20",
          height: "20",
          viewBox: "0 0 24 24",
          fill: "none",
          stroke: "currentColor",
          strokeWidth: "2.2",
          strokeLinecap: "round",
          strokeLinejoin: "round",
          style: { display: "block" }
        },
          h("path", { d: "M18 8A6 6 0 0 0 6 8c0 7-3 9-3 9h18s-3-2-3-9" }),
          h("path", { d: "M13.73 21a2 2 0 0 1-3.46 0" })
        ),
        unreadCount > 0 ? h("span", { 
          className: "badge", 
          style: { position: "absolute", top: "-2px", right: "-2px", background: "var(--danger)", color: "#ffffff", borderRadius: "10px", padding: "1px 5px", fontSize: "10px", fontWeight: "bold", border: "2px solid var(--surface-strong)" } 
        }, unreadCount > 99 ? "99+" : unreadCount) : null
      ),
      open ? h("div", { 
        className: "dropdown-menu", 
        style: { position: "absolute", top: "44px", right: "0", width: "340px", background: "var(--surface-strong, #131c44)", border: "1px solid var(--border)", borderRadius: "10px", padding: "0", boxShadow: "var(--shadow)", maxHeight: "420px", overflowY: "auto", overflowX: "hidden" } 
      },
        h("div", { 
          style: { 
            padding: "10px 16px", 
            borderBottom: "1px solid var(--border)", 
            background: "var(--glass-header-bg)", 
            display: "flex", 
            justifyContent: "space-between", 
            alignItems: "center" 
          } 
        },
          h("div", { style: { fontWeight: "700", fontSize: "14px", color: "var(--text)" } }, "Notifications"),
          alerts.length > 0 ? h("button", {
            type: "button",
            className: "button secondary small",
            style: { fontSize: "11px", padding: "3px 8px", height: "24px", minHeight: "24px", cursor: "pointer", color: "#21d4fd", borderColor: "rgba(33, 212, 253, 0.4)" },
            onClick: () => {
              setUnreadCount(0);
              try {
                localStorage.setItem("honeypot_unread_count", "0");
              } catch (e) {}
            }
          }, "Mark all as read") : null
        ),
        alerts.length === 0 ? h("p", { style: { textAlign: "center", color: "var(--muted)", margin: "20px 0", fontSize: "13px" } }, "No recent alerts.") : null,
        alerts.map((a, i) => h("div", { key: i, style: { padding: "12px 16px", borderBottom: "1px solid var(--border)", fontSize: "13px", position: "relative", background: a.type === "aggregated" ? "var(--danger-soft, rgba(227, 26, 26, 0.16))" : "transparent" } },
          h("div", { style: { display: "flex", justifyContent: "space-between", alignItems: "flex-start", marginBottom: "4px" } },
            h("strong", { style: { color: "var(--danger)" } }, a.type === "aggregated" ? "Aggregated Alert" : "Critical Alert"),
            h("button", {
              type: "button",
              title: "Dismiss notification",
              style: { background: "none", border: "none", color: "var(--muted)", cursor: "pointer", fontSize: "13px", padding: "0 4px", lineHeight: "1" },
              onClick: () => {
                setAlerts(prev => prev.filter((_, idx) => idx !== i));
              }
            }, "✕")
          ),
          h("div", { style: { color: "var(--muted-strong)", lineHeight: "1.4" } }, a.summary),
          h("div", { style: { color: "var(--muted)", marginTop: "6px", fontSize: "11px", display: "flex", justifyContent: "space-between" } }, 
            h("span", null, `IP: ${a.src_ip || "Unknown"}`),
            a.service ? h("span", { style: { background: "var(--tag-neutral-bg)", padding: "2px 6px", borderRadius: "4px" } }, a.service) : null
          )
        ))
      ) : null
    )
  );
}

export function EventDrawer(props) {
  const [replayId, setReplayId] = React.useState(null);
  const sessionId = props.event && typeof props.event.session_id === "string" ? props.event.session_id : "";
  React.useEffect(() => setReplayId(null), [props.event]);
  if (!props.event) return null;
  return h(
    React.Fragment,
    null,
    h(
      "div",
      { className: "drawer-overlay", onClick: props.onClose },
      h(
        "div",
        { className: "drawer", onClick: (e) => e.stopPropagation() },
        h(
          "div",
          { className: "drawer-header" },
          h("h3", null, "Event Details"),
          h(
            "div",
            { style: { display: "flex", gap: "8px" } },
            sessionId
              ? h("button", { className: "button small", onClick: () => setReplayId(sessionId) }, "Replay session")
              : null,
            h("button", { className: "button secondary small", onClick: props.onClose }, "Close")
          )
        ),
        h(
          "div",
          { className: "drawer-body" },
          h("pre", { className: "json-viewer" }, JSON.stringify(props.event, null, 2))
        )
      )
    ),
    replayId ? h(SessionReplay, { sessionId: replayId, onClose: () => setReplayId(null) }) : null
  );
}

export function GeoWorldMap(props) {
  const containerRef = React.useRef(null);
  const globeRef = React.useRef(null);
  const prevMarkersRef = React.useRef("");
  const markers = props.markers || [];

  // Initialize the globe and window resize listener
  React.useEffect(() => {
    if (!containerRef.current) return;
    if (!globeRef.current && window.Globe) {
      const parent = containerRef.current.parentElement;
      const parentW = parent && parent.clientWidth > 0 ? parent.clientWidth : 700;
      const initialWidth = Math.min(800, parentW);
      const initialHeight = Math.min(400, Math.max(250, initialWidth * 0.5));

      try {
        const instance = window.Globe()(containerRef.current)
          .globeImageUrl('/vendor/earth-blue-marble.jpg')
          .bumpImageUrl('/vendor/earth-topology.png')
          .backgroundColor('rgba(0,0,0,0)')
          .width(initialWidth)
          .height(initialHeight)
          .pointOfView({ altitude: 2.0 });

        if (instance.controls) {
          instance.controls().autoRotate = true;
          instance.controls().autoRotateSpeed = 1.0;
          instance.controls().enableZoom = false;
        }

        globeRef.current = instance;
      } catch (err) {
        console.error("3D Globe initialization error:", err);
      }
    }

    const handleResize = () => {
      if (containerRef.current && globeRef.current) {
        const parent = containerRef.current.parentElement;
        const parentW = parent && parent.clientWidth > 0 ? parent.clientWidth : 700;
        const w = Math.min(800, parentW);
        const h = Math.min(400, Math.max(250, w * 0.5));
        globeRef.current.width(w).height(h);
      }
    };

    let resizeObserver = null;
    if (typeof ResizeObserver !== "undefined" && containerRef.current.parentElement) {
      resizeObserver = new ResizeObserver(() => handleResize());
      resizeObserver.observe(containerRef.current.parentElement);
    }

    window.addEventListener('resize', handleResize);
    const timer = setTimeout(handleResize, 100);

    return () => {
      if (resizeObserver) resizeObserver.disconnect();
      window.removeEventListener('resize', handleResize);
      clearTimeout(timer);
    };
  }, []);

  // Update marker points ONLY when data actually changes (prevents WebGL context loss & flicker)
  React.useEffect(() => {
    const globe = globeRef.current;
    if (!globe) return;

    const markersJson = JSON.stringify(markers);
    if (prevMarkersRef.current === markersJson) {
      return;
    }
    prevMarkersRef.current = markersJson;

    const points = markers.map(m => ({
      lat: Number(m.lat) || 0,
      lng: Number(m.lon) || 0,
      size: Math.max(0.1, Math.min(1.0, (Number(m.count) || 1) / 10)),
      color: '#e31a1a',
      // Raw (unescaped) values; escaping happens in pointLabel below.
      city: m.city,
      country: m.country,
      count: m.count,
      ip: m.ip,
    }));

    try {
      globe.pointsData(points)
        .pointAltitude(d => d.size * 0.1)
        .pointColor('color')
        .pointRadius(d => d.size * 2)
        // globe.gl inserts string labels via innerHTML: every dynamic value
        // (GeoIP city/country from an external service, IP, count) must be escaped.
        .pointLabel(d => geoPointLabel(d));
    } catch (err) {
      console.warn("Globe points update error:", err);
    }
  }, [markers]);

  return h("div", { className: "geo-map-container", style: { display: 'flex', justifyContent: 'center', minHeight: '400px', position: 'relative', width: '100%', overflow: 'hidden' } },
    h("div", { ref: containerRef, style: { width: '100%', overflow: 'hidden', display: 'flex', justifyContent: 'center' } }),
    markers.length === 0 ? h("div", { className: "geo-empty", style: { position: 'absolute', top: '50%', left: '50%', transform: 'translate(-50%, -50%)', pointerEvents: 'none' } }, "No external attacker IPs detected yet.") : null
  );
}

function abuseScoreLevel(score) {
  if (typeof score !== "number") return "low";
  if (score >= 80) return "critical";
  if (score >= 50) return "high";
  if (score >= 25) return "medium";
  return "low";
}

export function ThreatIntelPanel(props) {
  const data = props.data;
  if (!data) {
    return h(
      "section",
      { className: "panel ti-panel", id: "ti-panel" },
      h(
        "div",
        { className: "section-heading" },
        h("div", null,
          h("h2", null, "Threat Intelligence"),
          h("p", null, "Enrichment data for top attacker IPs (last 24h).")
        ),
        h("span", { className: "status-counter" }, "Loading...")
      ),
      h("div", { className: "ti-empty" },
        h("div", { className: "ti-empty-icon" }, "\uD83D\uDD0D"),
        "Loading threat intelligence data..."
      )
    );
  }

  const attackers = data.attackers || [];
  const summary = data.summary || {};

  if (attackers.length === 0) {
    return h(
      "section",
      { className: "panel ti-panel", id: "ti-panel" },
      h(
        "div",
        { className: "section-heading" },
        h("div", null,
          h("h2", null, "Threat Intelligence"),
          h("p", null, "Enrichment data for top attacker IPs (last 24h).")
        )
      ),
      h("div", { className: "ti-empty" },
        h("div", { className: "ti-empty-icon" }, "\uD83D\uDEE1\uFE0F"),
        "No external attacker IPs detected in the last 24 hours."
      )
    );
  }

  return h(
    "section",
    { className: "panel ti-panel", id: "ti-panel" },
    h(
      "div",
      { className: "section-heading" },
      h("div", null,
        h("h2", null, "Threat Intelligence"),
        h("p", null, "Enrichment data for top attacker IPs (last 24h).")
      ),
      h("span", { className: "status-counter" }, `${attackers.length} IPs enriched`)
    ),
    // Summary pills
    h(
      "div",
      { className: "ti-summary-pills" },
      h(
        "div",
        { className: "ti-pill" },
        h("div", { className: "ti-pill-icon tor" }, "\uD83E\uDDC5"),
        h(
          "div",
          { className: "ti-pill-info" },
          h("span", { className: "ti-pill-label" }, "Tor Exit Nodes"),
          h("span", { className: "ti-pill-value" }, String(summary.tor_count || 0))
        )
      ),
      h(
        "div",
        { className: "ti-pill" },
        h("div", { className: "ti-pill-icon cloud" }, "\u2601\uFE0F"),
        h(
          "div",
          { className: "ti-pill-info" },
          h("span", { className: "ti-pill-label" }, "Cloud Providers"),
          h("span", { className: "ti-pill-value" }, String(summary.cloud_count || 0))
        )
      ),
      h(
        "div",
        { className: "ti-pill" },
        h("div", { className: "ti-pill-icon abuse" }, "\u26A0\uFE0F"),
        h(
          "div",
          { className: "ti-pill-info" },
          h("span", { className: "ti-pill-label" }, "Avg Abuse Score"),
          h("span", { className: "ti-pill-value" },
            typeof summary.avg_abuse_score === "number"
              ? String(summary.avg_abuse_score)
              : "N/A"
          )
        )
      )
    ),
    // Top 10 attacker table
    h(
      "div",
      { className: "table-shell ti-table-wrap" },
      h(
        "table",
        { className: "ti-table" },
        h(
          "thead",
          null,
          h(
            "tr",
            null,
            h("th", null, "IP"),
            h("th", null, "Location"),
            h("th", null, "rDNS"),
            h("th", null, "ASN"),
            h("th", null, "Tor"),
            h("th", null, "Cloud"),
            h("th", null, "Abuse Score"),
            h("th", null, "GreyNoise"),
            h("th", null, "Events")
          )
        ),
        h(
          "tbody",
          null,
          attackers.map(function (attacker, idx) {
            var rawAbuse = attacker.abuse_score;
            // null/missing = AbuseIPDB not consulted or failed: show N/A, never guess.
            var abuseScore = typeof rawAbuse === "number" ? rawAbuse : NaN;
            var isNumericAbuse = !isNaN(abuseScore);
            var locParts = [attacker.city, attacker.country].filter(function(c) {
              return c && c !== "Unknown" && c !== "unknown";
            });
            var location = locParts.length > 0 ? locParts.join(", ") : (attacker.country || attacker.country_code || "Unknown");
            var rawGn = String(attacker.greynoise_class || "unknown").toLowerCase();
            var gnClass = (rawGn === "n/a" || rawGn === "") ? "unknown" : rawGn;

            return h(
              "tr",
              { key: attacker.ip || idx },
              h("td", { className: "ti-ip-cell" }, attacker.ip),
              h("td", null, location),
              h("td", { className: "ti-rdns-cell", title: attacker.rdns || "" },
                attacker.rdns && attacker.rdns !== attacker.ip ? attacker.rdns : "\u2014"
              ),
              h("td", { className: "ti-asn-cell" },
                attacker.asn
                  ? [attacker.asn, attacker.org ? h("span", { key: "org", style: { color: "var(--muted)", marginLeft: "6px" } }, attacker.org) : null]
                  : "\u2014"
              ),
              h("td", null,
                h("span", { className: "tor-indicator" + (attacker.is_tor ? " active" : "") },
                  "\uD83E\uDDC5",
                  attacker.is_tor ? h("span", { className: "tor-label" }, "Yes") : null
                )
              ),
              h("td", null,
                h("span", { className: "cloud-cell" + (attacker.cloud_provider ? "" : " none") },
                  attacker.cloud_provider || "\u2014"
                )
              ),
              h("td", null,
                isNumericAbuse
                  ? h(
                      "div",
                      { className: "abuse-bar-wrap" },
                      h(
                        "div",
                        { className: "abuse-bar" },
                        h("div", {
                          className: "abuse-bar-fill",
                          "data-level": abuseScoreLevel(abuseScore),
                          style: { width: Math.min(100, abuseScore) + "%" },
                        })
                      ),
                      h("span", { className: "abuse-score-text" }, String(abuseScore))
                    )
                  : h("span", { className: "abuse-score-na" }, "N/A")
              ),
              h("td", null,
                h("span", { className: "greynoise-badge", "data-class": gnClass }, gnClass)
              ),
              h("td", null,
                h("span", { className: "event-count-badge" }, String(attacker.event_count || 0))
              )
            );
          })
        )
      )
    )
  );
}
