const h = React.createElement;

import { MetricCard } from './Core.js';
import { SessionReplay } from './SessionReplay.js';
import { tagEvent, summarizeTechniques } from '../lib/mitre.js';
import { formatClock } from '../lib/terminal.js';
import { attackerIPFromPath, strongestReason } from '../lib/display.js';

const WINDOWS = [
  { hours: 24, label: "Last 24 hours" },
  { hours: 24 * 7, label: "Last 7 days" },
  { hours: 24 * 30, label: "Last 30 days" },
  { hours: 24 * 365, label: "Last year" },
];

const CLASSES = [
  { key: "real", label: "Real attackers (people)" },
  { key: "all", label: "Everything" },
  { key: "human", label: "Human" },
  { key: "likely_human", label: "Likely human" },
  { key: "unknown", label: "Undecided" },
  { key: "bot", label: "Bots" },
  { key: "scanner", label: "Scanners" },
];

const CLASS_LABELS = {
  human: "Human",
  likely_human: "Likely human",
  unknown: "Undecided",
  bot: "Bot",
  scanner: "Scanner",
};

function ClassChip(props) {
  const cls = props.cls || "unknown";
  return h("span", {
    className: "table-chip class-chip class-" + cls,
    title: (props.reasons || []).join("\n"),
  }, CLASS_LABELS[cls] || cls);
}

const SORTS = [
  { key: "last_seen", label: "Most recent" },
  { key: "commands", label: "Most commands" },
  { key: "logins", label: "Most logins" },
  { key: "sessions", label: "Most sessions" },
  { key: "events", label: "Most events" },
];

function go(path) {
  window.history.pushState({}, "", path);
  window.dispatchEvent(new PopStateEvent("popstate"));
  window.scrollTo({ top: 0 });
}

function fmt(ts) {
  return window.text(window.formatTimestamp(ts));
}

function Topbar(props) {
  return h(
    "header",
    { className: "topbar" },
    h("div", null, h("h1", null, props.title), h("p", { className: "page-subtitle" }, props.subtitle)),
    h(
      "div",
      { className: "topbar-actions" },
      props.actions,
      h("span", { className: "topbar-icons-slot" }),
      h("div", { className: "user-pill" }, h("span", null, "Signed in as"), h("strong", null, props.session.username || "-")),
      h("button", { type: "button", className: "button", onClick: props.onLogout }, "Log out")
    )
  );
}

function TechniqueChips(props) {
  const list = props.techniques || [];
  if (!list.length) return null;
  return h(
    "span",
    { className: "attck-chips" },
    list.map((t) =>
      h("a", {
        key: t.id,
        className: "attck-chip",
        href: `https://attack.mitre.org/techniques/${t.id.replace(".", "/")}/`,
        target: "_blank",
        rel: "noopener noreferrer",
        title: `${t.id} ${t.name} (${t.tactic})`,
        onClick: (e) => e.stopPropagation(),
      }, t.id)
    )
  );
}

function AttackerList(props) {
  const [hours, setHours] = React.useState(24 * 7);
  const [sort, setSort] = React.useState("last_seen");
  const [cls, setCls] = React.useState("real");
  const [classes, setClasses] = React.useState({});
  const [filter, setFilter] = React.useState("");
  const [data, setData] = React.useState(null);
  const [error, setError] = React.useState("");

  const load = React.useCallback(async () => {
    try {
      const d = await window.requestJson(`/api/attackers?hours=${hours}&sort=${sort}&limit=500&class=${cls}`);
      setData(d.attackers || []);
      setClasses(d.classes || {});
      setError("");
    } catch (e) {
      setError(e.message || String(e));
    }
  }, [hours, sort, cls]);

  React.useEffect(() => { load(); }, [load]);

  const rows = (data || []).filter((a) => !filter || a.ip.includes(filter.trim()));
  const count = (k) => classes[k] || 0;

  return h(
    React.Fragment,
    null,
    h(Topbar, {
      ...props,
      title: "Attackers",
      subtitle: "Every source that touched a decoy, with its sessions and what it did.",
      actions: h("button", { type: "button", className: "button secondary", onClick: load }, "Refresh"),
    }),
    h(
      "section",
      { className: "metric-grid compact-metrics", "aria-label": "Attacker metrics" },
      h(MetricCard, { label: "Real Attackers", value: String(count("human") + count("likely_human")), note: `${count("human")} certain, ${count("likely_human")} likely.` }),
      h(MetricCard, { label: "Undecided", value: String(count("unknown")), note: "Too little activity to tell." }),
      h(MetricCard, { label: "Bots", value: String(count("bot")), note: "Sprayers, scripts, worms." }),
      h(MetricCard, { label: "Scanners", value: String(count("scanner")), note: "Probed without logging in." })
    ),
    h(
      "section",
      { className: "toolbar-panel static-panel" },
      h(
        "div",
        { className: "filter-grid" },
        h("label", { className: "field-block" }, h("span", null, "Window"),
          h("select", { value: String(hours), onChange: (e) => setHours(Number(e.target.value)) },
            WINDOWS.map((w) => h("option", { key: w.hours, value: String(w.hours) }, w.label)))),
        h("label", { className: "field-block" }, h("span", null, "Show"),
          h("select", { value: cls, onChange: (e) => setCls(e.target.value) },
            CLASSES.map((c) => h("option", { key: c.key, value: c.key }, c.label)))),
        h("label", { className: "field-block" }, h("span", null, "Sort"),
          h("select", { value: sort, onChange: (e) => setSort(e.target.value) },
            SORTS.map((s) => h("option", { key: s.key, value: s.key }, s.label)))),
        h("label", { className: "field-block search-block" }, h("span", null, "IP"),
          h("input", { type: "search", value: filter, placeholder: "Filter by IP…", onChange: (e) => setFilter(e.target.value) }))
      )
    ),
    h(
      "section",
      { className: "panel static-panel" },
      error ? h("div", { className: "tty-note" }, error) : null,
      h(
        "div",
        { className: "table-shell" },
        h(
          "table",
          null,
          h("thead", null, h("tr", null,
            ["IP", "Class", "First seen", "Last seen", "Services", "Sessions", "Login attempts", "Logins", "Commands", "Payloads"].map((c) => h("th", { key: c }, c)))),
          h(
            "tbody",
            null,
            data === null
              ? h("tr", null, h("td", { colSpan: 10, className: "empty-row" }, "Loading…"))
              : rows.length === 0
              ? h("tr", null, h("td", { colSpan: 10, className: "empty-row" }, cls === "real" ? "No real attackers in this window. Bots and scanners are hidden; choose Everything to see them." : "No attackers in this window."))
              : rows.map((a) =>
                  h(
                    "tr",
                    { key: a.ip, className: "clickable-row" + (a.commands > 0 ? " attacker-interactive" : ""), onClick: () => go(`/attackers/${encodeURIComponent(a.ip)}`) },
                    h("td", null, h("strong", { className: "mono" }, a.ip)),
                    h("td", null, h(ClassChip, { cls: a.class, reasons: a.class_reasons })),
                    h("td", null, fmt(a.first_seen)),
                    h("td", null, fmt(a.last_seen)),
                    h("td", null, a.services.map((s) => h("span", { key: s, className: "table-chip" }, s))),
                    h("td", null, String(a.sessions)),
                    h("td", null, String(a.login_attempts)),
                    h("td", null, String(a.logins)),
                    h("td", null, a.commands > 0 ? h("strong", null, String(a.commands)) : "0"),
                    h("td", null, String(a.payloads))
                  )
                )
          )
        )
      )
    )
  );
}

function ThreatIntelFacts(props) {
  const ti = props.ti;
  if (!ti) return h("div", { className: "tty-note" }, "No threat intelligence cached for this IP yet.");
  const facts = [
    ["Country", [ti.city, ti.country].filter(Boolean).join(", ") || "-"],
    ["ASN / Org", [ti.asn, ti.org].filter(Boolean).join(" ") || "-"],
    ["Reverse DNS", ti.rdns || "-"],
    ["Cloud", ti.cloud_provider || "-"],
    ["Tor exit", ti.is_tor ? "yes" : "no"],
    ["AbuseIPDB", ti.abuse_score == null ? "N/A" : `${ti.abuse_score}/100`],
    ["GreyNoise", ti.greynoise_class || "unknown"],
  ];
  return h("dl", { className: "replay-facts" },
    facts.map(([k, v]) => h("div", { key: k, className: "replay-fact" }, h("dt", null, k), h("dd", null, v))));
}

function stepLabel(evt) {
  if (evt.command) return evt.command;
  if (evt.password != null) {
    return `${evt.username != null ? evt.username : ""} / ${evt.password != null ? evt.password : ""}`;
  }
  return evt.summary || "";
}

function AttackerDetail(props) {
  const ip = props.ip;
  const [hours, setHours] = React.useState(24 * 30);
  const [profile, setProfile] = React.useState(null);
  const [timeline, setTimeline] = React.useState([]);
  const [page, setPage] = React.useState(1);
  const [hasMore, setHasMore] = React.useState(false);
  const [onlyActions, setOnlyActions] = React.useState(true);
  const [error, setError] = React.useState("");
  const [replay, setReplay] = React.useState(null);

  React.useEffect(() => {
    let cancelled = false;
    setProfile(null);
    setTimeline([]);
    setPage(1);
    setError("");
    (async () => {
      try {
        const [p, t] = await Promise.all([
          window.requestJson(`/api/attackers/${encodeURIComponent(ip)}?hours=${hours}`),
          window.requestJson(`/api/attackers/${encodeURIComponent(ip)}/timeline?hours=${hours}&limit=1000&page=1`),
        ]);
        if (cancelled) return;
        setProfile(p);
        setTimeline(t.events || []);
        setHasMore(Boolean(t.has_more));
      } catch (e) {
        if (!cancelled) setError(e.message || String(e));
      }
    })();
    return () => { cancelled = true; };
  }, [ip, hours]);

  const loadMore = async () => {
    try {
      const next = page + 1;
      const t = await window.requestJson(`/api/attackers/${encodeURIComponent(ip)}/timeline?hours=${hours}&limit=1000&page=${next}`);
      setTimeline((prev) => prev.concat(t.events || []));
      setHasMore(Boolean(t.has_more));
      setPage(next);
    } catch (e) {
      window.showToast(e.message || String(e), "error");
    }
  };

  const techniques = React.useMemo(() => summarizeTechniques(timeline), [timeline]);
  const shown = React.useMemo(
    () => (onlyActions ? timeline.filter((e) => !["session_end", "connection", "ssh_client_fingerprint", "client_disconnected"].includes(e.event_type)) : timeline),
    [timeline, onlyActions]
  );

  const actions = h(
    React.Fragment,
    null,
    h("button", { type: "button", className: "button secondary", onClick: () => go("/attackers") }, "← All attackers"),
    h("select", { className: "tty-select", "aria-label": "Window", value: String(hours), onChange: (e) => setHours(Number(e.target.value)) },
      WINDOWS.map((w) => h("option", { key: w.hours, value: String(w.hours) }, w.label)))
  );

  if (error) {
    return h(React.Fragment, null,
      h(Topbar, { ...props, title: ip, subtitle: "Attacker profile", actions }),
      h("section", { className: "panel static-panel" }, h("div", { className: "tty-note" }, error)));
  }
  if (!profile) {
    return h(React.Fragment, null,
      h(Topbar, { ...props, title: ip, subtitle: "Attacker profile", actions }),
      h("section", { className: "panel static-panel" }, h("div", { className: "tty-note" }, "Loading…")));
  }

  const a = profile.attacker;
  return h(
    React.Fragment,
    null,
    h(Topbar, {
      ...props,
      title: ip,
      subtitle: `Seen ${fmt(a.first_seen)} → ${fmt(a.last_seen)} on ${a.services.join(", ")}${profile.blocked ? " · blocked" : ""}`,
      actions,
    }),
    h(
      "section",
      { className: "metric-grid compact-metrics", "aria-label": "Attacker summary" },
      h(MetricCard, { label: "Sessions", value: String(a.sessions), note: "TCP connections." }),
      h(MetricCard, { label: "Login Attempts", value: String(a.login_attempts), note: `${a.logins} succeeded.` }),
      h(MetricCard, { label: "Commands", value: String(a.commands), note: "Shell commands and queries." }),
      h(MetricCard, { label: "Payloads", value: String(a.payloads), note: "Files captured." }),
      a.sandboxes > 0
        ? h(MetricCard, { label: "Sandbox Sessions", value: String(a.sandboxes), note: "Real shells in a disposable box." })
        : null
    ),
    h(
      "section",
      { className: "panel static-panel" },
      h("div", { className: "section-heading compact" }, h("div", null, h("h2", null, "Person or bot?"),
        h("p", null, "Why this source was classified the way it was (score above 0 leans human)."))),
      h("div", { className: "class-verdict" },
        h(ClassChip, { cls: a.class, reasons: a.class_reasons }),
        h("span", { className: "class-score" }, `score ${a.class_score}`),
        h("ul", null, (a.class_reasons || []).map((r, i) => h("li", { key: i }, r))))
    ),
    h(
      "section",
      { className: "panel static-panel" },
      h("div", { className: "section-heading compact" }, h("div", null, h("h2", null, "What it did (MITRE ATT&CK)"),
        h("p", null, "Techniques suggested by its actions, in kill-chain order."))),
      techniques.length === 0
        ? h("div", { className: "tty-note" }, "Nothing beyond connecting.")
        : h("div", { className: "attck-summary" },
            techniques.map((t) =>
              h("a", {
                key: t.id,
                className: "attck-card",
                href: `https://attack.mitre.org/techniques/${t.id.replace(".", "/")}/`,
                target: "_blank",
                rel: "noopener noreferrer",
              },
              h("span", { className: "attck-tactic" }, t.tactic),
              h("strong", null, `${t.id} ${t.name}`),
              h("span", { className: "attck-count" }, `×${t.count}`))
            ))
    ),
    h(
      "div",
      { className: "attacker-grid" },
      h(
        "section",
        { className: "panel static-panel" },
        h("div", { className: "section-heading compact" }, h("div", null, h("h2", null, "Threat intelligence"))),
        h(ThreatIntelFacts, { ti: profile.threat_intel })
      ),
      h(
        "section",
        { className: "panel static-panel" },
        h("div", { className: "section-heading compact" }, h("div", null, h("h2", null, "SSH clients"),
          h("p", null, "Client version and HASSH identify the tool even when the IP changes."))),
        profile.fingerprints.length === 0
          ? h("div", { className: "tty-note" }, "No SSH handshake seen.")
          : h("div", { className: "table-shell" }, h("table", null,
              h("thead", null, h("tr", null, h("th", null, "Client"), h("th", null, "HASSH"), h("th", null, "Seen"))),
              h("tbody", null, profile.fingerprints.map((f, i) => h("tr", { key: i },
                h("td", { className: "mono" }, f.client_version), h("td", { className: "mono" }, f.hassh || "-"), h("td", null, `${f.count}×`))))))
      )
    ),
    h(
      "section",
      { className: "panel static-panel" },
      h("div", { className: "section-heading compact" }, h("div", null, h("h2", null, `Credentials (${profile.credentials.length})`),
        h("p", null, "Username/password pairs it tried, in the order first used."))),
      profile.credentials.length === 0
        ? h("div", { className: "tty-note" }, "No credentials tried.")
        : h("div", { className: "table-shell" }, h("table", null,
            h("thead", null, h("tr", null, ["Service", "Username", "Password", "Result", "Tries", "First used"].map((c) => h("th", { key: c }, c)))),
            h("tbody", null, profile.credentials.map((c, i) => h("tr", { key: i },
              h("td", null, c.service),
              h("td", { className: "mono" }, c.username),
              h("td", { className: "mono" }, c.password),
              h("td", null, c.succeeded ? h("span", { className: "table-chip chip-success" }, "accepted") : "rejected"),
              h("td", null, String(c.count)),
              h("td", null, fmt(c.first_seen)))))))
    ),
    h(
      "section",
      { className: "panel static-panel" },
      h("div", { className: "section-heading compact" }, h("div", null, h("h2", null, `Sessions (${profile.sessions.length})`),
        h("p", null, "Click a session to replay it."))),
      profile.sessions.length === 0
        ? h("div", { className: "tty-note" }, "No TCP sessions (UDP-only activity).")
        : h("div", { className: "table-shell" }, h("table", null,
            h("thead", null, h("tr", null, ["Started", "Service", "Duration", "Events", "Commands", "User", "Client"].map((c) => h("th", { key: c }, c)))),
            h("tbody", null, profile.sessions.map((s) => h("tr", {
              key: s.session_id,
              className: "clickable-row" + (s.commands > 0 ? " attacker-interactive" : ""),
              onClick: () => setReplay(s.session_id),
            },
              h("td", null, fmt(s.start)),
              h("td", null, s.service),
              h("td", null, s.duration_ms != null ? formatClock(s.duration_ms / 1000) : (s.closed ? "-" : "open")),
              h("td", null, String(s.events)),
              h("td", null, s.commands > 0 ? h("strong", null, String(s.commands)) : "0"),
              h("td", { className: "mono" }, s.logged_in ? (s.username || "?") : "-"),
              h("td", { className: "mono" }, s.client_version || "-"))))))
    ),
    h(
      "section",
      { className: "panel static-panel" },
      h("div", { className: "section-heading compact" },
        h("div", null, h("h2", null, "Timeline"), h("p", null, "Everything this IP did across all services, oldest first.")),
        h("label", { className: "tty-check" },
          h("input", { type: "checkbox", checked: onlyActions, onChange: (e) => setOnlyActions(e.target.checked) }),
          " Hide connection noise")),
      h(
        "ol",
        { className: "session-steps attacker-timeline" },
        shown.map((evt) =>
          h(
            "li",
            {
              key: evt.id,
              className: "session-step type-" + String(evt.event_type).replace(/[^a-z_]/g, "") + (evt.session_id ? " clickable-row" : ""),
              onClick: evt.session_id ? () => setReplay(evt.session_id) : undefined,
              title: evt.session_id ? `Session ${evt.session_id}: click to replay` : "No session (UDP or system event)",
            },
            h("span", { className: "step-time" }, fmt(evt.timestamp)),
            h("span", { className: "step-delta" }, evt.service),
            h("span", { className: "step-type" }, evt.event_type),
            h("span", { className: "step-text" }, stepLabel(evt), " ", h(TechniqueChips, { techniques: tagEvent(evt) }))
          )
        )
      ),
      hasMore ? h("button", { type: "button", className: "button secondary small", onClick: loadMore }, "Load more") : null
    ),
    replay ? h(SessionReplay, { sessionId: replay, onClose: () => setReplay(null) }) : null
  );
}

export function AttackersPage(props) {
  const [ip, setIp] = React.useState(attackerIPFromPath(window.location.pathname));
  React.useEffect(() => {
    const onPop = () => setIp(attackerIPFromPath(window.location.pathname));
    window.addEventListener("popstate", onPop);
    return () => window.removeEventListener("popstate", onPop);
  }, []);
  return ip ? h(AttackerDetail, { ...props, ip }) : h(AttackerList, props);
}

/**
 * Dashboard panel: the last day's people, with the bot noise counted but
 * kept out of the way.
 */
export function RealAttackersPanel() {
  const [data, setData] = React.useState(null);
  const load = React.useCallback(async () => {
    try {
      setData(await window.requestJson("/api/attackers?hours=24&class=real&limit=8&sort=last_seen"));
    } catch (e) {
      setData({ attackers: [], classes: {}, error: e.message || String(e) });
    }
  }, []);
  React.useEffect(() => {
    load();
    const t = setInterval(load, 15000);
    return () => clearInterval(t);
  }, [load]);

  const list = (data && data.attackers) || [];
  const c = (data && data.classes) || {};
  const noise = (c.bot || 0) + (c.scanner || 0);
  return h(
    "section",
    { className: "panel static-panel real-attackers-panel" },
    h("div", { className: "section-heading" },
      h("div", null, h("h2", null, "Real attackers (last 24h)"),
        h("p", null, `People, not bots. ${noise} bot and scanner sources hidden, ${c.unknown || 0} undecided.`)),
      h("button", { type: "button", className: "button secondary small", onClick: () => go("/attackers") }, "All attackers →")),
    data === null
      ? h("div", { className: "tty-note" }, "Loading…")
      : list.length === 0
      ? h("div", { className: "tty-note" }, "No one has worked the decoys by hand in the last 24 hours.")
      : h("div", { className: "table-shell" }, h("table", null,
          h("thead", null, h("tr", null, ["IP", "Class", "Last seen", "Services", "Commands", "Why"].map((x) => h("th", { key: x }, x)))),
          h("tbody", null, list.map((a) => h("tr", {
            key: a.ip,
            className: "clickable-row",
            onClick: () => go(`/attackers/${encodeURIComponent(a.ip)}`),
          },
            h("td", null, h("strong", { className: "mono" }, a.ip)),
            h("td", null, h(ClassChip, { cls: a.class, reasons: a.class_reasons })),
            h("td", null, fmt(a.last_seen)),
            h("td", null, a.services.join(", ")),
            h("td", null, String(a.commands)),
            h("td", { className: "class-why" }, strongestReason(a.class_reasons)))))))
  );
}
