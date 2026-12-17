// MITRE ATT&CK tagging of honeypot events (Enterprise matrix). Pure
// functions so they run under node:test. Tags are hints for an analyst, not
// verdicts: they say which technique an action most likely belongs to.

const T = {
  T1046: ["Network Service Discovery", "Discovery"],
  T1110: ["Brute Force", "Credential Access"],
  T1078: ["Valid Accounts", "Initial Access"],
  "T1059.004": ["Unix Shell", "Execution"],
  "T1059.003": ["Windows Command Shell", "Execution"],
  T1033: ["System Owner/User Discovery", "Discovery"],
  T1082: ["System Information Discovery", "Discovery"],
  "T1087.001": ["Local Account Discovery", "Discovery"],
  "T1087.002": ["Domain Account Discovery", "Discovery"],
  "T1003.008": ["/etc/passwd and /etc/shadow", "Credential Access"],
  T1016: ["System Network Configuration Discovery", "Discovery"],
  T1049: ["System Network Connections Discovery", "Discovery"],
  T1057: ["Process Discovery", "Discovery"],
  T1083: ["File and Directory Discovery", "Discovery"],
  T1105: ["Ingress Tool Transfer", "Command and Control"],
  "T1222.002": ["Linux File Permissions Modification", "Defense Evasion"],
  "T1053.003": ["Cron", "Persistence"],
  "T1098.004": ["SSH Authorized Keys", "Persistence"],
  "T1136.001": ["Create Local Account", "Persistence"],
  T1098: ["Account Manipulation", "Persistence"],
  "T1070.003": ["Clear Command History", "Defense Evasion"],
  "T1070.004": ["File Deletion", "Defense Evasion"],
  T1140: ["Deobfuscate/Decode Files or Information", "Defense Evasion"],
  T1095: ["Non-Application Layer Protocol", "Command and Control"],
  T1496: ["Resource Hijacking", "Impact"],
  "T1548.003": ["Sudo and Sudo Caching", "Privilege Escalation"],
  "T1552.001": ["Credentials In Files", "Credential Access"],
  T1135: ["Network Share Discovery", "Discovery"],
  T1021: ["Remote Services", "Lateral Movement"],
  "T1021.002": ["SMB/Windows Admin Shares", "Lateral Movement"],
  T1039: ["Data from Network Shared Drive", "Collection"],
  "T1021.001": ["Remote Desktop Protocol", "Lateral Movement"],
  "T1021.006": ["Windows Remote Management", "Lateral Movement"],
  "T1021.004": ["SSH", "Lateral Movement"],
  T1190: ["Exploit Public-Facing Application", "Initial Access"],
  "T1595.002": ["Vulnerability Scanning", "Reconnaissance"],
  T1213: ["Data from Information Repositories", "Collection"],
  "T1505.001": ["SQL Stored Procedures", "Persistence"],
  T1018: ["Remote System Discovery", "Discovery"],
  "T1557.001": ["LLMNR/NBT-NS Poisoning and SMB Relay", "Credential Access"],
  T1069: ["Permission Groups Discovery", "Discovery"],
  T1518: ["Software Discovery", "Discovery"],
  "T1562.001": ["Disable or Modify Tools", "Defense Evasion"],
};

/** Technique by ID: {id, name, tactic}. */
export function technique(id) {
  const t = T[id];
  return t ? { id, name: t[0], tactic: t[1] } : null;
}

// Rules on the command text. `first` matches the program of any part of a
// chained command (a; b && c | d); `re` matches the whole command.
const COMMAND_RULES = [
  { first: ["whoami", "id", "w", "who", "last", "users"], ids: ["T1033"] },
  { first: ["uname", "hostname", "hostnamectl", "lscpu", "nproc", "free", "uptime", "systeminfo", "ver", "lsb_release", "dmidecode", "df"], ids: ["T1082"] },
  { re: /\/proc\/(cpuinfo|meminfo|version)|\/etc\/(os-release|issue)/, ids: ["T1082"] },
  { re: /\/etc\/shadow|\/etc\/gshadow/, ids: ["T1003.008"] },
  { re: /\/etc\/passwd|\bnet\s+user\b(?!.*\/add)|\bgetent\s+passwd/, ids: ["T1087.001"] },
  { re: /\bnet\s+(group|user)\b.*\/domain|\bnltest\b|\bdsquery\b|\bldapsearch\b/, ids: ["T1087.002"] },
  { first: ["groups", "sudo -l"], ids: ["T1069"] },
  { re: /\bsudo\s+-l\b|\bnet\s+localgroup\b/, ids: ["T1069"] },
  { first: ["ifconfig", "ip", "ipconfig", "route", "arp", "iwconfig", "nmcli"], ids: ["T1016"] },
  { re: /\/etc\/(resolv\.conf|hosts)\b/, ids: ["T1016"] },
  { first: ["netstat", "ss", "lsof"], ids: ["T1049"] },
  { first: ["ping", "nmap", "masscan", "fping", "nbtscan"], ids: ["T1018"] },
  { first: ["ps", "top", "htop", "tasklist", "pstree"], ids: ["T1057"] },
  { first: ["ls", "dir", "find", "locate", "tree", "pwd", "cd"], ids: ["T1083"] },
  { first: ["dpkg", "rpm", "apt", "yum", "which", "pip"], ids: ["T1518"] },
  { first: ["wget", "curl", "tftp", "ftpget", "scp", "fetch"], ids: ["T1105"] },
  { re: /certutil.*-urlcache|bitsadmin.*\/transfer|invoke-webrequest|downloadstring|\biwr\b/i, ids: ["T1105"] },
  { re: /\bchmod\s+(\+x|[0-7]*7[0-7]*)\b/, ids: ["T1222.002"] },
  { re: /\bcrontab\b|\/etc\/cron/, ids: ["T1053.003"] },
  { re: /authorized_keys/, ids: ["T1098.004"] },
  { re: /\b(useradd|adduser)\b|\bnet\s+user\s+\S+\s+\S+\s+\/add/i, ids: ["T1136.001"] },
  { first: ["passwd", "chpasswd", "usermod"], ids: ["T1098"] },
  { re: /history\s+-c|unset\s+HISTFILE|HISTSIZE=0|\.bash_history/, ids: ["T1070.003"] },
  { re: /\brm\s+-[a-z]*[rf]/, ids: ["T1070.004"] },
  { re: /base64\s+(-d|--decode)|\|\s*base64\s+-d|frombase64string/i, ids: ["T1140"] },
  { re: /\/dev\/tcp\/|\bnc(at)?\b.*\s-e\s|\bsocat\b|mkfifo/, ids: ["T1095"] },
  { re: /xmrig|minerd|cpuminer|stratum\+tcp|\bnicehash\b|cryptonight/i, ids: ["T1496"] },
  { first: ["sudo", "su"], ids: ["T1548.003"] },
  { re: /\.(env|aws\/credentials|git-credentials|netrc|pgpass)\b|\bid_rsa\b|wp-config\.php|\.my\.cnf/, ids: ["T1552.001"] },
  { re: /(systemctl|service)\s+(stop|disable)\s+\S*(firewall|ufw|apparmor|selinux|auditd)|setenforce\s+0|iptables\s+-F/, ids: ["T1562.001"] },
];

const EVENT_RULES = {
  connection: ["T1046"],
  rdp_connection_request: ["T1021.001"],
  winrm_request: ["T1021.006"],
  login_attempt: ["T1110"],
  credential_attempt: ["T1110"],
  mssql_login_direct: ["T1110"],
  login_success: ["T1078"],
  breadcrumb_read: ["T1552.001"],
  breadcrumb_used: ["T1078", "T1021"],
  sandbox_started: ["T1021.004", "T1059.004"],
  download_attempt: ["T1105"],
  smb_tree_connect: ["T1021.002"],
  smb_query_directory: ["T1135"],
  smb_read_file: ["T1039"],
  smb_create: ["T1039"],
  ldap_search: ["T1087.002"],
  ftp_bounce_attempt: ["T1046"],
  netbios_ns_node_status_query: ["T1018"],
};

function splitCommand(cmd) {
  return String(cmd)
    .split(/;|&&|\|\||\||\n/)
    .map((p) => p.trim())
    .filter(Boolean);
}

function programOf(part) {
  // Skip leading env assignments and common wrappers.
  const words = part.split(/\s+/).filter((w) => !/^[A-Za-z_][A-Za-z0-9_]*=/.test(w));
  let i = 0;
  while (i < words.length && ["nohup", "busybox", "timeout", "nice", "exec", "command"].includes(words[i].toLowerCase())) i += 1;
  const prog = (words[i] || "").toLowerCase();
  return prog.split("/").pop();
}

/** Technique IDs suggested by a shell command. */
export function commandTechniques(cmd, { windows = false } = {}) {
  const text = String(cmd || "");
  if (!text.trim()) return [];
  const ids = new Set([windows ? "T1059.003" : "T1059.004"]);
  const programs = splitCommand(text).map(programOf);
  for (const rule of COMMAND_RULES) {
    const hit =
      (rule.first && programs.some((p) => rule.first.includes(p))) ||
      (rule.re && rule.re.test(text));
    if (hit) rule.ids.forEach((id) => ids.add(id));
  }
  return [...ids];
}

/** ATT&CK techniques for one event: [{id, name, tactic}]. */
export function tagEvent(evt) {
  if (!evt) return [];
  const type = String(evt.event_type || "");
  const ids = new Set(EVENT_RULES[type] || []);
  const cmd = evt.command;
  if (cmd && (type === "ssh_command" || type === "telnet_command" || type === "ftp_command" || type === "command_execution")) {
    if (type !== "ftp_command") {
      const windows = String(evt.profile || "").includes("windows");
      commandTechniques(cmd, { windows }).forEach((id) => ids.add(id));
    }
  }
  if (type === "sql_query") {
    ids.add(/xp_cmdshell|sp_configure|sp_oacreate/i.test(String(evt.query || evt.summary || "")) ? "T1505.001" : "T1213");
  }
  if (type === "captured_payload") {
    ids.add(String(evt.service || "").startsWith("http") ? "T1190" : "T1105");
  }
  if (type === "request") {
    const s = `${evt.path || ""} ${evt.summary || ""}`;
    if (/\$\{jndi:|\.\.\/|\/etc\/passwd|cmd=|exec=|<script|union\s+select|\/cgi-bin\/|\.env\b|wp-login|phpmyadmin/i.test(s)) {
      ids.add("T1190");
    }
  }
  return [...ids].map(technique).filter(Boolean);
}

/**
 * Tactic-ordered summary of techniques across events: what the attacker did,
 * in kill-chain order, with how often and when first seen.
 */
const TACTIC_ORDER = [
  "Reconnaissance",
  "Initial Access",
  "Execution",
  "Persistence",
  "Privilege Escalation",
  "Defense Evasion",
  "Credential Access",
  "Discovery",
  "Lateral Movement",
  "Collection",
  "Command and Control",
  "Impact",
];

export function summarizeTechniques(events) {
  const byId = new Map();
  for (const evt of events || []) {
    for (const t of tagEvent(evt)) {
      const cur = byId.get(t.id);
      if (cur) {
        cur.count += 1;
      } else {
        byId.set(t.id, { ...t, count: 1, firstSeen: evt.timestamp || null });
      }
    }
  }
  return [...byId.values()].sort(
    (a, b) => TACTIC_ORDER.indexOf(a.tactic) - TACTIC_ORDER.indexOf(b.tactic) || b.count - a.count
  );
}

export { TACTIC_ORDER };
