// Pure display helpers used by Core.js (kept DOM/React-free for node:test).
import { escapeHtml } from './sanitize.js';

/**
 * Returns a finite number only for plain numeric input (number or digit-only
 * string). IPs ("203.0.113.9"), "-", names etc. return null so they are shown
 * verbatim instead of being parsed into a misleading counter.
 * @param {unknown} raw
 * @returns {number|null}
 */
export function parseCounterValue(raw) {
  if (typeof raw === "number") {
    return Number.isFinite(raw) ? raw : null;
  }
  if (typeof raw === "string" && /^\d+$/.test(raw.trim())) {
    return parseInt(raw.trim(), 10);
  }
  return null;
}

/**
 * HTML tooltip for a globe.gl point. globe.gl inserts string labels with
 * innerHTML, so every dynamic value (GeoIP city/country, IP, count) is escaped.
 * @param {{city?: unknown, country?: unknown, count?: unknown, ip?: unknown}} d
 * @returns {string}
 */
export function geoPointLabel(d) {
  const p = d || {};
  const city = p.city ? `${escapeHtml(p.city)}, ` : "";
  const country = escapeHtml(p.country ? p.country : "Unknown");
  const count = escapeHtml(p.count ? p.count : 0);
  const ip = escapeHtml(p.ip ? p.ip : "-");
  return `${city}${country} (${count} events - IP: ${ip})`;
}

/**
 * IP of an attacker profile URL (/attackers/<ip>), or "" for the list or a
 * malformed path.
 * @param {string} pathname
 * @returns {string}
 */
export function attackerIPFromPath(pathname) {
  const m = /^\/attackers\/([^/]+)\/?$/.exec(pathname || "");
  if (!m) return "";
  try {
    return decodeURIComponent(m[1]);
  } catch (e) {
    return "";
  }
}

/** The reason that moved the score most (reasons start with "+50 ..."). */
export function strongestReason(reasons) {
  let best = "";
  let bestPts = -1;
  for (const r of reasons || []) {
    const m = /^([+-]?\d+)\s/.exec(r);
    const pts = m ? Math.abs(Number(m[1])) : 0;
    if (pts > bestPts) {
      best = r;
      bestPts = pts;
    }
  }
  return best;
}
