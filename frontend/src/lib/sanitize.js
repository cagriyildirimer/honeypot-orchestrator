// Pure helpers for safely presenting attacker-controlled data.
// No DOM / window access here so the module can be unit-tested with `node --test`.

const HTML_ESCAPES = {
  "&": "&amp;",
  "<": "&lt;",
  ">": "&gt;",
  '"': "&quot;",
  "'": "&#39;",
  "`": "&#96;",
};

/**
 * Escape a value for safe insertion into HTML text or a quoted attribute.
 * null/undefined become an empty string; everything else is stringified first.
 * @param {unknown} value
 * @returns {string}
 */
export function escapeHtml(value) {
  if (value === null || value === undefined) {
    return "";
  }
  return String(value).replace(/[&<>"'`]/g, (ch) => HTML_ESCAPES[ch]);
}

// Leading characters that make spreadsheet apps (Excel, LibreOffice, Sheets)
// treat a cell as a formula or otherwise reinterpret it.
const CSV_FORMULA_PREFIX = /^[=+\-@\t\r]/;

/**
 * Convert a single value into a quoted, formula-neutralised CSV cell.
 * - Cells starting with = + - @ TAB CR get a leading apostrophe.
 * - The cell is always wrapped in double quotes and inner quotes are doubled.
 * @param {unknown} value
 * @returns {string}
 */
export function toCsvCell(value) {
  let str;
  if (value === null || value === undefined) {
    str = "";
  } else if (typeof value === "object") {
    try {
      str = JSON.stringify(value);
    } catch (e) {
      str = String(value);
    }
  } else {
    str = String(value);
  }
  if (CSV_FORMULA_PREFIX.test(str)) {
    str = "'" + str;
  }
  return '"' + str.replace(/"/g, '""') + '"';
}

/**
 * Build a full CSV document (CRLF line endings, UTF-8 BOM) from a header row
 * and data rows. Every cell goes through toCsvCell.
 * @param {Array<unknown>} headers
 * @param {Array<Array<unknown>>} rows
 * @returns {string}
 */
export function toCsv(headers, rows) {
  const lines = [headers, ...rows].map((row) => row.map(toCsvCell).join(","));
  return "﻿" + lines.join("\r\n") + "\r\n";
}

/**
 * Return the URL string only if it is an absolute http(s)/ftp URL, otherwise null.
 * Used before rendering attacker-supplied URLs as links.
 * @param {unknown} value
 * @returns {string|null}
 */
export function safeExternalUrl(value) {
  if (typeof value !== "string") {
    return null;
  }
  const trimmed = value.trim();
  if (!/^(https?|ftp):\/\//i.test(trimmed)) {
    return null;
  }
  return trimmed;
}

/**
 * Coerce an attacker/backend supplied value into something React can render as
 * text. Objects are JSON-encoded instead of crashing the render.
 * @param {unknown} value
 * @param {string} [fallback]
 * @returns {string}
 */
export function displayText(value, fallback = "") {
  if (value === null || value === undefined || value === "") {
    return fallback;
  }
  if (typeof value === "object") {
    try {
      return JSON.stringify(value);
    } catch (e) {
      return fallback;
    }
  }
  return String(value);
}

// localStorage keys that hold attacker-derived data (alerts: IPs, summaries).
export const SENSITIVE_STORAGE_KEYS = ["honeypot_alerts", "honeypot_unread_count"];

/**
 * Remove attacker-derived data from the given Storage-like object.
 * Theme/scheme preferences are intentionally kept.
 * @param {{ removeItem(key: string): void } | null | undefined} storage
 */
export function clearSensitiveStorage(storage) {
  if (!storage) {
    return;
  }
  for (const key of SENSITIVE_STORAGE_KEYS) {
    try {
      storage.removeItem(key);
    } catch (e) {
      // storage may be unavailable (private mode / quota); ignore
    }
  }
}
