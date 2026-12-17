// Minimal terminal model for replaying recorded attacker sessions
// (asciicast v2 frames: [seconds, "o" | "i" | "r", data]). Pure functions,
// no DOM, so it runs under node:test. The output is plain text that React
// renders as text, never as HTML.

const MAX_LINES = 5000;

// CSI, OSC and two-byte escape sequences. Our decoys emit plain text, but an
// attacker's own input (arrow keys, pasted escapes) must not garble replay.
const ANSI_RE = /\x1b\[[0-9;?]*[ -/]*[@-~]|\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)|\x1b[@-Z\\-_]/g;

export function stripAnsi(text) {
  return String(text).replace(ANSI_RE, "");
}

function newScreen() {
  return { lines: [""], col: 0, dropped: 0 };
}

function currentLine(screen) {
  return screen.lines[screen.lines.length - 1];
}

function setCurrentLine(screen, value) {
  screen.lines[screen.lines.length - 1] = value;
}

function newLine(screen) {
  screen.lines.push("");
  screen.col = 0;
  if (screen.lines.length > MAX_LINES) {
    const drop = screen.lines.length - MAX_LINES;
    screen.lines.splice(0, drop);
    screen.dropped += drop;
  }
}

/** Applies text to the screen: CR, LF, backspace; other controls dropped. */
export function writeToScreen(screen, text) {
  const clean = stripAnsi(text);
  for (const ch of clean) {
    if (ch === "\n") {
      newLine(screen);
    } else if (ch === "\r") {
      screen.col = 0;
    } else if (ch === "\b") {
      if (screen.col > 0) screen.col -= 1;
    } else if (ch === "\t") {
      writeChars(screen, " ".repeat(8 - (screen.col % 8)));
    } else if (ch < " " || ch === "\x7f") {
      // other control characters are not printed
    } else {
      writeChars(screen, ch);
    }
  }
}

function writeChars(screen, chars) {
  let line = currentLine(screen);
  if (line.length < screen.col) line = line.padEnd(screen.col, " ");
  line = line.slice(0, screen.col) + chars + line.slice(screen.col + chars.length);
  screen.col += chars.length;
  setCurrentLine(screen, line);
}

export function screenText(screen) {
  // Trailing blanks (e.g. left by "\b \b" erasing) are not visible anyway.
  return screen.lines.map((l) => l.replace(/ +$/, "")).join("\n");
}

/**
 * Normalises raw frames: drops malformed ones, sorts by time and caps idle
 * gaps at maxIdle seconds (like asciinema's idle_time_limit) so a long pause
 * does not stall the replay. Each frame keeps its original time as `real`.
 */
export function prepareFrames(rawFrames, maxIdle = 2) {
  const frames = [];
  for (const f of rawFrames || []) {
    if (!Array.isArray(f) || f.length < 3) continue;
    const t = Number(f[0]);
    if (!Number.isFinite(t) || t < 0) continue;
    if (f[1] !== "o" && f[1] !== "i" && f[1] !== "r") continue;
    frames.push({ real: t, kind: f[1], data: String(f[2]) });
  }
  frames.sort((a, b) => a.real - b.real);
  let shift = 0;
  let prev = 0;
  for (const f of frames) {
    const gap = f.real - prev;
    if (maxIdle > 0 && gap > maxIdle) shift += gap - maxIdle;
    prev = f.real;
    f.t = f.real - shift;
  }
  return frames;
}

/**
 * Incremental player over prepared frames. seek(t) returns the screen text
 * at replay time t; moving forward only applies new frames.
 * localEcho: the client echoed typed text itself (telnet), so input frames
 * are part of what the attacker saw.
 */
export function createPlayback(frames, { localEcho = false } = {}) {
  let screen = newScreen();
  let index = 0;
  let at = 0;
  return {
    duration: frames.length ? frames[frames.length - 1].t : 0,
    seek(t) {
      if (t < at) {
        screen = newScreen();
        index = 0;
      }
      at = t;
      while (index < frames.length && frames[index].t <= t) {
        const f = frames[index];
        if (f.kind === "o" || (localEcho && f.kind === "i")) {
          writeToScreen(screen, f.data);
        }
        index += 1;
      }
      return screenText(screen);
    },
    /** Frames applied so far. */
    position() {
      return index;
    },
  };
}

const KEY_NAMES = {
  "\r": "⏎",
  "\n": "↵",
  "\t": "⇥",
  "\x7f": "⌫",
  "\b": "⌫",
  "\x1b": "Esc",
};

const ESCAPE_NAMES = {
  "\x1b[A": "↑",
  "\x1b[B": "↓",
  "\x1b[C": "→",
  "\x1b[D": "←",
  "\x1b[H": "Home",
  "\x1b[F": "End",
  "\x1b[3~": "Del",
};

/**
 * Visible form of typed input: Enter, backspace, arrows, Ctrl keys are
 * shown as symbols so deleted characters and edits stay visible.
 * Returns a list of {text, special} tokens.
 */
export function describeKeys(data) {
  const out = [];
  const s = String(data);
  let i = 0;
  let plain = "";
  const flush = () => {
    if (plain) out.push({ text: plain, special: false });
    plain = "";
  };
  while (i < s.length) {
    if (s[i] === "\x1b") {
      const seq = Object.keys(ESCAPE_NAMES).find((k) => s.startsWith(k, i));
      if (seq) {
        flush();
        out.push({ text: ESCAPE_NAMES[seq], special: true });
        i += seq.length;
        continue;
      }
    }
    const ch = s[i];
    if (KEY_NAMES[ch]) {
      flush();
      out.push({ text: KEY_NAMES[ch], special: true });
    } else if (ch < " ") {
      flush();
      out.push({ text: "^" + String.fromCharCode(ch.charCodeAt(0) + 64), special: true });
    } else {
      plain += ch;
    }
    i += 1;
  }
  flush();
  return out;
}

/** Input frames as a keystroke log: [{t, real, keys}]. */
export function keystrokeLog(frames) {
  return frames
    .filter((f) => f.kind === "i")
    .map((f) => ({ t: f.t, real: f.real, keys: describeKeys(f.data) }));
}

/** "1:05" / "12.3s" style durations for the player. */
export function formatClock(seconds) {
  const s = Math.max(0, Number(seconds) || 0);
  if (s < 60) return `${s.toFixed(1)}s`;
  const m = Math.floor(s / 60);
  const rest = Math.floor(s % 60);
  return `${m}:${String(rest).padStart(2, "0")}`;
}
