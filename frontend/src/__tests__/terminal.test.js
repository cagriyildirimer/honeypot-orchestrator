// Run with: cd frontend && node --test src/__tests__/*.test.js
import { test } from "node:test";
import assert from "node:assert/strict";
import {
  stripAnsi,
  prepareFrames,
  createPlayback,
  describeKeys,
  keystrokeLog,
  formatClock,
} from "../lib/terminal.js";

const frames = [
  [0.0, "o", "root@srv:~# "],
  [0.5, "i", "lsx"],
  [0.5, "o", "lsx"],
  [0.9, "i", "\x7f"],
  [0.9, "o", "\b \b"],
  [1.2, "i", "\r"],
  [1.2, "o", "\r\nfile.txt\r\n"],
  [60.0, "o", "root@srv:~# "],
];

test("playback applies backspace, CR/LF and keeps the screen as text", () => {
  const p = createPlayback(prepareFrames(frames));
  assert.equal(p.seek(0.6), "root@srv:~# lsx");
  assert.equal(p.seek(1.0), "root@srv:~# ls");
  assert.equal(p.seek(1.3), "root@srv:~# ls\nfile.txt\n");
  // Seeking backwards rebuilds the screen.
  assert.equal(p.seek(0.1), "root@srv:~#");
});

test("idle gaps are capped but real times are kept", () => {
  const prepared = prepareFrames(frames, 2);
  const last = prepared[prepared.length - 1];
  assert.equal(last.real, 60);
  assert.ok(Math.abs(last.t - 3.2) < 1e-9, `t=${last.t}`);
});

test("malformed frames are ignored", () => {
  const prepared = prepareFrames([[1, "o", "a"], ["x", "o", "b"], [2, "z", "c"], null, [-1, "o", "d"], [3, "i"]]);
  assert.deepEqual(prepared.map((f) => f.data), ["a"]);
});

test("local echo shows typed input (telnet)", () => {
  const p = createPlayback(prepareFrames([[0, "o", "login: "], [1, "i", "root\r\n"]]), { localEcho: true });
  assert.equal(p.seek(2), "login: root\n");
});

test("escape sequences never reach the screen", () => {
  assert.equal(stripAnsi("\x1b[31mred\x1b[0m\x1b]0;title\x07!"), "red!");
  const p = createPlayback(prepareFrames([[0, "o", "\x1b[2J\x1b[Hok"]]));
  assert.equal(p.seek(1), "ok");
});

test("describeKeys makes edits visible", () => {
  const text = (data) => describeKeys(data).map((k) => k.text).join("|");
  assert.equal(text("lsx\x7f\r"), "lsx|⌫|⏎");
  assert.equal(text("\x1b[A\x03"), "↑|^C");
  assert.equal(text("<script>"), "<script>");
});

test("keystrokeLog lists only input frames", () => {
  const log = keystrokeLog(prepareFrames(frames));
  assert.equal(log.length, 3);
  assert.equal(log[1].keys[0].text, "⌫");
});

test("formatClock", () => {
  assert.equal(formatClock(3.25), "3.3s");
  assert.equal(formatClock(65), "1:05");
});
