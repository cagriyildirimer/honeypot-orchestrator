// Run with: cd frontend && node --test src/__tests__/*.test.js
import { test } from "node:test";
import assert from "node:assert/strict";
import { parseCounterValue, geoPointLabel, attackerIPFromPath, strongestReason } from "../lib/display.js";

test("parseCounterValue animates only plain numbers", () => {
  assert.equal(parseCounterValue(12), 12);
  assert.equal(parseCounterValue("1500"), 1500);
  assert.equal(parseCounterValue(" 7 "), 7);
  assert.equal(parseCounterValue(0), 0);
});

test("parseCounterValue rejects IPs, dashes and text (E-03)", () => {
  assert.equal(parseCounterValue("203.0.113.9"), null);
  assert.equal(parseCounterValue("2001:db8::1"), null);
  assert.equal(parseCounterValue("-"), null);
  assert.equal(parseCounterValue("12abc"), null);
  assert.equal(parseCounterValue(""), null);
  assert.equal(parseCounterValue(NaN), null);
  assert.equal(parseCounterValue(undefined), null);
  assert.equal(parseCounterValue(null), null);
});

test("geoPointLabel escapes GeoIP and IP values (E-04)", () => {
  const label = geoPointLabel({
    city: "<img src=x onerror=alert(1)>",
    country: "\"><svg onload=alert(2)>",
    count: "<b>9</b>",
    ip: "203.0.113.9",
  });
  assert.ok(!/<|>/.test(label), label);
  assert.equal(
    label,
    "&lt;img src=x onerror=alert(1)&gt;, &quot;&gt;&lt;svg onload=alert(2)&gt; (&lt;b&gt;9&lt;/b&gt; events - IP: 203.0.113.9)"
  );
});

test("geoPointLabel uses safe defaults for missing fields", () => {
  assert.equal(geoPointLabel({}), "Unknown (0 events - IP: -)");
  assert.equal(geoPointLabel(null), "Unknown (0 events - IP: -)");
  assert.equal(geoPointLabel({ city: "Ankara", country: "Turkey", count: 3, ip: "198.51.100.7" }), "Ankara, Turkey (3 events - IP: 198.51.100.7)");
});

test("attackerIPFromPath", () => {
  assert.equal(attackerIPFromPath("/attackers"), "");
  assert.equal(attackerIPFromPath("/attackers/"), "");
  assert.equal(attackerIPFromPath("/attackers/203.0.113.9"), "203.0.113.9");
  assert.equal(attackerIPFromPath("/attackers/2001%3Adb8%3A%3A1"), "2001:db8::1");
  assert.equal(attackerIPFromPath("/attackers/%E0%A4%A"), "");
  assert.equal(attackerIPFromPath("/attackers/a/b"), "");
});

test("strongestReason picks the largest score change", () => {
  assert.equal(strongestReason(["+20 read bait files", "+50 typed key by key", "-25 commands fast"]), "+50 typed key by key");
  assert.equal(strongestReason(["only probed services"]), "only probed services");
  assert.equal(strongestReason(undefined), "");
});
