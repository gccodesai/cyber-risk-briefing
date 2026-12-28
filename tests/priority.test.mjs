import assert from "node:assert/strict";
import test from "node:test";
import { bandOf, verdict } from "../site/priority.js";
import { headline } from "../site/portfolio.js";

const answers = (n) => Object.fromEntries(["internet", "data", "outage", "replace"].map((k, i) => [k, i < n]));

test("deadlines match the plan", () => {
  const row = (score) => [1, 2, 3].map((n) => verdict([score, score], answers(n)).deadline);
  assert.deepEqual(row(75), ["Act within 30 days", "Act now", "Act now"]);
  assert.deepEqual(row(50), ["Act within 60 days", "Act within 30 days", "Act now"]);
  assert.deepEqual(row(25), ["Act within 90 days", "Act within 60 days", "Act within 30 days"]);
  assert.deepEqual(row(24), ["Monitor", "Monitor", "Act within 90 days"]);
});
test("no deadline until every question is answered", () => {
  assert.deepEqual(verdict([50, 50], { internet: true, data: false }), { left: 2 });
});
test("an unsettled score uses its worst case", () => assert.equal(verdict([10, 51], answers(4)).band, "High"));
test("bands", () => assert.deepEqual([0, 24, 25, 49, 50, 74, 75].map(bandOf),
  ["Low", "Low", "Moderate", "Moderate", "High", "High", "Critical"]));
test("headline", () => {
  assert.equal(headline([{ band: "High" }, { band: "Low" }]), "One of 2 open source AI projects carries high risk");
  assert.equal(headline([{ band: "Low" }]), "No of 1 open source AI projects carry high risk".replace("No of 1", "None of 1"));
});
