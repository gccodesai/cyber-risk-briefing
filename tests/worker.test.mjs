import assert from "node:assert/strict";
import { DatabaseSync } from "node:sqlite";
import test from "node:test";
import worker, { NAME } from "../worker/index.js";
import { verifyWorkflow } from "../worker/identity.js";
import { FRESH, GIVE_UP, KEEP, LIMITS, network, Scans } from "../worker/scans.js";

const NOW = Date.UTC(2026, 0, 5, 12);
const make = () => {
  const db = new DatabaseSync(":memory:");
  return new Scans({ storage: { sql: { exec: (q, ...a) => ({ toArray: () => [], ...((s) => { const rows = s.all(...a); return { toArray: () => rows }; })(db.prepare(q)) }) } } });
};
const begin = (s, repo, ip = "1.1.1.1", now = NOW) => s.begin({ repo, ip, now });

test("repo names", () => {
  for (const ok of ["a/b", "run-llama/llama_index", "a/.github"]) assert.ok(NAME.test(ok), ok);
  for (const bad of ["a", "a/b/c", "a/..", "a/.", "../x", "a/b?x", "a/b\n", "a b/c", "-a/b", "a/<b>"]) assert.ok(!NAME.test(bad), bad);
});

test("one scan at a time per repo, then reused for a day", async () => {
  const s = make(), { state, id, left } = await begin(s, "o/a");
  assert.deepEqual([state, left], ["start", LIMITS.visitor - 1]);
  assert.equal((await begin(s, "o/a", "2.2.2.2")).state, "queued");
  assert.equal(s.finish({ repo: "o/a", id: "wrong", ok: true, page: "{}", now: NOW }).ok, false);
  assert.equal(s.finish({ repo: "o/a", id, ok: true, page: "{}", now: NOW }).ok, true);
  assert.equal(s.finish({ repo: "o/a", id, ok: true, page: "{}", now: NOW }).ok, false, "a result can't be replaced");
  assert.equal((await begin(s, "o/a", "2.2.2.2", NOW + FRESH - 1)).state, "done");
  assert.equal(s.look("o/a", NOW + KEEP).state, "done");
  assert.equal(s.look("o/a", NOW + KEEP + 1).state, "none");
  assert.equal((await begin(s, "o/a", "2.2.2.2", NOW + FRESH)).state, "start");
});

test("daily limits per visitor and for the site", async () => {
  const s = make();
  for (let i = 0; i < LIMITS.visitor; i++) { const { id } = await begin(s, `o/v${i}`); s.finish({ repo: `o/v${i}`, id, ok: true, page: "{}", now: NOW }); }
  assert.equal((await begin(s, "o/x")).error, "visitor");
  assert.equal((await begin(s, "o/v0")).state, "done", "finished scans stay available");
  assert.equal((await begin(s, "o/x", "1.1.1.1", NOW + 86_400_000)).state, "start", "resets the next day");
  const t = make();
  for (let i = 0; i < LIMITS.site; i++) { const { id } = await begin(t, `o/s${i}`, `9.9.9.${i}`); t.finish({ repo: `o/s${i}`, id, ok: false, page: null, now: NOW }); }
  assert.equal((await begin(t, "o/x", "8.8.8.8")).error, "site");
});

test("too many at once, and scans that never report", async () => {
  const s = make();
  for (let i = 0; i < LIMITS.running; i++) await begin(s, `o/r${i}`, `9.9.9.${i}`);
  assert.equal((await begin(s, "o/x")).error, "busy");
  assert.equal(s.look("o/r0", NOW + GIVE_UP + 1).state, "failed");
  assert.equal((await begin(s, "o/x", "1.1.1.1", NOW + GIVE_UP + 1)).state, "start");
});

test("a cancelled request is given back, but tries are limited", async () => {
  const s = make();
  for (let i = 0; i < LIMITS.tries; i++) { const { id, state } = await begin(s, `o/typo${i}`); assert.equal(state, "start"); s.cancel({ repo: `o/typo${i}`, id }); }
  assert.equal((await begin(s, "o/x")).error, "visitor");
});

test("addresses", async () => {
  assert.equal(network("1.2.3.4"), "1.2.3.4");
  assert.equal(network("2001:db8:1:2:aaaa::1"), network("2001:0db8:0001:0002:bbbb:cccc:0:9"));
  assert.notEqual(network("2001:db8:1:2::1"), network("2001:db8:1:3::1"));
  const s = make(); await begin(s, "o/a", "7.7.7.7");
  assert.ok(!JSON.stringify([...s.sql.exec("SELECT * FROM used").toArray(), ...s.sql.exec("SELECT * FROM scans").toArray()]).includes("7.7.7.7"));
});

// --- identity ---
const b64 = (x) => Buffer.from(typeof x === "string" ? x : JSON.stringify(x)).toString("base64url");
const pair = await crypto.subtle.generateKey({ name: "RSASSA-PKCS1-v1_5", modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]), hash: "SHA-256" }, true, ["sign", "verify"]);
const jwk = { ...(await crypto.subtle.exportKey("jwk", pair.publicKey)), kid: "k" };
const GOOD = { iss: "https://token.actions.githubusercontent.com", aud: "cyber-risk-briefing", repository: "gccodesai/cyber-risk-briefing", event_name: "workflow_dispatch",
  workflow_ref: "gccodesai/cyber-risk-briefing/.github/workflows/request.yml@refs/heads/main", nbf: NOW / 1000 - 10, exp: NOW / 1000 + 300 };
async function sign(claims, head = { alg: "RS256", kid: "k" }) {
  const body = `${b64(head)}.${b64(claims)}`;
  return `${body}.${Buffer.from(await crypto.subtle.sign("RSASSA-PKCS1-v1_5", pair.privateKey, new TextEncoder().encode(body))).toString("base64url")}`;
}
const check = (token) => verifyWorkflow(token, { keys: async () => [jwk], now: NOW });

test("only our own workflow's signed results are accepted", async () => {
  assert.equal(await check(await sign(GOOD)), true);
  for (const change of [{ iss: "https://evil.example" }, { aud: "other" }, { repository: "evil/cyber-risk-briefing" }, { event_name: "pull_request" },
    { workflow_ref: GOOD.workflow_ref.replace("request", "ci") }, { workflow_ref: GOOD.workflow_ref.replace("main", "dev") }, { exp: NOW / 1000 - 1 }, { exp: undefined }, { nbf: NOW / 1000 + 600 }]) {
    assert.equal(await check(await sign({ ...GOOD, ...change })), false, JSON.stringify(change));
  }
  const [h, , sig] = (await sign(GOOD)).split(".");
  assert.equal(await check(`${h}.${b64({ ...GOOD, exp: NOW })}.${sig}`), false, "changed after signing");
  assert.equal(await check(`${b64({ alg: "none", kid: "k" })}.${b64(GOOD)}.`), false);
  assert.equal(await check(await sign(GOOD, { alg: "RS256", kid: "unknown" })), false);
  assert.equal(await check(""), false);
});

// --- requests ---
function setup(t, { repo = { status: 200, body: { private: false } }, dispatch = 204 } = {}) {
  const scans = make(), calls = [];
  t.mock.method(globalThis, "fetch", async (url, init) => {
    calls.push([String(url), init]);
    return String(url).includes("/dispatches") ? new Response(null, { status: dispatch }) : new Response(JSON.stringify(repo.body ?? {}), { status: repo.status });
  });
  t.mock.method(console, "error", () => {});
  const env = { GITHUB_TOKEN: "t", SCANS: { idFromName: (n) => n, get: () => ({ fetch: (u, i) => scans.fetch(new Request(u, i)) }) }, ASSETS: { fetch: async () => new Response("site") } };
  const ask = (body, headers = {}) => worker.fetch(new Request("https://x.dev/api/scan", { method: "POST", body: JSON.stringify(body),
    headers: { Origin: "https://x.dev", "Content-Type": "application/json", "CF-Connecting-IP": "1.1.1.1", ...headers } }), env);
  return { env, scans, calls, ask };
}

test("a request starts the workflow once", async (t) => {
  const { ask, calls, env } = setup(t);
  const resp = await ask({ repo: "Pallets/Flask" });
  assert.deepEqual([resp.status, (await resp.json()).state], [200, "queued"]);
  const sent = calls.find(([u]) => u.includes("/dispatches"));
  assert.equal(JSON.parse(sent[1].body).inputs.repo, "Pallets/Flask");
  await ask({ repo: "pallets/flask" });
  assert.equal(calls.filter(([u]) => u.includes("/dispatches")).length, 1);
  assert.deepEqual(await (await worker.fetch(new Request("https://x.dev/api/scan?repo=pallets/FLASK"), env)).json().then((r) => r.state), "queued");
});

test("requests that must not start anything", async (t) => {
  const { ask, calls, env } = setup(t);
  assert.equal((await ask({ repo: "a/b; rm" })).status, 400);
  assert.equal((await ask({ repo: ["a/b"] })).status, 400);
  assert.equal((await ask({ repo: "a/b" }, { Origin: "https://evil.example" })).status, 403);
  assert.equal((await ask({ repo: "a/b" }, { "Content-Type": "text/plain" })).status, 403);
  delete env.GITHUB_TOKEN;
  assert.equal((await ask({ repo: "a/b" })).status, 503);
  assert.equal((await worker.fetch(new Request("https://x.dev/api/result", { method: "POST", body: "{}" }), env)).status, 401);
  assert.equal(calls.length, 0);
});

test("private, missing and refused scans are given back", async (t) => {
  for (const [options, error] of [[{ repo: { status: 404 } }, "notfound"], [{ repo: { status: 200, body: { private: true } } }, "notfound"],
    [{ repo: { status: 403 } }, "github"], [{ dispatch: 403 }, "github"]]) {
    const { ask, scans } = setup(t, options);
    assert.equal((await (await ask({ repo: "o/a" })).json()).error, error);
    assert.equal(scans.look("o/a", Date.now()).state, "none");
    assert.equal(scans.sql.exec("SELECT scans FROM used").toArray()[0].scans, 0);
    t.mock.restoreAll();
  }
});

test("the daily timer starts the portfolio scan, and says so when it can't", async (t) => {
  const { env, calls } = setup(t);
  await worker.scheduled({}, env);
  assert.match(calls[0][0], /workflows\/scan\.yml\/dispatches$/);
  assert.deepEqual(JSON.parse(calls[0][1].body), { ref: "main" });
  t.mock.restoreAll();
  await assert.rejects(worker.scheduled({}, setup(t, { dispatch: 401 }).env), /401/);
  await assert.rejects(worker.scheduled({}, { ...env, GITHUB_TOKEN: undefined }), /not set/);
});
