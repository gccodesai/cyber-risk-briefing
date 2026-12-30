// Cloudflare Worker: serves the static site, starts the daily scan on time (see "triggers" in
// wrangler.jsonc), and handles scan requests for any public repo.
//   GET  /api/scan            -> {on}            are requests switched on?
//   GET  /api/scan?repo=a/b   -> {state, page?}  none | queued | done | failed
//   POST /api/scan {repo}     -> starts a scan, within the daily limits
//   POST /api/result          -> the finished scan, sent by our own GitHub workflow
// Needs one secret, GITHUB_TOKEN: fine-grained, this repository only, Actions: read and write.
// Without it the site works as before and the request form stays hidden.
import { verifyWorkflow } from "./identity.js";
export { Scans } from "./scans.js";

const HOME = "gccodesai/cyber-risk-briefing";
const MAX_RESULT = 1_500_000; // bytes; one stored row can hold 2 MB
export const NAME = /^[A-Za-z0-9](?:[A-Za-z0-9-]{0,38})\/(?!\.{1,2}$)[A-Za-z0-9._-]{1,100}$/;

const reply = (body, status = 200) => new Response(typeof body === "string" ? body : JSON.stringify(body), {
  status, headers: { "Content-Type": "application/json", "Cache-Control": "no-store", "X-Content-Type-Options": "nosniff" } });

async function store(env, body) {
  const stub = env.SCANS.get(env.SCANS.idFromName("all"));
  const resp = await stub.fetch("https://scans/", { method: "POST", body: JSON.stringify(body) });
  return resp.json();
}

const github = (env, path, init = {}) => fetch(`${env.GITHUB_API || "https://api.github.com"}${path}`, {
  ...init, headers: { Authorization: `Bearer ${env.GITHUB_TOKEN}`, Accept: "application/vnd.github+json",
    "X-GitHub-Api-Version": "2022-11-28", "User-Agent": "cyber-risk-briefing" } });

const dispatch = (env, workflow, inputs) => github(env, `/repos/${HOME}/actions/workflows/${workflow}/dispatches`, {
  method: "POST", body: JSON.stringify({ ref: "main", ...(inputs && { inputs }) }) });

async function start(request, env) {
  if (!env.GITHUB_TOKEN) return reply({ error: "off" }, 503);
  // Only this site's own pages may start scans. Other sites can't send this pair of headers unnoticed.
  if (request.headers.get("Origin") !== new URL(request.url).origin
      || !(request.headers.get("Content-Type") || "").startsWith("application/json")) return reply({ error: "origin" }, 403);
  const body = await request.json().catch(() => null);
  const repo = body?.repo;
  if (typeof repo !== "string" || !NAME.test(repo)) return reply({ error: "name" }, 400);

  const got = await store(env, { op: "begin", repo, ip: request.headers.get("CF-Connecting-IP") || "unknown", now: Date.now() });
  if (got.state !== "start") return reply(got, got.error ? 429 : 200);

  // Anything that goes wrong from here gives the visitor their scan back.
  const undo = (error, status) => store(env, { op: "cancel", repo, id: got.id }).then(() => reply({ error }, status));
  const found = await github(env, `/repos/${repo}`).catch(() => null);
  if (found?.status === 404 || found?.status === 451) return undo("notfound", 404);
  if (!found?.ok) return undo("github", 502);
  if ((await found.json()).private) return undo("notfound", 404);

  const sent = await dispatch(env, "request.yml", { repo, id: got.id }).catch(() => null);
  if (!sent?.ok) {
    console.error(`GitHub refused to start the scan: ${sent?.status}`);
    return undo("github", 502);
  }
  return reply({ state: "queued", left: got.left });
}

async function finish(request, env) {
  const token = (request.headers.get("Authorization") || "").replace(/^Bearer /, "");
  if (!(await verifyWorkflow(token))) return reply({ error: "identity" }, 401);
  const text = await request.text();
  if (text.length > MAX_RESULT) return reply({ error: "size" }, 413);
  let body;
  try { body = JSON.parse(text); } catch { return reply({ error: "json" }, 400); }
  const ok = body.page !== null && typeof body.page === "object" && Array.isArray(body.page.flaws);
  const done = await store(env, { op: "finish", repo: String(body.repo), id: String(body.id), ok,
    page: ok ? JSON.stringify(body.page) : null, now: Date.now() });
  return reply(done, done.ok ? 200 : 409);
}

export default {
  /** The daily scan. A failure is thrown so it shows up in Cloudflare; GitHub's own schedule is the backup. */
  async scheduled(event, env) {
    if (!env.GITHUB_TOKEN) throw new Error("GITHUB_TOKEN is not set, so the daily scan wasn't started");
    const sent = await dispatch(env, "scan.yml");
    if (!sent.ok) throw new Error(`GitHub refused to start the daily scan: ${sent.status}. Has the token expired?`);
  },

  async fetch(request, env) {
    const url = new URL(request.url);
    if (url.pathname === "/api/scan" && request.method === "GET") {
      const repo = url.searchParams.get("repo");
      if (repo === null) return reply({ on: Boolean(env.GITHUB_TOKEN) });
      if (!NAME.test(repo)) return reply({ error: "name" }, 400);
      const row = await store(env, { op: "get", repo, now: Date.now() });
      // The page is stored as JSON text, so it is passed on without being read again.
      return reply(`{"state":${JSON.stringify(row.state)},"at":${row.at ?? null},"page":${row.page ?? "null"}}`);
    }
    if (url.pathname === "/api/scan" && request.method === "POST") return start(request, env);
    if (url.pathname === "/api/result" && request.method === "POST") return finish(request, env);
    if (url.pathname.startsWith("/api/")) return reply({ error: "notfound" }, 404);
    return env.ASSETS.fetch(request);
  },
};
