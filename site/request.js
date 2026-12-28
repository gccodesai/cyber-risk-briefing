// Asking for a scan of any public repo. Used by the form on the front page and by the briefing page.

/** Accepts owner/name or a GitHub address. Returns "owner/name", or null. */
export function parseRepo(text) {
  const t = text.trim().replace(/^(https?:\/\/)?(www\.)?github\.com\//i, "").replace(/[?#].*$/, "").replace(/\/+$/, "");
  const [owner, name, ...rest] = t.split("/");
  if (!name || (rest.length && t === text.trim())) return null;
  const repo = `${owner}/${name.replace(/\.git$/, "")}`;
  return /^[A-Za-z0-9][A-Za-z0-9-]{0,38}\/(?!\.{1,2}$)[A-Za-z0-9._-]{1,100}$/.test(repo) ? repo : null;
}

const MESSAGES = {
  name: "Enter a repo as owner/name, or paste its GitHub address.",
  notfound: "GitHub has no public repo with that name. Check the spelling. Private repos can't be scanned.",
  visitor: "You've used today's scans. New ones are available after midnight UTC. Finished scans still open.",
  site: "Today's scans for all visitors are used up. New ones are available after midnight UTC.",
  busy: "Several scans are already running. Try again in a few minutes.",
  github: "GitHub didn't accept the request. Try again in a few minutes.",
  off: "Scan requests are switched off right now.",
};
export const message = (error) => MESSAGES[error] ?? "The request didn't go through. Check your connection and try again.";

/** Returns {state} when accepted, or {error}. */
export async function ask(repo) {
  try {
    const resp = await fetch("/api/scan", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ repo }) });
    return await resp.json();
  } catch { return { error: "network" }; }
}

export async function look(repo) {
  const resp = await fetch(`/api/scan?repo=${encodeURIComponent(repo)}`, { cache: "no-store" });
  if (!resp.ok) throw new Error(String(resp.status));
  return resp.json();
}

export const address = (repo) => `/project/?r=${encodeURIComponent(repo)}`;
