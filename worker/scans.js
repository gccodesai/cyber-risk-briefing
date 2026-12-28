// Scan requests, results and daily limits, in one Cloudflare Durable Object (free plan).
// Handles one call at a time, so two visitors asking for the same repo start one scan.

export const LIMITS = {
  visitor: 3,         // new scans per visitor per day
  tries: 20,          // requests per visitor per day, including mistyped names
  site: 40,           // new scans per day for everyone together
  running: 5,         // scans at the same time
};
const MINUTE = 60_000, DAY = 86_400_000;
export const FRESH = DAY;               // a result is reused for a day
export const KEEP = 7 * DAY;            // then kept so shared links work, and deleted after a week
export const GIVE_UP = 25 * MINUTE;     // a scan that hasn't reported by then has failed

/** One home or office often has a whole range of IPv6 addresses, so those are counted by network. */
export function network(ip) {
  if (!ip.includes(":")) return ip;
  const [head, tail = ""] = ip.split("::");
  const left = head.split(":").filter(Boolean), right = tail.split(":").filter(Boolean);
  const zeros = ip.includes("::") ? Array(Math.max(0, 8 - left.length - right.length)).fill("0") : [];
  return [...left, ...zeros, ...right].slice(0, 4).map((p) => p.replace(/^0+(?=.)/, "")).join(":");
}

export class Scans {
  constructor(state) {
    this.sql = state.storage.sql;
    this.sql.exec("CREATE TABLE IF NOT EXISTS scans (repo TEXT PRIMARY KEY, id TEXT, state TEXT, at INTEGER, day TEXT, visitor TEXT, page TEXT)");
    this.sql.exec("CREATE TABLE IF NOT EXISTS used (day TEXT, visitor TEXT, scans INTEGER, tries INTEGER, PRIMARY KEY (day, visitor))");
    this.sql.exec("CREATE TABLE IF NOT EXISTS salts (day TEXT PRIMARY KEY, salt TEXT)");
  }

  one(query, ...args) { return this.sql.exec(query, ...args).toArray()[0]; }

  /** A visitor is a hash of the network address with a random salt that is thrown away after the day. */
  async visitor(ip, day) {
    this.sql.exec("INSERT OR IGNORE INTO salts VALUES (?, ?)", day, crypto.randomUUID());
    const { salt } = this.one("SELECT salt FROM salts WHERE day = ?", day);
    const hash = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(`${salt}|${network(ip)}`));
    return [...new Uint8Array(hash)].slice(0, 16).map((b) => b.toString(16).padStart(2, "0")).join("");
  }

  look(repo, now) {
    const row = this.one("SELECT * FROM scans WHERE repo = ?", repo);
    if (!row || (row.state !== "queued" && now - row.at > KEEP)) return { state: "none" };
    if (row.state === "queued" && now - row.at > GIVE_UP) return { ...row, state: "failed" };
    return row;
  }

  async begin({ repo, ip, now }) {
    const day = new Date(now).toISOString().slice(0, 10);
    const visitor = await this.visitor(ip, day);
    this.sql.exec("DELETE FROM used WHERE day <> ?", day);
    this.sql.exec("DELETE FROM salts WHERE day <> ?", day);
    this.sql.exec("DELETE FROM scans WHERE at < ?", now - KEEP);

    const row = this.look(repo, now);
    if (row.state === "queued" || (row.state === "done" && now - row.at < FRESH)) return { state: row.state };
    this.sql.exec("INSERT OR IGNORE INTO used VALUES (?, ?, 0, 0)", day, visitor);
    const mine = this.one("SELECT scans, tries FROM used WHERE day = ? AND visitor = ?", day, visitor);
    if (mine.scans >= LIMITS.visitor || mine.tries >= LIMITS.tries) return { error: "visitor", limit: LIMITS.visitor };
    if ((this.one("SELECT SUM(scans) AS n FROM used WHERE day = ?", day).n ?? 0) >= LIMITS.site) return { error: "site" };
    if (this.one("SELECT COUNT(*) AS n FROM scans WHERE state = 'queued' AND at > ?", now - GIVE_UP).n >= LIMITS.running) return { error: "busy" };

    const id = crypto.randomUUID();
    this.sql.exec("UPDATE used SET scans = scans + 1, tries = tries + 1 WHERE day = ? AND visitor = ?", day, visitor);
    this.sql.exec("INSERT OR REPLACE INTO scans VALUES (?, ?, 'queued', ?, ?, ?, NULL)", repo, id, now, day, visitor);
    return { state: "start", id, left: LIMITS.visitor - mine.scans - 1 };
  }

  cancel({ repo, id }) {
    const row = this.one("SELECT day, visitor FROM scans WHERE repo = ? AND id = ? AND state = 'queued'", repo, id);
    if (!row) return { ok: false };
    this.sql.exec("UPDATE used SET scans = MAX(0, scans - 1) WHERE day = ? AND visitor = ?", row.day, row.visitor);
    this.sql.exec("DELETE FROM scans WHERE repo = ?", repo);
    return { ok: true };
  }

  finish({ repo, id, ok, page, now }) {
    // The random id ties a result to the request that is waiting for it.
    if (!this.one("SELECT 1 AS x FROM scans WHERE repo = ? AND id = ? AND state = 'queued'", repo, id)) return { ok: false };
    this.sql.exec("UPDATE scans SET state = ?, at = ?, page = ?, day = NULL, visitor = NULL WHERE repo = ?", ok ? "done" : "failed", now, page, repo);
    return { ok: true };
  }

  async fetch(request) {
    const body = await request.json();
    const repo = String(body.repo).toLowerCase();
    if (body.op === "begin") return Response.json(await this.begin({ ...body, repo }));
    if (body.op === "cancel") return Response.json(this.cancel({ ...body, repo }));
    if (body.op === "finish") return Response.json(this.finish({ ...body, repo }));
    if (body.op === "get") {
      const { state, at, page } = this.look(repo, body.now);
      return Response.json({ state, at, page: state === "done" ? page : null });
    }
    return Response.json({ error: "op" }, { status: 400 });
  }
}
