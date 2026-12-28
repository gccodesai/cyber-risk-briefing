// Shared helpers. Text is only ever set as text, never as HTML.
export const $ = (id) => document.getElementById(id);

export function el(tag, props = {}, ...kids) {
  const node = document.createElement(tag);
  for (const [k, v] of Object.entries(props)) {
    if (k === "class") node.className = v;
    else if (k in node) node[k] = v;
    else node.setAttribute(k, v);
  }
  node.append(...kids.filter((k) => k !== null && k !== undefined));
  return node;
}

export function link(url, text) {
  // Links come from data files, so only plain web addresses are followed.
  return /^https:\/\//.test(url) ? el("a", { href: url }, text) : el("span", {}, text);
}

export const day = (iso) => new Date(iso.slice(0, 10) + "T00:00:00Z")
  .toLocaleDateString("en-US", { year: "numeric", month: "long", day: "numeric", timeZone: "UTC" });

export function notice(text) { $("notice").textContent = text; $("notice").hidden = false; }

export async function load(path) {
  const resp = await fetch(path, { cache: "no-cache" });
  if (!resp.ok) throw new Error(String(resp.status));
  return resp.json();
}

export function showDate(scanned, daily = true) {
  $("scanned").textContent = `Scanned ${day(scanned)}`;
  const days = (Date.now() - Date.parse(scanned.replace("Z", ":00Z"))) / 864e5;
  if (daily && days > 3) notice(`These scores are ${Math.floor(days)} days old. The daily scan hasn't finished since then.`);
}

export const shown = (p) => (p.score === null ? `${p.range[0]} to ${p.range[1]}` : String(p.score));
