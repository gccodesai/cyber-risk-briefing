import { $, day, el, link, load, notice, showDate, shown } from "./common.js";
import { QUESTIONS, verdict } from "./priority.js";
import { ask, look, message, parseRepo } from "./request.js";

const PARTS = [["vulnerabilities", "Known flaws"], ["exploitation", "Chance of exploitation"],
  ["practices", "Security practices"], ["maintenance", "Maintenance"]];
const FIRST = 10;
const EVERY = 10_000; // how often to ask whether a requested scan is done
const params = new URLSearchParams(location.search);
const requested = parseRepo(params.get("r") ?? "");
const slug = requested ? requested.toLowerCase().replace("/", "__") : params.get("p") ?? "";

function ruler(p) {
  const [lo, hi] = p.range;
  const at = p.score === null ? (lo + hi) / 2 : p.score;
  const pin = el("div", { class: `pin${at < 8 ? " start" : at > 92 ? " end" : ""}` }, shown(p));
  pin.style.left = `${at}%`;
  $("ruler").prepend(pin);
  if (p.score === null) {
    const spread = el("div", { class: "spread" });
    spread.style.left = `${lo}%`;
    spread.style.width = `${hi - lo}%`;
    $("ruler").prepend(spread);
  }
  $("ruler").setAttribute("aria-label", `Risk score ${shown(p)} out of 100, band: ${p.score === null ? "not settled" : p.band}`);
}

function risks(p) {
  $("risks").append(...p.risks.map((r, i) => el("li", {}, el("div", {}, el("h3", {}, r.title),
    p.writeup.why[`R${i + 1}`] ? el("p", {}, p.writeup.why[`R${i + 1}`]) : null,
    el("p", {}, r.flaw ? `${r.count === 1 ? "Advisory" : "Most pressing"}: ${r.detail}. ` : `${r.detail} `, link(r.url, "See the evidence")),
    el("p", { class: "quiet" }, r.action)))));
  if (!p.risks.length) {
    $("risks").hidden = true;
    $("norisks").hidden = false;
    $("norisks").textContent = p.parts.vulnerabilities === null ? "Known flaws couldn't be checked in the latest scan." : "Nothing stands out in the public data. Keep it up to date.";
  }
}

function writeup(p) {
  const w = p.writeup;
  $("summary").append(...w.summary.map((t) => el("p", {}, t)));
  $("by").textContent = w.by === "ai"
    ? `The summary, risk explanations and plan were written by AI (${w.model}) on ${day(w.written)}, from the findings on this page only. Fixed rules and a second AI model (${w.reviewer}) checked them.`
    : "Written by fixed rules from the findings on this page.";
  for (const days of ["30", "60", "90"]) {
    $("plan").append(el("div", {}, el("h3", {}, `By day ${days}`), el("ul", {}, ...w.plan[days].map((s) => {
      const n = Number(s.risk.slice(1));
      return el("li", {}, s.do, p.risks[n - 1] ? el("span", { class: "quiet small" }, ` For risk\u00a0${n}.`) : null);
    }))));
  }
}

function business(p) {
  const key = `answers:${slug}`;
  let answers = {};
  try { answers = JSON.parse(localStorage.getItem(key)) ?? {}; } catch { /* storage off: start empty */ }
  const save = () => { try { localStorage.setItem(key, JSON.stringify(answers)); } catch { /* fine */ } };
  const show = () => {
    const v = verdict(p.range, answers);
    $("clear").hidden = !Object.keys(answers).length;
    if (v.left) {
      $("verdict").replaceChildren(el("p", { class: "quiet" }, v.left === 4 ? "Answer the four questions to get a deadline." : `${v.left} more to answer.`));
      return;
    }
    const why = p.score === null
      ? `Business impact is ${v.impact}. The score isn't settled, so this uses the worst case, ${v.band.toLowerCase()} risk.`
      : `Business impact is ${v.impact} and the risk is ${v.band.toLowerCase()}.`;
    $("verdict").replaceChildren(el("b", {}, v.deadline), el("p", {}, why));
  };
  const draw = () => {
    $("biz").replaceChildren(...QUESTIONS.map(([k, text]) => el("fieldset", {}, el("legend", {}, text),
      el("div", { class: "yn" }, ...[[true, "Yes"], [false, "No"]].map(([value, label]) => el("label", {},
        el("input", { type: "radio", name: k, checked: answers[k] === value,
          onchange: () => { answers[k] = value; save(); show(); } }), el("span", {}, label)))))));
    show();
  };
  $("clear").onclick = () => { answers = {}; save(); draw(); $("biz").querySelector("input").focus(); };
  draw();
}

function parts(p) {
  let sum = 0;
  for (const [key, label] of PARTS) {
    const rating = p.parts[key], points = rating === null ? null : rating * p.weights[key] / 100;
    sum += points ?? 0;
    const fill = el("div", { class: "fill" });
    fill.style.width = `${rating ?? 0}%`;
    $("parts").append(el("div", {}, el("dt", {}, label), el("dd", { class: "track", "aria-hidden": "true" }, fill),
      el("dd", { class: "sum" }, rating === null ? "No data" : `${Math.round(rating)} × ${p.weights[key]}% = ${points.toFixed(1)} points`)));
  }
  let note = "Each part is rated 0 to 100 for risk, then weighted.";
  if (p.score !== null && p.score - sum > 1) {
    note += ` The parts add up to ${Math.round(sum)}, raised to ${p.score} because ${p.score >= 75 ? "attackers are already using one of the flaws" : "the project is archived"}.`;
  } else if (p.score === null) note += " These figures leave out the flaws that sources disagree on.";
  $("partsnote").textContent = note;
}

function flaws(p) {
  if (p.parts.vulnerabilities === null) {
    $("flawsnote").textContent = "Known flaws couldn't be checked in the latest scan. That doesn't mean there are none.";
    $("flawsbox").hidden = true;
    return;
  }
  const where = p.source?.kind === "files" ? "the packages named in the repo's files" : "what the latest release installs";
  if (!p.flaws.length) {
    $("flawsnote").textContent = `No known flaws were found in ${where}.`;
    $("flawsbox").hidden = true;
    return;
  }
  $("flawsnote").textContent = `In ${where}, most pressing first: severity combined with the chance of exploitation.`;
  if (p.flaws_total > p.flaws.length) $("flawsnote").textContent += ` These are the first ${p.flaws.length} of ${p.flaws_total}.`;
  const doubt = p.flaws.filter((v) => v.status === "unconfirmed").length;
  if (doubt) $("flawsnote").textContent += ` Sources disagree on whether ${doubt === p.flaws.length ? "these" : `${doubt} of these`} affect this version.`;
  const row = (v) => {
    const sev = v.severity ?? "medium";
    const chance = v.kev ? "Being exploited" : v.epss === null ? "No estimate" : v.epss < 0.001 ? "Under 0.1%" : `${(v.epss * 100).toFixed(1)}%`;
    return el("tr", {}, el("td", {}, link(v.url, v.id)),
      el("td", {}, el("span", { class: `sev ${sev}` }, v.severity ? sev[0].toUpperCase() + sev.slice(1) : "Not rated")),
      el("td", { class: "what" }, v.summary || "No description given"),
      el("td", {}, v.packages.slice(0, 2).join(", ") + (v.packages.length > 2 ? ` and ${v.packages.length - 2} more` : "")),
      el("td", { class: "n" }, chance), el("td", {}, v.fix ? "Yes" : "None listed"));
  };
  $("flaws").append(...p.flaws.slice(0, FIRST).map(row));
  if (p.flaws.length > FIRST) {
    $("more").hidden = false;
    $("more").textContent = `Show all ${p.flaws.length}`;
    $("more").onclick = () => { $("flaws").append(...p.flaws.slice(FIRST).map(row)); $("more").hidden = true; $("flawsbox").focus({ preventScroll: true }); };
  }
}

function practices(p) {
  if (!p.practices) { $("practicesbox").hidden = true; return; }
  $("practicesnote").textContent = `OpenSSF Scorecard checks out of 10, from ${day(p.practices.date)}. Higher is better here.`;
  $("practices").append(...p.practices.checks.map((c) => el("li", {}, c.name, el("b", {}, c.score < 0 ? "Not checked" : `${c.score} of 10`))));
}

function render(p) {
  document.title = `${p.name} | Cyber Risk Briefing`;
  showDate(p.scanned, !p.requested);
  $("name").textContent = p.name;
  $("about").append(p.version ? `Version ${p.version.replace(/^v/, "")}, from ` : "From ", link(`https://github.com/${p.repo}`, p.repo),
    p.installs_from ? `. Package list from ${day(p.installs_from)}, because today's couldn't be worked out` : "",
    p.last_commit ? `. Last code change ${day(p.last_commit)}.` : ".");
  if (p.requested) {
    $("basis").hidden = false;
    $("basis").textContent = p.source ? `Scanned on request, using ${p.source.label}.` : "Scanned on request. What it installs couldn't be worked out.";
    if (p.source?.kind === "files") $("basis").textContent += " That includes any used only for tests and examples, so the score may be too high.";
  }
  ruler(p);
  let conf = p.score === null ? "No single score yet, because sources disagree or data is missing."
    : `${p.confidence} confidence in the data behind this score.`;
  if (p.change !== null) conf += p.change === 0 ? " No change in a week." : ` ${p.change > 0 ? "Up" : "Down"} ${Math.abs(p.change)} in a week.`;
  $("confidence").textContent = conf;
  writeup(p);
  $("report").href += `?title=${encodeURIComponent(`Mistake in the ${p.name} briefing`)}`;
  risks(p); business(p); parts(p); flaws(p); practices(p);
  $("page").hidden = false;
}

function waiting(text, button) {
  $("wait").hidden = false;
  $("waitname").textContent = requested;
  $("waittext").textContent = text;
  $("again").hidden = !button;
  $("again").textContent = button ?? "";
}

/** Follow a requested scan until it is done. The address can be shared or reopened at any time. */
async function follow() {
  let row;
  try { row = await look(requested); } catch {
    waiting("The scan's progress didn't load. Trying again shortly.");
    return setTimeout(follow, EVERY);
  }
  if (row.state === "done") {
    $("wait").hidden = true;
    return render(row.page);
  }
  if (row.state === "queued") {
    const minutes = Math.floor((Date.now() - row.at) / 60_000);
    waiting(`Scanning. This usually takes a few minutes${minutes ? `, and it has been ${minutes} so far` : ""}. This page updates by itself, or you can come back to this address later.`);
    return setTimeout(follow, EVERY);
  }
  waiting(row.state === "failed" ? "The scan didn't finish. This can happen with very large repos or when a data source is down."
    : "There is no recent scan of this repo.", row.state === "failed" ? "Try again" : "Scan it");
}

$("again").onclick = async () => {
  $("again").disabled = true;
  const got = await ask(requested);
  $("again").disabled = false;
  if (got.error) waiting(message(got.error), $("again").textContent);
  else follow();
};

if (requested) {
  document.title = `${requested} | Cyber Risk Briefing`;
  follow();
} else if (/^[a-z0-9._-]+__[a-z0-9._-]+$/.test(slug)) {
  load(`/data/projects/${slug}.json`).then(render).catch((e) => notice(e.message === "404"
    ? "There is no briefing for that project. Choose one from the full list." : "The briefing didn't load. Check your connection and reload the page."));
} else notice("Choose a project from the full list to see its briefing.");
