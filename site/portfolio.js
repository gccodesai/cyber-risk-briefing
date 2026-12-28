import { $, el, load, notice, showDate, shown } from "./common.js";
import { address, ask, message, parseRepo } from "./request.js";

const BANDS = [
  ["Critical", "75 to 100", "None right now."],
  ["High", "50 to 74", "None right now."],
  ["Moderate", "25 to 49", "None right now."],
  ["Low", "0 to 24", "None right now."],
  ["Unknown", "Sources disagree or data is missing", null],
];
const WORDS = ["None", "One", "Two", "Three", "Four", "Five", "Six", "Seven", "Eight", "Nine", "Ten"];

export function headline(projects) {
  const n = projects.filter((p) => p.band === "High" || p.band === "Critical").length;
  const crit = projects.some((p) => p.band === "Critical");
  return `${WORDS[n] ?? n} of ${projects.length} open source AI projects ${n === 1 ? "carries" : "carry"} ${crit ? "high or critical" : "high"} risk`;
}

function item(p) {
  let why = p.driver;
  if (p.change) why += `. ${p.change > 0 ? "Up" : "Down"} ${Math.abs(p.change)} in a week`;
  return el("li", {}, el("a", { class: "item", href: `/project/?p=${encodeURIComponent(p.slug)}` },
    el("b", {}, p.name), el("span", { class: "score" }, shown(p)), el("span", { class: "why" }, why)));
}

function render(data) {
  showDate(data.scanned);
  $("headline").textContent = headline(data.projects);
  for (const [band, note, empty] of BANDS) {
    const list = data.projects.filter((p) => p.band === band);
    if (!list.length && !empty) continue;
    $("bands").append(el("section", { class: `band ${band.toLowerCase()}` },
      el("div", { class: "band-label" }, el("h2", {}, band === "Unknown" ? "Not settled" : band), el("p", {}, note)),
      list.length ? el("ul", { class: "items" }, ...list.map(item)) : el("p", { class: "none" }, empty)));
  }
  const moved = data.unstable;
  $("unstable").textContent = moved.length
    ? `The weights are a judgment: shifting one of them by 10 points can move ${moved.length === 1 ? "one project" : `${moved.length} projects`} (${moved.join(", ")}) to another band.`
    : "The weights are a judgment, but shifting any one of them by 10 points moves no project to another band.";
}

async function form(projects) {
  const on = await fetch("/api/scan").then((r) => r.json()).then((r) => r.on).catch(() => false);
  if (!on) return;
  $("ask").hidden = false;
  $("askform").onsubmit = async (e) => {
    e.preventDefault();
    const repo = parseRepo($("repo").value);
    $("askmsg").textContent = repo ? "" : message("name");
    $("repo").setAttribute("aria-invalid", String(!repo));
    if (!repo) return $("repo").focus();
    const listed = projects.find((p) => p.repo.toLowerCase() === repo.toLowerCase());
    if (listed) return location.assign(`/project/?p=${encodeURIComponent(listed.slug)}`);
    $("askbutton").disabled = true;
    const got = await ask(repo);
    $("askbutton").disabled = false;
    if (got.error) $("askmsg").textContent = message(got.error);
    else location.assign(address(repo));
  };
}

if (typeof document !== "undefined") {
  load("/data/portfolio.json").then((data) => { render(data); form(data.projects); }).catch(() => notice("The scores didn't load. Check your connection and reload the page."));
}
