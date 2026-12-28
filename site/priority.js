// Business context: four yes/no answers set the impact, and impact with the risk band sets the deadline.
export const QUESTIONS = [
  ["internet", "Can it be reached from the internet?"],
  ["data", "Does it handle sensitive data?"],
  ["outage", "Would an outage stop your business?"],
  ["replace", "Would it be hard to replace?"],
];
const DEADLINES = {
  Critical: ["Act within 30 days", "Act now", "Act now"],
  High: ["Act within 60 days", "Act within 30 days", "Act now"],
  Moderate: ["Act within 90 days", "Act within 60 days", "Act within 30 days"],
  Low: ["Monitor", "Monitor", "Act within 90 days"],
};

export const bandOf = (score) => (score >= 75 ? "Critical" : score >= 50 ? "High" : score >= 25 ? "Moderate" : "Low");

export function verdict(range, answers) {
  const given = QUESTIONS.map(([k]) => answers[k]).filter((a) => a === true || a === false);
  if (given.length < QUESTIONS.length) return { left: QUESTIONS.length - given.length };
  const yes = given.filter(Boolean).length;
  const level = yes <= 1 ? 0 : yes === 2 ? 1 : 2;
  // An unsettled score is judged by its worst case.
  const band = bandOf(range[1]);
  return { left: 0, impact: ["low", "medium", "high"][level], band, deadline: DEADLINES[band][level] };
}
