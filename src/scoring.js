export const metrics = [
  { group: "Exploitability", code: "AV", name: "Attack vector", options: [["N", "Network"], ["A", "Adjacent"], ["L", "Local"], ["P", "Physical"]], initial: "N" },
  { group: "Exploitability", code: "AC", name: "Attack complexity", options: [["L", "Low"], ["H", "High"]], initial: "L" },
  { group: "Exploitability", code: "AT", name: "Attack requirements", options: [["N", "None"], ["P", "Present"]], initial: "N" },
  { group: "Exploitability", code: "PR", name: "Privileges required", options: [["N", "None"], ["L", "Low"], ["H", "High"]], initial: "N" },
  { group: "Exploitability", code: "UI", name: "User interaction", options: [["N", "None"], ["P", "Passive"], ["A", "Active"]], initial: "N" },
  ...["Vulnerable system", "Subsequent system"].flatMap((group, index) =>
    ["Confidentiality", "Integrity", "Availability"].map((name, i) => ({
      group, name, code: `${index ? "S" : "V"}${["C", "I", "A"][i]}`,
      options: [["H", "High"], ["L", "Low"], ["N", "None"]], initial: index ? "N" : "H"
    }))
  )
];

export const factors = [
  ["AU", "Autonomy of action", "How independently the agent can act."],
  ["TU", "Tool use", "Access to external tools, APIs or commands."],
  ["MU", "Memory use", "Persistent information available across sessions."],
  ["DI", "Dynamic identity", "Ability to assume or delegate identities."],
  ["MA", "Multi-agent interactions", "Connections to other agents and trust boundaries."],
  ["ND", "Non-determinism", "Variation in actions for the same input."],
  ["SM", "Self-modification", "Ability to change its own behavior or configuration."],
  ["GP", "Goal-driven planning", "Independent decomposition and execution of goals."],
  ["CA", "Contextual awareness", "Exposure to external or untrusted context."],
  ["OR", "Opacity and reflexivity", "Difficulty inspecting and auditing decisions."]
];

export const scenarios = [
  ["Tool misuse", [1, 1, 0, 0.5, 0, 0.5, 0, 1, 0.5, 0.5]],
  ["Access control violation", [0.5, 1, 0, 1, 0.5, 0, 0, 0.5, 0.5, 0.5]],
  ["Cascading failures", [1, 0.5, 0.5, 0, 1, 1, 0, 1, 0.5, 0.5]],
  ["Multi-agent exploitation", [1, 1, 0.5, 0.5, 1, 0.5, 0, 1, 0.5, 0.5]],
  ["Identity impersonation", [0.5, 1, 0.5, 1, 0.5, 0.5, 0, 0.5, 0.5, 0.5]],
  ["Critical system interaction", [1, 1, 0, 0.5, 0.5, 0.5, 0, 1, 0.5, 0.5]],
  ["Memory and context manipulation", [0.5, 0.5, 1, 0, 0.5, 1, 0, 0.5, 1, 0.5]],
  ["Supply chain compromise", [0.5, 1, 0.5, 0.5, 0.5, 0.5, 0.5, 0.5, 0.5, 0.5]],
  ["Insufficient traceability", [0.5, 0.5, 0.5, 0.5, 0.5, 1, 0, 0.5, 0.5, 1]],
  ["Goal and instruction manipulation", [1, 1, 0.5, 0, 0.5, 1, 0.5, 1, 1, 1]]
];

export function initialState() {
  return {
    name: "", scenario: "", cvss: Object.fromEntries(metrics.map(m => [m.code, m.initial])),
    factors: Object.fromEntries(factors.map(([code]) => [code, 0])), threat: 0.97
  };
}

export function cvssVector(state) {
  return `CVSS:4.0/${metrics.map(({ code }) => `${code}:${state.cvss[code]}`).join("/")}`;
}

export function agenticVector(state) {
  const labels = { 0: "N", 0.5: "P", 1: "F" };
  return `AIVSS:1.0/${factors.map(([code]) => `${code}:${labels[state.factors[code]]}`).join("/")}/ThM:${state.threat.toFixed(2)}`;
}

export function factorProfilePoints(values, radius = 95) {
  return values.map((value, index) => {
    const angle = 2 * Math.PI * index / values.length - Math.PI / 2;
    return {
      x: 140 + radius * value * Math.cos(angle),
      y: 140 + radius * value * Math.sin(angle)
    };
  });
}

export function calculate(base, factorValues, threat) {
  const aars = factorValues.reduce((sum, value) => sum + value, 0);
  const score = Math.round(Math.min(10, ((base + aars) / 2) * threat) * 10) / 10;
  const severity = severityForScore(score);
  return { base, aars, score, severity };
}

export function severityForScore(score) {
  return score >= 9 ? "Critical" : score >= 7 ? "High" : score >= 4 ? "Medium" : score > 0 ? "Low" : "None";
}
