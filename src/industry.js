import { severityForScore } from "./scoring.js";

export const profiles = [
  { name: "General", weights: [0.30, 0.50, 0.20], mitigation: [1, 1.20, 1.35, 1.50] },
  { name: "Financial services", weights: [0.25, 0.60, 0.15], mitigation: [1, 1.10, 1.30] },
  { name: "Healthcare", weights: [0.20, 0.50, 0.30], mitigation: [1, 1.20, 1.40] },
  { name: "Critical infrastructure", weights: [0.35, 0.45, 0.20], mitigation: [1, 1.20, 1.40, 1.50] },
  { name: "Automotive / transportation", weights: [0.20, 0.45, 0.35], mitigation: [1, 1.20, 1.40, 1.50] },
  { name: "Legal / justice", weights: [0.20, 0.45, 0.35], mitigation: [1, 1.20, 1.40, 1.50] },
  { name: "Government / public sector", weights: [0.25, 0.50, 0.25], mitigation: [1, 1.15, 1.35, 1.50] }
];

export const industryBase = [
  { code: "AV", name: "Attack vector", options: [[0.85, "Network"], [0.62, "Adjacent"], [0.55, "Local"], [0.20, "Physical"]] },
  { code: "AC", name: "Attack complexity", options: [[0.77, "Low"], [0.44, "High"]] },
  { code: "PR", name: "Privileges required", options: [[0.85, "None"], [0.62, "Low"], [0.27, "High"]] },
  { code: "UI", name: "User interaction", options: [[0.85, "None"], [0.62, "Required"]] },
  { code: "S", name: "Scope", options: [[1, "Unchanged"], [1.50, "Changed"]] }
];

export const aiMetrics = [
  ["MR", "Model robustness", ["Evasion resistance", "Gradient masking", "Robustness certification"]],
  ["DS", "Data sensitivity", ["Data confidentiality", "Data integrity", "Data provenance"]],
  ["EI", "Ethical implications", ["Bias and discrimination", "Transparency and explainability", "Accountability", "Societal impact"]],
  ["DC", "Decision criticality", ["Safety-critical applications", "Financial impact", "Reputational damage", "Operational disruption"]],
  ["AD", "Adaptability", ["Continuous monitoring", "Retraining capabilities", "Threat intelligence integration", "Adversarial training"]],
  ["AA", "Adversarial attack surface", ["Model inversion", "Model extraction", "Membership inference"]],
  ["LL", "Lifecycle vulnerabilities", ["Development security", "Training security", "Deployment security", "Operational security"]],
  ["GV", "Governance and validation", ["Regulatory compliance", "Auditing", "Risk management", "Human oversight", "Ethical framework alignment"]],
  ["CS", "Cloud / LLM security", ["Prompt injection", "Data poisoning", "Sensitive data disclosure", "Model stealing", "Failure or malfunction", "Insecure supply chain", "Insecure apps or plugins", "Denial of service", "Loss of governance or compliance"]]
];

export const aiOptions = [[0.90, "Critical"], [0.70, "High"], [0.50, "Medium"], [0.20, "Low"], [0, "None"]];
export const impactOptions = [[0, "None"], [0.22, "Low"], [0.55, "Medium"], [0.85, "High"], [1, "Critical"]];
export const impactMetrics = [["C", "Confidentiality"], ["I", "Integrity"], ["A", "Availability"], ["SI", "Societal impact"]];
export const temporalMetrics = [
  { code: "E", name: "Exploitability", options: [["X", "Not defined", 1], ["U", "Unproven", 0.90], ["P", "Proof of concept", 0.95], ["F", "Functional", 1]] },
  { code: "RL", name: "Remediation level", options: [["X", "Not defined", 1], ["O", "Official fix", 0.95], ["T", "Temporary fix", 0.96], ["W", "Workaround", 0.97], ["U", "Unavailable", 1]] },
  { code: "RC", name: "Report confidence", options: [["X", "Not defined", 1], ["U", "Unknown", 0.92], ["R", "Reasonable", 0.96], ["C", "Confirmed", 1]] }
];
export const complexityOptions = [[1, "Simple"], [1.2, "Moderate"], [1.35, "Complex"], [1.5, "Highly complex"]];

export function initialIndustryState() {
  return {
    profile: 0,
    base: Object.fromEntries(industryBase.map(({ code, options }) => [code, options[0][0]])),
    ai: Object.fromEntries(aiMetrics.map(([code, , categories]) => [code, categories.map(() => 0.5)])),
    complexity: 1.5,
    impact: Object.fromEntries(impactMetrics.map(([code]) => [code, 0.55])),
    temporal: Object.fromEntries(temporalMetrics.map(({ code }) => [code, "X"])),
    mitigation: 1.2
  };
}

const mean = values => values.reduce((sum, value) => sum + value, 0) / values.length;

export function calculateIndustry(state) {
  const profile = profiles[state.profile];
  const base = Object.values(state.base).reduce((product, value) => product * value, 1);
  const metricScores = Object.fromEntries(aiMetrics.map(([code]) => [code, mean(state.ai[code])]));
  const ai = Math.min(10, mean(Object.values(metricScores)) * state.complexity / 1.35 * 10);
  const impact = mean(Object.values(state.impact));
  const temporal = mean(temporalMetrics.map(({ code, options }) => options.find(([key]) => key === state.temporal[code])[2]));
  const [w1, w2, w3] = profile.weights;
  const score = Math.round(Math.min(10, (w1 * base + w2 * ai + w3 * impact) * temporal * state.mitigation) * 10) / 10;
  return { score, severity: severityForScore(score), base, ai, impact, temporal, metricScores };
}
