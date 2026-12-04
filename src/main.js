import { CVSS40 } from "@pandatix/js-cvss";
import { metrics, factors, scenarios, initialState, cvssVector, agenticVector, calculate, factorProfilePoints } from "./scoring.js";
import { profiles, industryBase, aiMetrics, aiOptions, impactOptions, impactMetrics, temporalMetrics, complexityOptions, initialIndustryState, calculateIndustry } from "./industry.js";
import logo from "./aimonk2.jpeg";
import "./style.css";

let state = initialState();
let industryState = initialIndustryState();
let model = "agentic";
const app = document.querySelector("#app");

const icon = `<svg viewBox="0 0 24 24" fill="none" aria-hidden="true"><path d="M12 2.5 20 6v5.5c0 4.8-3.1 8.3-8 10-4.9-1.7-8-5.2-8-10V6l8-3.5Z" stroke="currentColor" stroke-width="1.7"/><path d="m8.5 12 2.3 2.3 4.7-5" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round"/></svg>`;
const choices = (type, code, options, value, groupLabel = code) => `<div class="choices" role="group" aria-label="${groupLabel}">${options.map(([key, label]) => `<button type="button" class="choice ${String(key) === String(value) ? "active" : ""}" data-type="${type}" data-code="${code}" data-value="${key}" aria-pressed="${String(key) === String(value)}">${label}</button>`).join("")}</div>`;

function factorProfile() {
  const values = factors.map(([code]) => state.factors[code]);
  const axes = factorProfilePoints(values.map(() => 1));
  const labels = factorProfilePoints(values.map(() => 1), 116);
  const points = factorProfilePoints(values);
  const polygon = coordinates => coordinates.map(({ x, y }) => `${x.toFixed(2)},${y.toFixed(2)}`).join(" ");
  const description = factors.map(([code, name], index) => `${name} (${code}): ${values[index].toFixed(1)}`).join("; ");
  return `<div class="card profile-card">
    <div class="side-title"><span>◈</span> Agentic factor profile</div>
    <p>Each axis shows a factor from 0 to 1.</p>
    <svg class="profile-chart" viewBox="0 0 280 280" role="img" aria-labelledby="profile-title profile-description">
      <title id="profile-title">Agentic factor profile</title><desc id="profile-description">${description}</desc>
      ${[0.25, 0.5, 0.75, 1].map(level => `<polygon class="profile-grid" points="${polygon(factorProfilePoints(values.map(() => level)))}"/>`).join("")}
      ${axes.map(({ x, y }) => `<line class="profile-grid" x1="140" y1="140" x2="${x.toFixed(2)}" y2="${y.toFixed(2)}"/>`).join("")}
      <polygon class="profile-area" points="${polygon(points)}"/>
      ${points.map(({ x, y }, index) => values[index] > 0 ? `<circle class="profile-point" cx="${x.toFixed(2)}" cy="${y.toFixed(2)}" r="3"><title>${factors[index][1]}: ${values[index].toFixed(1)}</title></circle>` : "").join("")}
      ${labels.map(({ x, y }, index) => `<text x="${x.toFixed(2)}" y="${y.toFixed(2)}" text-anchor="middle" dominant-baseline="middle">${factors[index][0]}</text>`).join("")}
    </svg>
    <div class="profile-scale">None 0 · Partial 0.5 · Full 1</div>
  </div>`;
}

function industryForm(result) {
  const profile = profiles[industryState.profile];
  const row = (name, code, type, options, value) => `<div class="metric-row"><div class="metric-name">${name} <span>${code}</span></div>${choices(type, code, options, value, `${name} (${code})`)}</div>`;
  return `
    <section class="card"><div class="card-heading"><div class="step-icon">02</div><div><h3>Industry profile</h3><p>Choose the weighting and mitigation scale for your assessment.</p></div></div>
      <div class="details-grid"><label>Industry<select id="industry-profile">${profiles.map((item, index) => `<option value="${index}" ${industryState.profile === index ? "selected" : ""}>${item.name}</option>`).join("")}</select></label></div>
      <div class="hint">Base ${profile.weights[0]} · AI-specific ${profile.weights[1]} · Impact ${profile.weights[2]}. Changing profiles resets the mitigation selection.</div>
    </section>
    <section class="card"><div class="card-heading"><div class="step-icon">03</div><div><h3>Base metrics</h3><p>Traditional exploitability inputs for the industry model; these are not CVSS v4.0 scores.</p></div></div>
      ${industryBase.map(({ name, code, options }) => row(name, code, "industry-base", options, industryState.base[code])).join("")}
    </section>
    <section class="card"><div class="card-heading"><div class="step-icon">04</div><div><h3>AI-specific metrics</h3><p>Score 39 sub-categories. Higher values indicate greater risk.</p></div></div>
      <div class="hint industry-hint">Critical 0.90 · High 0.70 · Medium 0.50 · Low 0.20 · None 0.00</div>
      ${aiMetrics.map(([code, name, categories]) => `<div class="industry-group"><div class="group-title"><span>${code} · ${name}</span><i></i><strong>${result.metricScores[code].toFixed(3)}</strong></div>${categories.map((category, index) => row(category, `${code}:${index}`, "industry-ai", aiOptions, industryState.ai[code][index])).join("")}</div>`).join("")}
      <div class="industry-group">${row("Model complexity", "complexity", "industry-complexity", complexityOptions, industryState.complexity)}</div>
    </section>
    <section class="card"><div class="card-heading"><div class="step-icon">05</div><div><h3>Impact metrics</h3><p>Consider the consequences of successful exploitation.</p></div></div>
      ${impactMetrics.map(([code, name]) => row(name, code, "industry-impact", impactOptions, industryState.impact[code])).join("")}
    </section>
    <section class="card"><div class="card-heading"><div class="step-icon">06</div><div><h3>Temporal metrics</h3><p>Capture exploit maturity, remediation and confidence.</p></div></div>
      ${temporalMetrics.map(({ code, name, options }) => row(name, code, "industry-temporal", options, industryState.temporal[code])).join("")}
    </section>
    <section class="card"><div class="card-heading"><div class="step-icon">07</div><div><h3>Mitigation</h3><p>Select the multiplier for the ${profile.name} profile. 1.00 represents strong mitigation; higher values indicate weaker mitigation.</p></div></div>
      ${choices("industry-mitigation", "mitigation", profile.mitigation.map(value => [value, value.toFixed(2)]), industryState.mitigation)}
    </section>`;
}

function industryResult(result) {
  const profile = profiles[industryState.profile];
  const [w1, w2, w3] = profile.weights;
  return `<div class="result-card"><div class="result-topline"><span>INDUSTRY ASSESSMENT</span><span class="live-dot">● &nbsp; LIVE</span></div><div class="report-name"></div>
    <div class="score-main"><div><div class="score-label">INDUSTRY V4 SCORE</div><div class="score-number">${result.score.toFixed(1)}<small> / 10</small></div><span class="severity ${result.severity.toLowerCase()}">${result.severity.toUpperCase()} RISK</span></div><div class="score-ring" style="--progress:${result.score * 10}%"><div>${icon}</div></div></div>
    <div class="formula">${profile.name} · [(${w1} × ${result.base.toFixed(3)}) + (${w2} × ${result.ai.toFixed(3)}) + (${w3} × ${result.impact.toFixed(3)})] × ${result.temporal.toFixed(3)} × ${industryState.mitigation.toFixed(2)}</div>
    <div class="industry-results">${[["Base", result.base], ["AI-specific", result.ai], ["Impact", result.impact], ["Temporal", result.temporal]].map(([label, value]) => `<div><span>${label}</span><strong>${value.toFixed(2)}</strong></div>`).join("")}</div></div>`;
}

function heroVisualization(agenticResult, industryResultValues) {
  const isAgentic = model === "agentic";
  const result = isAgentic ? agenticResult : industryResultValues;
  const entries = isAgentic
    ? factors.map(([code, name]) => ({ code, name, value: state.factors[code], max: 1 }))
    : aiMetrics.map(([code, name]) => ({ code, name, value: industryResultValues.metricScores[code], max: 0.9 }));
  const positions = factorProfilePoints(entries.map(() => 1), 92);
  const labels = factorProfilePoints(entries.map(() => 1), 111);
  const description = entries.map(({ code, name, value, max }) => `${name} (${code}): ${value.toFixed(2)} out of ${max.toFixed(2)}`).join("; ");
  return `<div class="hero-art">
    <svg class="risk-globe" viewBox="0 0 280 280" role="img" aria-labelledby="globe-title globe-description">
      <title id="globe-title">Current ${isAgentic ? "agentic" : "industry"} assessment profile</title>
      <desc id="globe-description">Score ${result.score.toFixed(1)} out of 10, ${result.severity} risk. ${description}. Factor positions are not geographic locations.</desc>
      <defs><radialGradient id="globe-surface" cx="38%" cy="28%" r="70%"><stop offset="0" stop-color="#1b7083"/><stop offset=".55" stop-color="#0b3948"/><stop offset="1" stop-color="#10212a"/></radialGradient></defs>
      <circle class="globe-halo" cx="140" cy="140" r="101"/>
      <circle class="globe-surface" cx="140" cy="140" r="90"/>
      <g class="globe-grid">
        <ellipse cx="140" cy="140" rx="90" ry="30"/><ellipse cx="140" cy="140" rx="90" ry="60"/>
        <ellipse cx="140" cy="140" rx="30" ry="90"/><ellipse cx="140" cy="140" rx="60" ry="90"/>
        <line x1="50" y1="140" x2="230" y2="140"/><line x1="140" y1="50" x2="140" y2="230"/>
      </g>
      <ellipse class="globe-orbit" cx="140" cy="140" rx="119" ry="103"/>
      ${positions.map(({ x, y }, index) => {
        const entry = entries[index];
        const intensity = entry.value / entry.max;
        return `<circle class="globe-marker" cx="${x.toFixed(2)}" cy="${y.toFixed(2)}" r="${(2.5 + intensity * 3).toFixed(2)}" opacity="${(0.35 + intensity * 0.65).toFixed(2)}"><title>${entry.name}: ${entry.value.toFixed(2)} / ${entry.max.toFixed(2)}</title></circle>`;
      }).join("")}
      ${labels.map(({ x, y }, index) => `<text class="globe-label" x="${x.toFixed(2)}" y="${y.toFixed(2)}" text-anchor="middle" dominant-baseline="middle">${entries[index].code}</text>`).join("")}
      <text class="globe-score-label" x="140" y="126" text-anchor="middle">CURRENT SCORE</text>
      <text class="globe-score" x="140" y="157" text-anchor="middle">${result.score.toFixed(1)}<tspan class="globe-score-max"> / 10</tspan></text>
      <text class="globe-severity" x="140" y="178" text-anchor="middle">${result.severity.toUpperCase()} RISK</text>
    </svg>
    <div class="globe-caption">LIVE FACTOR PROFILE · NOT GEOGRAPHIC</div>
  </div>`;
}

function render() {
  const glossaryOpen = document.querySelector("#scoring-guide-details")?.open ?? false;
  const vector = cvssVector(state);
  const base = new CVSS40(vector).Score();
  const result = calculate(base, factors.map(([code]) => state.factors[code]), state.threat);
  const total = result.base + result.aars;
  const traditional = total ? Math.round(result.base / total * 100) : 0;
  const color = result.severity.toLowerCase();
  const industryResultValues = calculateIndustry(industryState);
  app.innerHTML = `
    <header class="topbar"><div class="topbar-inner">
      <a class="brand" href="#" aria-label="Agentic Risk Studio home"><img class="brand-logo" src="${logo}" alt=""><span>agentic<span class="brand-accent">risk</span><small>STUDIO</small></span></a>
      <nav><a class="nav-active" href="#calculator">Calculator</a><a href="#methodology">Methodology</a><a href="https://aivss.owasp.org/" target="_blank" rel="noopener noreferrer">OWASP project ↗</a></nav>
    </div></header>
    <main>
      <section class="hero"><div class="hero-copy">
        <div class="eyebrow"><span class="spark">✳</span> AI SECURITY ASSESSMENT <span class="eyebrow-line"></span> SCORING MODELS</div>
        <h1>Understand risk. <span>Secure what’s next.</span></h1>
        <p>Assess vulnerabilities in agentic AI systems with a clear, practical view of traditional and agent-specific risk.</p>
        <div class="hero-tags"><a class="start-assessment" href="#calculator">Start assessment ↓</a>${model === "agentic" ? `<span>✦ &nbsp; CVSS v4.0 base</span><span>◈ &nbsp; 10 agentic factors</span>` : `<span>✦ &nbsp; 7 industry profiles</span><span>◈ &nbsp; 9 AI metrics</span>`}<span>◉ &nbsp; Runs locally</span></div>
      </div>${heroVisualization(result, industryResultValues)}</section>
      <section class="scoring-guide" aria-labelledby="scoring-guide-title">
        <details id="scoring-guide-details" ${glossaryOpen ? "open" : ""}>
        <summary><div><div class="section-kicker">A QUICK GUIDE</div><h2 id="scoring-guide-title">Understanding the terminology</h2></div></summary>
        <p>AI agents can act independently, use tools, retain information, and interact with other agents. This calculator combines a traditional CVSS base with agentic factors to help explore those additional risks. Choose an illustrative scenario or assess your own finding, then export the results. Learn more about the <a href="https://aivss.owasp.org/" target="_blank" rel="noopener noreferrer">OWASP AIVSS project ↗</a>.</p>
        <div class="glossary-wrap"><table class="glossary">
          <caption>Scoring terms used in this calculator's legacy AARS model</caption>
          <thead><tr><th scope="col">Term</th><th scope="col">Meaning</th><th scope="col">In this calculator</th></tr></thead>
          <tbody>
            <tr><th scope="row">AIVSS</th><td>AI Vulnerability Scoring System</td><td>The calculated score, from 0 to 10.</td></tr>
            <tr><th scope="row">CVSS</th><td>Common Vulnerability Scoring System</td><td>The CVSS v4.0 base score measures traditional vulnerability severity.</td></tr>
            <tr><th scope="row">AARS</th><td>Agentic AI Risk Score</td><td>The sum of the ten agentic factors, from 0 to 10.</td></tr>
            <tr><th scope="row">AARF</th><td>Agentic AI Risk Factor</td><td>Each factor contributes 0, 0.5, or 1 to AARS.</td></tr>
            <tr><th scope="row">ThM</th><td>Threat Multiplier</td><td>Adjusts the result based on exploitation evidence.</td></tr>
          </tbody>
        </table></div>
        </details>
      </section>
      <section class="workspace" id="calculator"><div class="workspace-heading"><div><div class="section-kicker">ASSESSMENT WORKSPACE</div><h2>AI risk calculator</h2><p>Configure your assessment and see your score update in real time.</p></div><div class="workspace-badge"><span></span> LIVE CALCULATION</div></div>
      <div class="model-selector" role="group" aria-label="Scoring model"><button type="button" data-model="agentic" aria-pressed="${model === "agentic"}">Agentic (AARS)</button><button type="button" data-model="industry" aria-pressed="${model === "industry"}">Industry (V4)</button></div>
      <div class="notice"><strong>About these models</strong> These are reference-style AARS and industry calculations, not the current OWASP AIVSS 1.0 method. <a href="https://aivss.owasp.org/calculator/" target="_blank" rel="noopener noreferrer">Open the current OWASP calculator ↗</a></div>
      <div class="layout"><div class="form-column">
        <section class="card assessment"><div class="card-heading"><div class="step-icon">01</div><div><h3>Assessment details</h3><p>Set the context for your assessment.</p></div></div>
          <div class="details-grid"><label>Assessment name <span>OPTIONAL</span><input id="assessment-name" placeholder="e.g. Customer support agent" maxlength="160"></label>
          ${model === "agentic" ? `<label>Example scenario <span>OPTIONAL</span><select id="scenario"><option value="">Start from scratch</option>${scenarios.map(([name], index) => `<option value="${index}" ${state.scenario === String(index) ? "selected" : ""}>${String(index + 1).padStart(2, "0")} · ${name}</option>`).join("")}</select></label>` : ""}</div>
          ${model === "agentic" ? `<div class="hint">ⓘ &nbsp; Examples provide illustrative factor settings only. Review all metrics for your system.</div>` : ""}
        </section>
        ${model === "industry" ? industryForm(industryResultValues) : `
        <section class="card"><div class="card-heading"><div class="step-icon">02</div><div><h3>CVSS v4.0 base metrics</h3><p>Define how the vulnerability can be exploited and its impact.</p></div><span class="heading-tag">TRADITIONAL RISK</span></div>
          ${["Exploitability", "Vulnerable system", "Subsequent system"].map(group => `<div class="metric-group"><div class="group-title"><span>${group}</span><i></i></div>${metrics.filter(m => m.group === group).map(m => `<div class="metric-row"><div class="metric-name">${m.name} <span>${m.code}</span></div>${choices("cvss", m.code, m.options, state.cvss[m.code])}</div>`).join("")}</div>`).join("")}
        </section>
        <section class="card"><div class="card-heading"><div class="step-icon">03</div><div><h3>Agentic risk factors</h3><p>Consider the capabilities that can amplify the impact.</p></div><span class="heading-tag">AI-SPECIFIC</span></div>
          <div class="factor-list">${factors.map(([code, name, description]) => `<div class="factor-row"><div><div class="metric-name">${name} <span>${code}</span></div><p>${description}</p></div>${choices("factor", code, [[0, "None"], [0.5, "Partial"], [1, "Full"]], state.factors[code])}</div>`).join("")}</div>
          <div class="subtotal"><span>AGENTIC RISK SUBTOTAL</span><strong>${result.aars.toFixed(1)} <small>/ 10.0</small></strong></div>
        </section>
        <section class="card"><div class="card-heading"><div class="step-icon">04</div><div><h3>Threat multiplier</h3><p>Adjust for evidence of real-world exploitation.</p></div></div>
          ${choices("threat", "ThM", [[1, "Active · 1.00"], [0.97, "Proof of concept · 0.97"], [0.91, "Unreported · 0.91"]], state.threat)}
        </section>`}
      </div><aside class="results" aria-label="Assessment results">
        ${model === "industry" ? industryResult(industryResultValues) : `
        <div class="result-card"><div class="result-topline"><span>ASSESSMENT RESULT</span><span class="live-dot">● &nbsp; LIVE</span></div><div class="report-name"></div><div class="score-main"><div><div class="score-label">AIVSS SCORE</div><div class="score-number">${result.score.toFixed(1)}<small> / 10</small></div><span class="severity ${color}">${result.severity.toUpperCase()} RISK</span></div><div class="score-ring ${color}" style="--progress:${result.score * 10}%"><div>${icon}</div></div></div>
          <div class="formula">(${result.base.toFixed(1)} + ${result.aars.toFixed(1)}) / 2 × ${state.threat.toFixed(2)}</div>
          <div class="score-split"><div><span>CVSS BASE</span><strong>${result.base.toFixed(1)}</strong><small>Traditional risk</small></div><div><span>AARS</span><strong>${result.aars.toFixed(1)}</strong><small>Agentic risk</small></div></div>
          <div class="distribution"><div><strong>Risk distribution</strong><span>Relative contribution</span></div><div class="bar"><span style="width:${traditional}%"></span></div><div class="legend"><span><i></i> Traditional ${traditional}%</span><span><i></i> Agentic ${total ? 100 - traditional : 0}%</span></div></div>
        </div>
        ${factorProfile()}
        <div class="card vector-card"><div class="side-title"><span>⌘</span> Score vectors</div><div class="vector-label">CVSS v4.0 <button type="button" data-copy="cvss">Copy</button></div><code>${vector}</code><p class="cvss-note">The CVSS 4.0 base is calculated with a third-party implementation. Verify the vector in the <a href="https://www.first.org/cvss/calculator/4.0" target="_blank" rel="noopener noreferrer">FIRST calculator ↗</a> for an authoritative score.</p><div class="vector-label">LEGACY AARS <button type="button" data-copy="aivss">Copy</button></div><code>${agenticVector(state)}</code><div class="copy-status" role="status" aria-live="polite"></div></div>`}
        <div class="card report-card"><div class="side-title"><span>⇩</span> Export assessment</div><p>Keep a record of your inputs and results.</p><div class="export-buttons"><button data-export="json">↓ &nbsp; JSON</button><button data-export="csv">↓ &nbsp; CSV</button><button data-export="print">⎙ &nbsp; Print / PDF</button></div><button class="reset" data-reset>↺ &nbsp; Reset assessment</button></div>
        <div class="privacy-note">◇ <span><strong>Your assessment stays yours.</strong><br>Inputs and calculations stay in this browser.</span></div>
      </aside></div></section>
      <section id="methodology" class="method"><div><div class="section-kicker">THE METHODOLOGY</div><h2>Making sense of the score</h2><p>The agentic model combines a CVSS v4.0 base score and ten agentic factors. The industry model uses separate base, AI-specific, impact, temporal and mitigation inputs, with weights determined by the selected profile.</p></div><div class="method-formula"><span>REFERENCE-STYLE FORMULAS</span><strong>Agentic: ((CVSS base + AARS) / 2) × threat multiplier</strong><strong>Industry: (w1 × base + w2 × AI + w3 × impact) × temporal × mitigation</strong><p>For assessment guidance, not certification. These models are not current OWASP AIVSS 1.0.</p></div></section>
    </main><footer><div><span class="footer-brand"><img class="footer-logo" src="${logo}" alt=""> agentic<span>risk</span></span><p>Helping teams make sense of AI security risk.</p></div><div>Independent tool · Not affiliated with OWASP<br><a href="https://www.first.org/cvss/calculator/4.0" target="_blank" rel="noopener noreferrer">FIRST CVSS calculator ↗</a> &nbsp; · &nbsp; <a href="https://aivss.owasp.org/" target="_blank" rel="noopener noreferrer">OWASP AIVSS ↗</a></div></footer>`;
  document.querySelector("#assessment-name").value = state.name;
  document.querySelector(".report-name").textContent = state.name;
}

function report() {
  if (model === "industry") {
    return {
      model: "Reference-style industry V4; not current OWASP AIVSS 1.0",
      assessment: state.name,
      profile: profiles[industryState.profile].name,
      weights: profiles[industryState.profile].weights,
      ...calculateIndustry(industryState),
      baseMetrics: industryState.base,
      aiSubcategories: Object.fromEntries(aiMetrics.map(([code, , categories]) => [
        code, Object.fromEntries(categories.map((name, index) => [name, industryState.ai[code][index]]))
      ])),
      complexity: industryState.complexity,
      impactMetrics: industryState.impact,
      temporalMetrics: industryState.temporal,
      mitigation: industryState.mitigation
    };
  }
  const vector = cvssVector(state);
  return {
    model: "Reference legacy AARS; not current OWASP AIVSS 1.0",
    assessment: state.name,
    scenario: state.scenario === "" ? "Custom" : scenarios[Number(state.scenario)][0],
    cvssVector: vector,
    agenticVector: agenticVector(state),
    ...calculate(new CVSS40(vector).Score(), factors.map(([code]) => state.factors[code]), state.threat),
    threatMultiplier: state.threat,
    cvssMetrics: state.cvss,
    agenticFactors: state.factors
  };
}

function download(content, type, filename) {
  const url = URL.createObjectURL(new Blob([content], { type }));
  const link = document.createElement("a");
  link.href = url;
  link.download = filename;
  link.click();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

app.addEventListener("input", event => {
  if (event.target.id === "assessment-name") {
    state.name = event.target.value;
    document.querySelector(".report-name").textContent = state.name;
  }
});

app.addEventListener("change", event => {
  if (event.target.id === "industry-profile") {
    industryState.profile = Number(event.target.value);
    industryState.mitigation = profiles[industryState.profile].mitigation[1];
    render();
    document.querySelector("#industry-profile").focus({ preventScroll: true });
    return;
  }
  if (event.target.id !== "scenario") return;
  state.scenario = event.target.value;
  factors.forEach(([code], index) => { state.factors[code] = state.scenario === "" ? 0 : scenarios[Number(state.scenario)][1][index]; });
  render();
});

app.addEventListener("click", async event => {
  const button = event.target.closest("button");
  if (!button) return;
  if (button.dataset.model) {
    model = button.dataset.model;
    render();
    document.querySelector(`[data-model="${model}"]`).focus({ preventScroll: true });
    return;
  }
  if (button.dataset.type === "cvss") state.cvss[button.dataset.code] = button.dataset.value;
  if (button.dataset.type === "factor") state.factors[button.dataset.code] = Number(button.dataset.value);
  if (button.dataset.type === "threat") state.threat = Number(button.dataset.value);
  if (button.dataset.type === "industry-base") industryState.base[button.dataset.code] = Number(button.dataset.value);
  if (button.dataset.type === "industry-ai") {
    const [code, index] = button.dataset.code.split(":");
    industryState.ai[code][Number(index)] = Number(button.dataset.value);
  }
  if (button.dataset.type === "industry-impact") industryState.impact[button.dataset.code] = Number(button.dataset.value);
  if (button.dataset.type === "industry-temporal") industryState.temporal[button.dataset.code] = button.dataset.value;
  if (button.dataset.type === "industry-complexity") industryState.complexity = Number(button.dataset.value);
  if (button.dataset.type === "industry-mitigation") industryState.mitigation = Number(button.dataset.value);
  if (button.dataset.reset !== undefined) {
    if (model === "industry") {
      industryState = initialIndustryState();
      state.name = "";
    } else state = initialState();
  }
  if (button.dataset.type || button.dataset.reset !== undefined) {
    const focus = { type: button.dataset.type, code: button.dataset.code, value: button.dataset.value };
    render();
    if (focus.type) document.querySelector(`[data-type="${focus.type}"][data-code="${focus.code}"][data-value="${focus.value}"]`)?.focus({ preventScroll: true });
    return;
  }
  if (button.dataset.copy) {
    const status = document.querySelector(".copy-status");
    try {
      await navigator.clipboard.writeText(button.dataset.copy === "cvss" ? cvssVector(state) : agenticVector(state));
      status.textContent = "Vector copied.";
    } catch {
      status.textContent = "Copy failed. Select and copy the vector manually.";
    }
  }
  if (button.dataset.export === "print") window.print();
  if (button.dataset.export === "json") download(JSON.stringify(report(), null, 2), "application/json", "aivss-assessment.json");
  if (button.dataset.export === "csv") {
    const data = report();
    const flatten = (value, prefix = "") => Object.entries(value).flatMap(([key, item]) => {
      const path = prefix ? `${prefix}.${key}` : key;
      return item !== null && typeof item === "object" ? flatten(item, path) : [[path, item]];
    });
    const entries = flatten(data);
    const csv = [["Field", "Value"], ...entries].map(row => row.map(value => {
      const text = String(value);
      const safe = /^[\t\r\n ]*[=+\-@]/.test(text) ? `'${text}` : text;
      return `"${safe.replace(/"/g, '""')}"`;
    }).join(",")).join("\r\n");
    download(csv, "text/csv;charset=utf-8", "aivss-assessment.csv");
  }
});

render();
