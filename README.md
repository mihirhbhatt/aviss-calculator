# Agentic Risk Studio

A local, browser-based calculator inspired by the agentic AARS and industry V4 workflows of the referenced dashboard. Switch models without losing the other model's inputs.

## Run

Install dependencies with `npm install`, then run `npm run dev` and open the URL printed in the terminal. Run `npm test` and `npm run build` to validate the application.

Use **Start assessment** to jump to the calculator. Expand **Understanding the terminology** to see the scoring glossary.

The globe-inspired header visual shows the active model's score and factor values; its points do not represent geographic locations.

## Scoring and limitations

The calculator uses the reference dashboard's legacy AARS formula: `((CVSS v4.0 base + AARS) / 2) × threat multiplier`. AARS is the sum of ten factors scored 0, 0.5 or 1; the agentic factor profile plots those individual selections. The CVSS base is computed using `@pandatix/js-cvss`; verify its vector using the FIRST calculator for an authoritative score. Example scenarios are illustrative factor presets, not official OWASP profiles; adjust all inputs to the system being assessed.

The industry model uses its own five base inputs, nine AI metrics across 39 sub-categories, four impact inputs, three temporal inputs, a model complexity multiplier, and one of seven industry profiles. Each AI metric is the mean of its sub-categories. Following the reference dashboard's adaptation, the AI component is the mean of those nine metrics multiplied by complexity and normalized to 0–10 using 1.35 as the maximum. The industry formula is `(w1 × base + w2 × AI + w3 × impact) × temporal × mitigation`, capped at 10. Temporal and impact components are means. The industry base is not a CVSS v4.0 score. The referenced OWASP Python V4 calculator instead multiplies the nine AI metrics, so its outputs will differ.

Neither model is an implementation of the current OWASP AIVSS 1.0 release candidate. Consult the [current OWASP calculator](https://aivss.owasp.org/calculator/) and [FIRST CVSS calculator](https://www.first.org/cvss/calculator/4.0) for authoritative assessments. Results are assessment guidance, not certification.

Calculation and report generation happen in the browser. JSON and CSV reports contain the inputs and results; use Print / PDF for a printable summary.
