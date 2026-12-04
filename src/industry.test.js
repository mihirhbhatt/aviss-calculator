import { test } from "node:test";
import assert from "node:assert/strict";
import { initialIndustryState, calculateIndustry, aiMetrics, profiles } from "./industry.js";

test("industry defaults match the reference model's general profile", () => {
  const result = calculateIndustry(initialIndustryState());
  assert.equal(result.score, 3.6);
  assert.ok(Math.abs(result.base - 0.47287625) < 1e-10);
  assert.ok(Math.abs(result.ai - 5.555555555555555) < 1e-10);
  assert.equal(result.impact, 0.55);
  assert.equal(result.temporal, 1);
});

test("subcategory, complexity and temporal selections affect the score", () => {
  const state = initialIndustryState();
  state.ai.MR[0] = 0.9;
  state.complexity = 1;
  state.temporal.E = "U";
  state.temporal.RL = "O";
  const result = calculateIndustry(state);
  assert.ok(Math.abs(result.metricScores.MR - 0.6333333333333333) < 1e-10);
  assert.ok(Math.abs(result.temporal - 0.95) < 1e-10);
  assert.equal(result.score, 2.5);
});

test("profiles weight components and high-risk inputs increase the score", () => {
  const state = initialIndustryState();
  const general = calculateIndustry(state).score;
  state.profile = 1;
  state.mitigation = profiles[1].mitigation[1];
  assert.notEqual(calculateIndustry(state).score, general);
  state.profile = 3;
  state.mitigation = 1.5;
  for (const [code] of aiMetrics) state.ai[code].fill(0.9);
  for (const code of Object.keys(state.impact)) state.impact[code] = 1;
  assert.equal(calculateIndustry(state).score, 7.3);
});
