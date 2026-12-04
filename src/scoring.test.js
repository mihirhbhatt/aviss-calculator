import { test } from "node:test";
import assert from "node:assert/strict";
import { initialState, cvssVector, agenticVector, calculate, factors, factorProfilePoints } from "./scoring.js";

test("defaults produce complete vectors", () => {
  const state = initialState();
  assert.equal(cvssVector(state), "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N");
  assert.equal(agenticVector(state), "AIVSS:1.0/AU:N/TU:N/MU:N/DI:N/MA:N/ND:N/SM:N/GP:N/CA:N/OR:N/ThM:0.97");
});

test("formula applies factor scores and threat multiplier", () => {
  assert.deepEqual(calculate(9.3, factors.map(() => 0), 0.97), { base: 9.3, aars: 0, score: 4.5, severity: "Medium" });
  assert.deepEqual(calculate(10, factors.map(() => 1), 1), { base: 10, aars: 10, score: 10, severity: "Critical" });
  assert.equal(calculate(0, factors.map(() => 0), 0.91).severity, "None");
});

test("severity uses rounded displayed score", () => {
  assert.equal(calculate(8, [0.1], 1).severity, "Medium");
  assert.equal(calculate(7.9, [], 1).severity, "Medium");
});

test("factor profile points reflect none, partial and full selections", () => {
  const values = factors.map(() => 0);
  values[0] = 1;
  values[5] = 0.5;
  const points = factorProfilePoints(values);
  assert.equal(points.length, 10);
  assert.ok(Math.abs(points[0].x - 140) < 1e-10);
  assert.equal(points[0].y, 45);
  assert.ok(Math.abs(points[5].x - 140) < 1e-10);
  assert.equal(points[5].y, 187.5);
  assert.deepEqual(points[1], { x: 140, y: 140 });
});
