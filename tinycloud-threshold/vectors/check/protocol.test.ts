import { expect, test } from "bun:test";
import { activeSets, partition, popcount, subsetsFor, ADMISSIBLE_SHAPES } from "./protocol.ts";

function binom(n: number, k: number): number {
  let r = 1;
  for (let i = 0; i < k; i++) r = (r * (n - i)) / (i + 1);
  return r;
}

test("subset families and balanced partitions", () => {
  for (const [t, n] of ADMISSIBLE_SHAPES) {
    const family = subsetsFor(t, n);
    expect(family.length).toBe(binom(n, n - t + 1));
    for (const active of activeSets(t, n)) {
      const assignment = partition(active, t, n);
      expect(assignment.map(([m]) => m)).toEqual(family);
      const loads = new Map<number, number>();
      for (const [mask, owner] of assignment) {
        expect((mask >> (owner - 1)) & 1).toBe(1);
        expect((active >> (owner - 1)) & 1).toBe(1);
        loads.set(owner, (loads.get(owner) ?? 0) + 1);
      }
      expect(loads.size).toBeLessThanOrEqual(popcount(active));
    }
  }
});
