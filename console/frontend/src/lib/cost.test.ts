import { expect, it } from "vitest"

import { type Cost, series, ticks } from "./cost"

const cost = (...weeks: number[][]) =>
  ({
    weeks: ["2026-01-05", "2026-01-12"],
    repositories: weeks.map((w, i) => ({
      repository: `octo/r${i}`,
      weeks: w,
      cost_usd: w.reduce((a, b) => a + b, 0),
    })),
  }) as Cost

it("uses round steps that reach the highest week", () => {
  expect(ticks(0)).toEqual([0, 1])
  expect(ticks(14.3)).toEqual([0, 5, 10, 15])
  expect(ticks(20)).toEqual([0, 5, 10, 15, 20])
  expect(ticks(0.9).at(-1)).toBeGreaterThanOrEqual(0.9)
})

it("adds the smaller repositories up without losing money", () => {
  const found = series(cost([1, 1], [0, 0], [2, 0], [3, 3], [1, 2], [4, 0]))
  expect(found.map((s) => s.name)).toEqual(["r0", "r2", "r3", "2 others"])
  expect(found.at(-1)?.weeks).toEqual([5, 2])
})
