import type { DailyCount } from "./generated/types.js";

const DAY = 24 * 60 * 60 * 1000;

/**
 * go-auth's daily counts with every UTC day from `from` to `to` present:
 * go-auth leaves out days without events, which a chart would otherwise
 * draw as missing. Dates keep go-auth's format (`2026-01-05T00:00:00Z`).
 * A range that does not parse returns the counts unchanged.
 */
export function fillDays(counts: readonly DailyCount[], range: { from: string; to: string }): DailyCount[] {
  const first = startOfDay(Date.parse(range.from));
  const last = startOfDay(Date.parse(range.to));
  if (Number.isNaN(first) || Number.isNaN(last)) return [...counts];
  const byDay = new Map<number, number>();
  for (const { date, count } of counts) {
    const day = startOfDay(Date.parse(date));
    if (!Number.isNaN(day)) byDay.set(day, (byDay.get(day) ?? 0) + count);
  }
  const days: DailyCount[] = [];
  for (let day = first; day <= last; day += DAY) {
    days.push({ date: new Date(day).toISOString().replace(".000Z", "Z"), count: byDay.get(day) ?? 0 });
  }
  return days;
}

function startOfDay(ms: number): number {
  return Number.isNaN(ms) ? NaN : ms - (((ms % DAY) + DAY) % DAY);
}
