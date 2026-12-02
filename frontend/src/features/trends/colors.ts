/** Categorical slots (validated `--series-n` tokens, T1.38), in fixed order. */
export const SERIES = Array.from({ length: 8 }, (_, i) => `var(--series-${i + 1})`);
const OVERFLOW = "var(--ink-faint)";

/** The colour of the n-th entity of a fixed list: never cycled, neutral past the eighth. */
export function seriesColor(index: number): string {
  return index >= 0 && index < SERIES.length ? SERIES[index] : OVERFLOW;
}
