/** Parse a backtest shard "i/n" (default "0/1"); null unless 0 <= i < n. */
export function parseShard(
  shard: string | undefined,
): { shardIndex: number; shardCount: number } | null {
  const [index, count] = (shard ?? "0/1").split("/").map(Number);
  if (index === undefined || count === undefined) return null;
  if (!Number.isFinite(index) || !Number.isFinite(count)) return null;
  if (count === 0 || index >= count) return null;
  return { shardIndex: index, shardCount: count };
}
