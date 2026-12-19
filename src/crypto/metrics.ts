// ── Metrics Engine ───────────────────────────────────────────────────

export interface Metrics {
  keygenTimeMs: number;
  publicKeySizeBytes: number;
  privateKeySizeBytes: number;
  ciphertextSizeBytes: number;
  encryptTimeMs: number;
  open: { timeMs: number; envelopeBytes: number } | null;
}

export function emptyMetrics(): Metrics {
  return {
    keygenTimeMs: 0,
    publicKeySizeBytes: 0,
    privateKeySizeBytes: 0,
    ciphertextSizeBytes: 0,
    encryptTimeMs: 0,
    open: null,
  };
}

export async function measure<T>(fn: () => Promise<T>): Promise<{ result: T; timeMs: number }> {
  const start = performance.now();
  const result = await fn();
  const timeMs = performance.now() - start;
  return { result, timeMs };
}

/**
 * Time independent calls in one browser run and retain the last result.
 */
export async function measureAverage<T>(
  fn: () => Promise<T>,
  iterations: number
): Promise<{ result: T; timeMs: number; iterations: number; medianMs: number; minMs: number; maxMs: number }> {
  if (!Number.isInteger(iterations) || iterations < 1) throw new Error("iterations must be a positive integer");
  let result!: T;
  const samples: number[] = [];
  for (let i = 0; i < iterations; i++) {
    const sample = await measure(fn);
    result = sample.result;
    samples.push(sample.timeMs);
  }
  const timeMs = samples.reduce((total, sample) => total + sample, 0) / iterations;
  samples.sort((a, b) => a - b);
  const medianMs = (samples[Math.floor((iterations - 1) / 2)]! + samples[Math.floor(iterations / 2)]!) / 2;
  return { result, timeMs, iterations, medianMs, minMs: samples[0]!, maxMs: samples[iterations - 1]! };
}
