export class RateWindow {
  #hits = new Map<string, number[]>();
  readonly limit: number;
  readonly windowMs: number;

  constructor(limit: number, windowMs: number) {
    this.limit = limit;
    this.windowMs = windowMs;
  }

  hit(key: string, now = Date.now()): { count: number; exceeded: boolean } {
    const prev = (this.#hits.get(key) ?? []).filter((stamp) => now - stamp < this.windowMs);
    prev.push(now);
    this.#hits.set(key, prev);
    return { count: prev.length, exceeded: prev.length > this.limit };
  }
}
