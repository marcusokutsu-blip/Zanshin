export type ZanshinConfig = {
  listen: string;
  upstream?: string;
  allow: string[];
  oni: string;
  rateLimit: number;
  windowMs: number;
};

export type ConfigOverrides = {
  listen?: string;
  upstream?: string;
  allow?: string[];
  oni?: string;
  rateLimit?: number;
  windowMs?: number;
};

const DEFAULTS: ZanshinConfig = {
  listen: "127.0.0.1:8787",
  allow: [],
  oni: "oni.json",
  rateLimit: 30,
  windowMs: 10_000,
};

export function parseConfig(text: string): ConfigOverrides {
  const parsed = JSON.parse(text) as Record<string, unknown>;
  if (!parsed || Array.isArray(parsed) || typeof parsed !== "object") throw new Error("config rejected");
  const config: ConfigOverrides = {};
  if (parsed.listen !== undefined) {
    if (typeof parsed.listen !== "string" || !parsed.listen.includes(":")) throw new Error("listen rejected");
    config.listen = parsed.listen;
  }
  if (parsed.upstream !== undefined) {
    if (typeof parsed.upstream !== "string" || parsed.upstream.length === 0) throw new Error("upstream rejected");
    config.upstream = parsed.upstream;
  }
  if (parsed.allow !== undefined) {
    if (!Array.isArray(parsed.allow) || parsed.allow.some((item) => typeof item !== "string")) {
      throw new Error("allow rejected");
    }
    config.allow = parsed.allow;
  }
  if (parsed.oni !== undefined) {
    if (typeof parsed.oni !== "string" || parsed.oni.length === 0) throw new Error("oni rejected");
    config.oni = parsed.oni;
  }
  if (parsed.rateLimit !== undefined) {
    if (typeof parsed.rateLimit !== "number" || !Number.isInteger(parsed.rateLimit) || parsed.rateLimit < 1) {
      throw new Error("rateLimit rejected");
    }
    config.rateLimit = parsed.rateLimit;
  }
  if (parsed.windowMs !== undefined) {
    if (typeof parsed.windowMs !== "number" || !Number.isInteger(parsed.windowMs) || parsed.windowMs < 1) {
      throw new Error("windowMs rejected");
    }
    config.windowMs = parsed.windowMs;
  }
  return config;
}

/** File values, then flag overrides. The same object starts a hosted or a local proxy. */
export function resolveConfig(file: ConfigOverrides = {}, flags: ConfigOverrides = {}): ZanshinConfig {
  return {
    listen: flags.listen ?? file.listen ?? DEFAULTS.listen,
    upstream: flags.upstream ?? file.upstream,
    allow: flags.allow ?? file.allow ?? DEFAULTS.allow,
    oni: flags.oni ?? file.oni ?? DEFAULTS.oni,
    rateLimit: flags.rateLimit ?? file.rateLimit ?? DEFAULTS.rateLimit,
    windowMs: flags.windowMs ?? file.windowMs ?? DEFAULTS.windowMs,
  };
}

export function listenParts(listen: string): { host: string; port: number } {
  const split = listen.lastIndexOf(":");
  const host = listen.slice(0, split);
  const port = Number(listen.slice(split + 1));
  if (!host || !Number.isInteger(port) || port < 0 || port > 65535) throw new Error("listen rejected");
  return { host, port };
}
