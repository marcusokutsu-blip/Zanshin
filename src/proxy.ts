import { createServer, type IncomingMessage, type ServerResponse } from "node:http";
import { readFileSync } from "node:fs";
import { listenParts, parseConfig, resolveConfig, type ConfigOverrides } from "./config.ts";
import { emptyCaps } from "./credential.ts";
import { Gate } from "./gate.ts";
import { Kagome } from "./kagome.ts";
import { OniLedger } from "./oni.ts";
import { RateWindow } from "./rate.ts";
import { protect, ZanshinDenied } from "./wrap.ts";
import { sealForPeer, type HybridPublic } from "./hybrid.ts";
import { utf8 } from "./bytes.ts";

export type ProxyOptions = {
  listenHost?: string;
  listenPort?: number;
  /** Reverse-proxy target for relative requests. */
  upstream?: string;
  allow?: readonly string[];
  rateLimit?: number;
  windowMs?: number;
  /** Persisted ONI register. Omit it and the register dies with the process. */
  oniPath?: string;
  /** Persisted cryptographic bill of materials. */
  kagomePath?: string;
  /** When set, an outbound body is hybrid-sealed to this peer before it leaves the gate. */
  wrapPeer?: HybridPublic;
};

function headerMap(req: IncomingMessage): Headers {
  const headers = new Headers();
  for (const [key, value] of Object.entries(req.headers)) {
    if (value === undefined) continue;
    headers.set(key, Array.isArray(value) ? value.join(", ") : value);
  }
  return headers;
}

function remoteOf(req: IncomingMessage): string {
  const forwarded = req.headers["x-forwarded-for"];
  if (typeof forwarded === "string" && forwarded) return forwarded.split(",")[0]?.trim() || "local";
  return req.socket.remoteAddress ?? "local";
}

export async function startProxy(options: ProxyOptions = {}): Promise<{ url: string; close: () => Promise<void>; oni: OniLedger; kagome: Kagome }> {
  const host = options.listenHost ?? "127.0.0.1";
  const port = options.listenPort ?? 0;
  const upstream = options.upstream;
  const gate = new Gate();
  const caps = emptyCaps();
  caps.open = true;
  caps.send = true;
  const token = gate.issue("local", "proxy", caps, 0);
  const oni = options.oniPath ? OniLedger.open(options.oniPath) : new OniLedger();
  const kagome = new Kagome(options.kagomePath);
  const rate = new RateWindow(options.rateLimit ?? 30, options.windowMs ?? 10_000);
  const allow = [...(options.allow ?? [])];
  if (upstream) {
    try {
      allow.push(new URL(upstream).hostname);
    } catch {
      /* relative upstream is refused later */
    }
  }

  const server = createServer(async (req: IncomingMessage, res: ServerResponse) => {
    const absolute = req.url?.startsWith("http://") || req.url?.startsWith("https://");
    const url = absolute ? req.url! : `http://${req.headers.host ?? host}${req.url ?? "/"}`;
    const headers = headerMap(req);
    const chunks: Buffer[] = [];
    for await (const chunk of req) chunks.push(Buffer.from(chunk));
    const raw = Buffer.concat(chunks).toString("utf8");
    const body = req.method === "GET" || req.method === "HEAD" || raw.length === 0 ? undefined : raw;
    const rawTarget = (req.url ?? "").toLowerCase();
    if (
      rawTarget.includes("..") ||
      rawTarget.includes("\\") ||
      rawTarget.includes("%2e%2e") ||
      rawTarget.includes("%252e") ||
      rawTarget.includes("%5c") ||
      rawTarget.includes("%00")
    ) {
      res.statusCode = 403;
      res.setHeader("content-type", "text/plain;charset=UTF-8");
      res.end("resource is outside software you own");
      return;
    }
    const request = new Request(url, { method: req.method, headers, body });
    const guarded = protect(
      gate,
      {
        actorId: "proxy",
        token,
        allow,
        oni,
        kagome,
        rate,
        rateKey: () => remoteOf(req),
      },
      async (inner, ctx) => {
        if (absolute) return ctx.fetch(inner.url, { method: inner.method, headers: inner.headers, body });
        if (!upstream) return new Response("no upstream configured", { status: 502 });
        const inbound = new URL(inner.url);
        const target = new URL(inbound.pathname + inbound.search, upstream);
        let outbound: string | undefined = body;
        if (options.wrapPeer && body) {
          outbound = Buffer.from(sealForPeer(options.wrapPeer, utf8(body))).toString("base64");
          kagome.note({ name: "X25519+ML-KEM-768", primitive: "kem", state: "used", asset: target.hostname });
        }
        const headers = new Headers(inner.headers);
        headers.delete("content-length");
        headers.delete("transfer-encoding");
        headers.delete("host");
        return ctx.fetch(target, { method: inner.method, headers, body: outbound });
      },
    );
    let response: Response;
    try {
      response = await guarded(request);
    } catch (error) {
      const reason = error instanceof ZanshinDenied ? error.message : "denied";
      response = new Response(reason, { status: 403 });
    }
    res.statusCode = response.status;
    response.headers.forEach((value, key) => {
      if (key === "transfer-encoding" || key === "content-encoding") return;
      res.setHeader(key, value);
    });
    res.end(Buffer.from(await response.arrayBuffer()));
  });

  await new Promise<void>((resolve) => server.listen(port, host, resolve));
  const address = server.address();
  const bound = typeof address === "object" && address ? address.port : port;
  return {
    url: `http://${host}:${bound}`,
    oni,
    kagome,
    close: () =>
      new Promise((resolve, reject) => {
        server.close((error) => (error ? reject(error) : resolve()));
      }),
  };
}

export function configFromArgs(argv: string[]): { listenHost: string; listenPort: number; upstream?: string; allow: string[]; oniPath: string; rateLimit: number; windowMs: number } {
  const read = (name: string): string | undefined => {
    const index = argv.indexOf(name);
    return index === -1 ? undefined : argv[index + 1];
  };
  const file = read("--config");
  const flags: ConfigOverrides = {};
  const listen = read("--listen");
  if (listen) flags.listen = listen;
  const upstream = read("--upstream");
  if (upstream) flags.upstream = upstream;
  const allow = read("--allow");
  if (allow !== undefined) flags.allow = allow.split(",").map((item) => item.trim()).filter(Boolean);
  const oni = read("--oni");
  if (oni) flags.oni = oni;
  const resolved = resolveConfig(file ? parseConfig(readFileSync(file, "utf8")) : {}, flags);
  const parts = listenParts(resolved.listen);
  return {
    listenHost: parts.host,
    listenPort: parts.port,
    upstream: resolved.upstream,
    allow: resolved.allow,
    oniPath: resolved.oni,
    rateLimit: resolved.rateLimit,
    windowMs: resolved.windowMs,
  };
}

const invoked = process.argv[1]?.endsWith("proxy.ts") || process.argv[1]?.endsWith("proxy.js");
if (invoked) {
  const config = configFromArgs(process.argv);
  startProxy(config).then((proxy) => {
    process.stdout.write(`zanshin proxy ${proxy.url}\n`);
  });
}
