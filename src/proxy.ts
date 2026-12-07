import { createServer, type IncomingMessage, type ServerResponse } from "node:http";
import { emptyCaps } from "./credential.ts";
import { Gate } from "./gate.ts";
import { OniLedger } from "./oni.ts";
import { RateWindow } from "./rate.ts";
import { protect, ZanshinDenied } from "./wrap.ts";

export type ProxyOptions = {
  listenHost?: string;
  listenPort?: number;
  /** Reverse-proxy target for relative requests. */
  upstream?: string;
  allow?: readonly string[];
  rateLimit?: number;
  windowMs?: number;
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

export async function startProxy(options: ProxyOptions = {}): Promise<{ url: string; close: () => Promise<void>; oni: OniLedger }> {
  const host = options.listenHost ?? "127.0.0.1";
  const port = options.listenPort ?? 0;
  const upstream = options.upstream;
  const gate = new Gate();
  const caps = emptyCaps();
  caps.open = true;
  caps.send = true;
  const token = gate.issue("local", "proxy", caps, 0);
  const oni = new OniLedger();
  const rate = new RateWindow(options.rateLimit ?? 30, options.windowMs ?? 10_000);

  const server = createServer(async (req: IncomingMessage, res: ServerResponse) => {
    const absolute = req.url?.startsWith("http://") || req.url?.startsWith("https://");
    const url = absolute ? req.url! : `http://${req.headers.host ?? host}${req.url ?? "/"}`;
    const headers = headerMap(req);
    const chunks: Buffer[] = [];
    for await (const chunk of req) chunks.push(Buffer.from(chunk));
    const raw = Buffer.concat(chunks).toString("utf8");
    const body = req.method === "GET" || req.method === "HEAD" || raw.length === 0 ? undefined : raw;
    const request = new Request(url, { method: req.method, headers, body });
    const guarded = protect(
      gate,
      {
        actorId: "proxy",
        token,
        allow: options.allow ?? [],
        oni,
        rate,
        rateKey: () => remoteOf(req),
      },
      async (inner, ctx) => {
        if (absolute) return ctx.fetch(inner.url, { method: inner.method, headers: inner.headers, body });
        if (!upstream) return new Response("no upstream configured", { status: 502 });
        const inbound = new URL(inner.url);
        const target = new URL(inbound.pathname + inbound.search, upstream);
        const forwarded = await fetch(target, {
          method: inner.method,
          headers: inner.headers,
          body,
        });
        return new Response(forwarded.body, { status: forwarded.status, headers: forwarded.headers });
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
    close: () =>
      new Promise((resolve, reject) => {
        server.close((error) => (error ? reject(error) : resolve()));
      }),
  };
}

function arg(name: string): string | undefined {
  const index = process.argv.indexOf(name);
  return index === -1 ? undefined : process.argv[index + 1];
}

const invoked = process.argv[1]?.endsWith("proxy.ts") || process.argv[1]?.endsWith("proxy.js");
if (invoked) {
  const listen = arg("--listen") ?? "127.0.0.1:8787";
  const [listenHost, listenPort] = listen.split(":");
  const allow = (arg("--allow") ?? "")
    .split(",")
    .map((item) => item.trim())
    .filter(Boolean);
  startProxy({
    listenHost,
    listenPort: Number(listenPort || 8787),
    upstream: arg("--upstream"),
    allow,
  }).then((proxy) => {
    process.stdout.write(`zanshin proxy ${proxy.url}\n`);
  });
}
