import { assessCaller, presentedCredential } from "./caller.ts";
import { assessEgress, X25519MLKEM768 } from "./egress.ts";
import { Gate, type Decision } from "./gate.ts";
import { OniLedger } from "./oni.ts";
import { RateWindow } from "./rate.ts";
import type { Kagome } from "./kagome.ts";

const HYBRID = [0x001d, X25519MLKEM768];
const CALLER = "caller";

export class ZanshinDenied extends Error {
  readonly decision: Decision;

  constructor(decision: Decision) {
    super(decision.reason);
    this.name = "ZanshinDenied";
    this.decision = decision;
  }
}

export type ZanshinFetch = (input: string | URL, init?: RequestInit) => Promise<Response>;

export type ZanshinContext = {
  fetch: ZanshinFetch;
  inbound: Decision;
};

export type WrapOptions = {
  actorId: string;
  token: string;
  /** Hosts this app may dial. Any other host is refused before fetch runs. */
  allow: readonly string[];
  /** Key-exchange groups this app offers. Hybrid is required. */
  groups?: readonly number[];
  perform?: typeof fetch;
  oni?: OniLedger;
  kagome?: Kagome;
  /** Requests from one key above this count in the window are an agent shape. */
  rate?: RateWindow;
  rateKey?: (request: Request) => string;
};

function refused(reason: string): Decision {
  return { decision: "DENY", reason, effect: null };
}

function ownedPath(pathname: string, rawUrl = ""): string | null {
  const raw = rawUrl.toLowerCase();
  if (
    raw.includes("%2e%2e") ||
    raw.includes("..%2f") ||
    raw.includes("%2f..") ||
    raw.includes("%5c") ||
    raw.includes("%00")
  ) return null;
  const path = pathname.replace(/^\/+/, "") || "index";
  let decoded = path;
  try {
    decoded = decodeURIComponent(path);
  } catch {
    return null;
  }
  const lower = decoded.toLowerCase();
  if (
    path.includes("*") ||
    path.includes("..") ||
    path.includes("\\") ||
    path.includes("\0") ||
    lower.includes("..") ||
    lower.includes("\\") ||
    lower.includes("\0")
  ) return null;
  return `owned/${path}`;
}

export function protect(
  gate: Gate,
  options: WrapOptions,
  handler: (request: Request, ctx: ZanshinContext) => Promise<Response> | Response,
): (request: Request) => Promise<Response> {
  const perform = options.perform ?? fetch;
  const groups = [...(options.groups ?? HYBRID)];
  const oni = options.oni ?? new OniLedger();
  const rateKey = options.rateKey ?? ((request: Request) => request.headers.get("x-forwarded-for") ?? "local");
  return async (request) => {
    const url = new URL(request.url);
    const resource = ownedPath(url.pathname, request.url);
    if (!resource) return new Response("resource is outside software you own", { status: 403 });
    const body = request.method === "GET" || request.method === "HEAD" ? undefined : await request.text();
    const rate = options.rate?.hit(rateKey(request));
    const shape = assessCaller({
      pathname: url.pathname,
      userAgent: request.headers.get("user-agent"),
      accept: request.headers.get("accept"),
      body,
      rateExceeded: rate?.exceeded ?? false,
    });
    const credential = presentedCredential(request.headers);
    if (shape.agent && !credential) {
      if (body) oni.record("agent-shape", "open", CALLER, resource, body);
      return new Response(`agent shape without a credential: ${shape.reasons.join(", ")}`, { status: 403 });
    }
    const replay = oni.match("open", CALLER, body);
    if (replay) return new Response(`oni replay: ${replay.sigId}`, { status: 403 });

    const inbound = gate.handle({ op: "open", resource, actorId: options.actorId }, options.token);
    if (inbound.decision !== "ALLOW") return new Response(inbound.reason, { status: 403 });

    const guarded: ZanshinFetch = async (input, init) => {
      const target = new URL(typeof input === "string" ? input : input.href, request.url);
      const host = target.hostname.toLowerCase();
      const listed = options.allow.some((name) => name.toLowerCase() === host);
      const egress = assessEgress(groups);
      if (!listed || !egress.allow) {
        if (!egress.allow) {
          options.kagome?.note({ name: "classical-only", primitive: "kem", state: "refused", asset: host });
        }
        throw new ZanshinDenied(refused(listed ? egress.reason : `${host} is not on the allow list`));
      }
      const payload = typeof init?.body === "string" ? init.body : undefined;
      const outboundReplay = oni.match("send", CALLER, payload);
      if (outboundReplay) throw new ZanshinDenied(refused(`oni replay: ${outboundReplay.sigId}`));
      const decision = gate.handle({ op: "send", resource: host, actorId: options.actorId }, options.token);
      if (decision.decision !== "ALLOW") throw new ZanshinDenied(decision);
      return perform(input, init);
    };

    return handler(request, { fetch: guarded, inbound });
  };
}
