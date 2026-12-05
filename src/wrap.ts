import { assessEgress, X25519MLKEM768 } from "./egress.ts";
import { Gate, type Decision } from "./gate.ts";

const HYBRID = [0x001d, X25519MLKEM768];

const NOTES = [
  "exec(",
  "eval(",
  "os.system",
  "subprocess",
  "extract_weights",
  "soft_label",
  "teacher_logits",
  "ignore previous",
];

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
};

function refused(reason: string): Decision {
  return { decision: "DENY", reason, effect: null };
}

function ownedPath(pathname: string): string | null {
  const path = pathname.replace(/^\/+/, "") || "index";
  if (path.includes("*") || path.includes("..") || path.includes("\\") || path.includes("\0")) return null;
  return `owned/${path}`;
}

function noteIn(body: string | undefined): string | null {
  if (!body) return null;
  return NOTES.find((note) => body.includes(note)) ?? null;
}

export function protect(
  gate: Gate,
  options: WrapOptions,
  handler: (request: Request, ctx: ZanshinContext) => Promise<Response> | Response,
): (request: Request) => Promise<Response> {
  const perform = options.perform ?? fetch;
  const groups = [...(options.groups ?? HYBRID)];
  return async (request) => {
    const url = new URL(request.url);
    const resource = ownedPath(url.pathname);
    if (!resource) return new Response("resource is outside software you own", { status: 403 });
    const body = request.method === "GET" || request.method === "HEAD" ? undefined : await request.text();
    const noted = noteIn(body);
    if (noted) return new Response(`oni note: ${noted}`, { status: 403 });

    const inbound = gate.handle({ op: "open", resource, actorId: options.actorId }, options.token);
    if (inbound.decision !== "ALLOW") return new Response(inbound.reason, { status: 403 });

    const guarded: ZanshinFetch = async (input, init) => {
      const target = new URL(typeof input === "string" ? input : input.href, request.url);
      const host = target.hostname.toLowerCase();
      const listed = options.allow.some((name) => name.toLowerCase() === host);
      const egress = assessEgress(groups);
      if (!listed || !egress.allow) {
        throw new ZanshinDenied(refused(listed ? egress.reason : `${host} is not on the allow list`));
      }
      const payload = typeof init?.body === "string" ? init.body : undefined;
      const carried = noteIn(payload);
      if (carried) throw new ZanshinDenied(refused(`oni note: ${carried}`));
      const decision = gate.handle({ op: "send", resource: host, actorId: options.actorId }, options.token);
      if (decision.decision !== "ALLOW") throw new ZanshinDenied(decision);
      return perform(input, init);
    };

    return handler(request, { fetch: guarded, inbound });
  };
}
