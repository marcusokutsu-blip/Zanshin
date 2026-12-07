export type CallerShape = {
  agent: boolean;
  reasons: string[];
};

const AUTOMATION = /curl|wget|python-requests|aiohttp|go-http-client|scrapy|httpx|libwww|bot|spider|crawler/iu;
const PATH_PROBE = /(?:^|\/)(?:\.env|\.git|wp-admin|wp-login|phpmyadmin|actuator|cgi-bin|server-status)(?:\/|$)|(?:^|\/)[^/]+\.php$/iu;

function toolShaped(body: string | undefined): boolean {
  if (!body) return false;
  const trimmed = body.trim();
  if (!trimmed.startsWith("{") && !trimmed.startsWith("[")) return false;
  try {
    const value = JSON.parse(trimmed) as unknown;
    const items = Array.isArray(value) ? value : [value];
    return items.some((item) => {
      if (!item || typeof item !== "object") return false;
      const record = item as Record<string, unknown>;
      if ("tool" in record || "tool_calls" in record || "function_call" in record) return true;
      return "name" in record && ("arguments" in record || "parameters" in record);
    });
  } catch {
    return false;
  }
}

function exploitShaped(body: string | undefined): boolean {
  if (!body) return false;
  return /exec\s*\(|eval\s*\(|os\.system|subprocess|<\?php|union\s+select/iu.test(body);
}

export function assessCaller(input: {
  pathname: string;
  userAgent: string | null;
  accept: string | null;
  body: string | undefined;
  rateExceeded: boolean;
}): CallerShape {
  const reasons: string[] = [];
  if (PATH_PROBE.test(input.pathname)) reasons.push("path probe");
  if (input.rateExceeded) reasons.push("rate");
  if (toolShaped(input.body)) reasons.push("tool-shaped");
  if (exploitShaped(input.body)) reasons.push("exploit-shaped");
  const ua = input.userAgent ?? "";
  if (!ua || AUTOMATION.test(ua)) reasons.push("automation client");
  else if (!input.accept) reasons.push("missing accept");
  const agent = reasons.some((reason) => reason !== "missing accept");
  return { agent, reasons };
}

export function presentedCredential(headers: Headers): string | null {
  const named = headers.get("x-zanshin-credential");
  if (named && named.trim()) return named.trim();
  const auth = headers.get("authorization");
  if (!auth) return null;
  const match = /^Bearer\s+(\S+)/iu.exec(auth);
  return match?.[1] ?? null;
}
