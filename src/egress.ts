/** IANA TLS supported group for X25519 + ML-KEM-768. */
export const X25519MLKEM768 = 0x11ec;

const NAMES: Record<number, string> = {
  0x0017: "secp256r1",
  0x0018: "secp384r1",
  0x0019: "secp521r1",
  0x001d: "x25519",
  0x0100: "ffdhe2048",
  0x0101: "ffdhe3072",
  [X25519MLKEM768]: "X25519MLKEM768",
};

export type EgressVerdict = {
  allow: boolean;
  reason: string;
};

export function assessEgress(groups: number[]): EgressVerdict {
  if (groups.length === 0) {
    return { allow: false, reason: "The tool offered no key-exchange groups." };
  }
  if (!groups.includes(X25519MLKEM768)) {
    const offered = groups.map((group) => NAMES[group] ?? `0x${group.toString(16)}`).join(", ");
    return {
      allow: false,
      reason: `Refused. ${offered} is classical only. X25519MLKEM768 is required.`,
    };
  }
  return { allow: true, reason: "Allowed. The tool offered X25519MLKEM768." };
}

export function parseGroups(source: string): number[] {
  const parts = source
    .split(/[\s,]+/u)
    .map((part) => part.trim())
    .filter(Boolean);
  return parts.map((part) => {
    const value = Number.parseInt(part.replace(/^0x/iu, ""), 16);
    if (!Number.isInteger(value) || value < 0 || value > 0xffff) {
      throw new Error("named group rejected");
    }
    return value;
  });
}
