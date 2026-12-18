import { writeFileSync } from "node:fs";

export type Primitive = "kem" | "ae" | "signature";

export type Observation = {
  name: string;
  primitive: Primitive;
  state: "used" | "refused";
  asset: string;
};

const GATE: Observation[] = [
  { name: "X25519", primitive: "kem", state: "used", asset: "gate" },
  { name: "ML-KEM-768", primitive: "kem", state: "used", asset: "gate" },
  { name: "XChaCha20-Poly1305", primitive: "ae", state: "used", asset: "gate" },
];

/** Live cryptographic bill of materials for the proxy gate. An inventory, not a compliance claim. */
export class Kagome {
  readonly seen: Observation[] = [];
  private readonly path?: string;

  constructor(path?: string) {
    this.path = path;
    for (const row of GATE) this.note(row);
  }

  note(row: Observation): void {
    this.seen.push(row);
    if (this.path) writeFileSync(this.path, JSON.stringify(this.bom(), null, 2));
  }

  bom(): Record<string, unknown> {
    return {
      bomFormat: "CycloneDX",
      specVersion: "1.6",
      version: 1,
      metadata: {
        component: { type: "application", name: "zanshin" },
        properties: [
          { name: "kagome:role", value: "inventory" },
          { name: "nistir", value: "8547" },
          {
            name: "kagome:note",
            value: "Records algorithms in use. Does not assert EO 14412 compliance.",
          },
        ],
      },
      components: this.seen.map((row) => ({
        type: "cryptographic-asset",
        name: row.name,
        properties: [
          { name: "state", value: row.state },
          { name: "asset", value: row.asset },
        ],
        cryptoProperties: {
          assetType: "algorithm",
          algorithmProperties: {
            primitive: row.primitive,
            parameterSetIdentifier: row.name,
          },
        },
      })),
    };
  }
}
