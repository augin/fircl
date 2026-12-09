import { deepStrictEqual, strictEqual } from "node:assert";
import { describe, it } from "jsr:@std/testing@1.0.19/bdd";

import type { Host } from "../../src/types.ts";
import { outsideLan, uncoveredSegments } from "../../src/utils/lan-coverage.ts";

const A: Host = {
  mac: "aa:00:00:00:00:01",
  ip: "192.168.1.5",
  ip6: [],
  segment: "br0",
  intercepted: true,
};
const B: Host = {
  ...A,
  mac: "aa:00:00:00:00:02",
  ip: "192.168.2.7",
  segment: "br1",
  intercepted: false,
};
const C: Host = {
  ...A,
  mac: "aa:00:00:00:00:03",
  ip: "192.168.3.9",
  segment: "br2",
  intercepted: false,
};
const D: Host = {
  ...A,
  mac: "aa:00:00:00:00:04",
  ip: "",
  segment: undefined,
  intercepted: true,
};
const HOSTS = [A, B, C, D];

const group = (name: string, allow: string[] = [], deny: string[] = [], enable = true) => ({
  name,
  enable,
  devices: { allow, deny },
});

describe("outsideLan", () => {
  // Catches: a missing field (an older daemon) read as outside.
  it("is true only for intercepted false", () => {
    strictEqual(outsideLan(B), true);
    strictEqual(outsideLan(A), false);
    strictEqual(outsideLan({ ...A, intercepted: undefined }), false);
  });
});

describe("uncoveredSegments", () => {
  // Catches: mode "For every device" skipped, or segments unsorted.
  it("an every-device group covers every outside host", () => {
    deepStrictEqual(uncoveredSegments([group("All")], HOSTS, ["br0"]), [
      { segment: "br1", groups: ["All"] },
      { segment: "br2", groups: ["All"] },
    ]);
  });

  // Catches: a disabled group counted, or a mac: allow not followed.
  it("follows the selector and skips disabled groups", () => {
    deepStrictEqual(
      uncoveredSegments(
        [
          group("Named", ["mac:aa:00:00:00:00:02"]),
          group("Off", ["mac:aa:00:00:00:00:03"], [], false),
        ],
        HOSTS,
        ["br0"],
      ),
      [{ segment: "br1", groups: ["Named"] }],
    );
  });

  // Catches: a denied device still reported.
  it("skips a denied device", () => {
    deepStrictEqual(
      uncoveredSegments([group("All", [], ["mac:aa:00:00:00:00:02"])], HOSTS, ["br0"]),
      [{ segment: "br2", groups: ["All"] }],
    );
  });

  // Catches: the draft list ignored, so the block outlives the add button.
  it("drops segments the list already holds", () => {
    deepStrictEqual(uncoveredSegments([group("All")], HOSTS, ["br0", "br1"]), [
      { segment: "br2", groups: ["All"] },
    ]);
  });

  // Catches: a group named twice in one segment, or groups out of input order.
  it("names each group once, in input order", () => {
    deepStrictEqual(
      uncoveredSegments([group("Z"), group("A")], [B, { ...B, mac: "aa:00:00:00:00:09" }], []),
      [{ segment: "br1", groups: ["Z", "A"] }],
    );
  });

  // Catches: interception off still warning.
  it("is empty when every host is intercepted", () => {
    const all = HOSTS.map((h) => ({ ...h, intercepted: true }));
    deepStrictEqual(uncoveredSegments([group("All")], all, []), []);
  });
});
