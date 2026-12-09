import { deepStrictEqual, strictEqual } from "node:assert";
import { describe, it } from "jsr:@std/testing@1.0.19/bdd";

import {
  addressCovers,
  coverageLabel,
  flipRow,
  foldManual,
  hostRows,
  joinSelector,
  rowState,
  selectorMode,
  setEntry,
  setMode,
  splitSelector,
  visibleRows,
  type Host,
  type Mode,
} from "../../src/utils/device-picker.ts";

const HOSTS: Host[] = [
  { mac: "aa:00:00:00:00:01", ip: "192.168.1.5", ip6: ["fd00::5"] },
  { mac: "aa:00:00:00:00:02", ip: "192.168.1.6", ip6: [] },
  { mac: "aa:00:00:00:00:03", ip: "192.168.1.7", ip6: [] },
  { mac: "aa:00:00:00:00:04", ip: "192.168.1.8", ip6: [] },
];

const t = (key: string) => key;
const macsOf = (rows: { mac: string }[]) => rows.map((r) => r.mac.slice(-2));

describe("splitting a selector into what the dialog shows", () => {
  // Catches an address entry becoming a row, a non-canonical mac:, or a join that reorders or loses entries.
  it("puts each entry in one place and joins it back", () => {
    const p = splitSelector({
      allow: ["mac:AA-00-00-00-00-01", "192.168.1.0/24"],
      deny: ["mac:aa:00:00:00:00:02", "fd00::/64"],
    });
    deepStrictEqual(
      [...p.macs],
      [
        ["aa:00:00:00:00:01", "allow"],
        ["aa:00:00:00:00:02", "deny"],
      ],
    );
    deepStrictEqual(p.manual, { allow: ["192.168.1.0/24"], deny: ["fd00::/64"] });
    deepStrictEqual(joinSelector(p), {
      allow: ["mac:aa:00:00:00:00:01", "192.168.1.0/24"],
      deny: ["mac:aa:00:00:00:00:02", "fd00::/64"],
    });
  });

  // Catches a malformed entry being dropped or shown as a row it cannot be cleared from.
  it("keeps a malformed mac: or policy: entry as text for the manual block", () => {
    const p = splitSelector({ allow: ["mac:zz", "policy: Kids"], deny: [] });
    strictEqual(p.macs.size, 0);
    deepStrictEqual(p.manual.allow, ["mac:zz", "policy: Kids"]);
  });

  // Catches a policy: entry accepted again: the config refuses it, so the dialog must not write it.
  it("never turns a policy: entry into a row", () => {
    const p = splitSelector({ allow: ["policy:Kids"], deny: [] });
    strictEqual(p.macs.size, 0);
    deepStrictEqual(p.manual, { allow: ["policy:Kids"], deny: [] });
  });

  // Catches a typed mac: line saved beside its row or non-canonical.
  it("folds a valid mac: line typed by hand into its row", () => {
    const picked = setEntry(splitSelector({ allow: [], deny: [] }), "aa:00:00:00:00:01", "allow");
    const typed = {
      ...picked,
      manual: {
        allow: ["mac:AA-00-00-00-00-01", "10.0.0.0/8"],
        deny: ["mac:aa:00:00:00:00:02"],
      },
    };
    deepStrictEqual(joinSelector(typed), {
      allow: ["mac:aa:00:00:00:00:01", "10.0.0.0/8"],
      deny: ["mac:aa:00:00:00:00:02"],
    });
  });

  it("keeps a mac: key stored in both lists as text on both sides, as spelled", () => {
    const sel = { allow: ["mac:aa:00:00:00:00:01"], deny: ["mac:AA-00-00-00-00-01"] };
    const p = splitSelector(sel);
    strictEqual(p.macs.size, 0);
    deepStrictEqual(p.manual, sel);
    deepStrictEqual(joinSelector(p), sel);
    const typed = {
      ...setEntry(splitSelector(undefined), "aa:00:00:00:00:03", "allow"),
      manual: { allow: ["mac:aa:00:00:00:00:02"], deny: ["mac:aa-00-00-00-00-02"] },
    };
    const folded = foldManual(typed);
    deepStrictEqual([...folded.macs], [["aa:00:00:00:00:03", "allow"]]);
    deepStrictEqual(folded.manual, typed.manual);
  });
});

describe("foldManual's deny wins a conflict", () => {
  // Catches a typed "allow" overruling the row's deny, or the entry folded in twice.
  it("a mac: row denied, 'allow' typed by hand: stays denied, once", () => {
    const denied = setEntry(splitSelector({ allow: [], deny: [] }), "aa:00:00:00:00:01", "deny");
    const draft = foldManual({ ...denied, manual: { allow: ["mac:AA-00-00-00-00-01"], deny: [] } });
    strictEqual(draft.macs.get("aa:00:00:00:00:01"), "deny");
    strictEqual(draft.macs.size, 1);
    deepStrictEqual(joinSelector(draft), { allow: [], deny: ["mac:aa:00:00:00:00:01"] });
  });

  // Catches the row's allow surviving a typed "deny".
  it("a mac: row allowed, 'deny' typed by hand: becomes denied", () => {
    const allowed = setEntry(splitSelector({ allow: [], deny: [] }), "aa:00:00:00:00:01", "allow");
    const draft = foldManual({
      ...allowed,
      manual: { allow: [], deny: ["mac:AA-00-00-00-00-01"] },
    });
    strictEqual(draft.macs.get("aa:00:00:00:00:01"), "deny");
    strictEqual(draft.macs.size, 1);
    deepStrictEqual(joinSelector(draft), { allow: [], deny: ["mac:aa:00:00:00:00:01"] });
  });
});

describe("rows", () => {
  // Catches an unlisted mac: entry getting no row, or being lost on open and close.
  it("gives unknown mac entries rows, and they survive a round trip", () => {
    const sel = { allow: ["mac:aa:00:00:00:00:99"], deny: [] };
    const p = splitSelector(sel);
    const rows = hostRows(HOSTS, p);
    strictEqual(rows.length, 5);
    const last = rows[4];
    deepStrictEqual(
      [last.mac, last.unknown, last.side, last.ip],
      ["aa:00:00:00:00:99", true, "allow", ""],
    );
    strictEqual(hostRows([], p).length, 1);
    deepStrictEqual(joinSelector(p), sel);
  });

  // Catches an opened-with MAC losing its row once nothing names it, or a kept MAC getting a second row.
  it("keeps a row for a MAC the dialog opened with", () => {
    const rows = hostRows(HOSTS, splitSelector(undefined), [
      "aa:00:00:00:00:99",
      "aa:00:00:00:00:01",
    ]);
    strictEqual(rows.length, 5);
    deepStrictEqual(
      [rows[4].mac, rows[4].unknown, rows[4].side],
      ["aa:00:00:00:00:99", true, null],
    );
  });
});

describe("order and search", () => {
  // Catches a dropped or reversed sort key.
  it("orders by MAC", () => {
    const p = splitSelector({ allow: ["mac:aa:00:00:00:00:02"], deny: [] });
    deepStrictEqual(macsOf(visibleRows(hostRows(HOSTS, p), "")), ["01", "02", "03", "04"]);
  });

  // Catches an unsearched field, or a MAC typed with '-' not found.
  it("finds by IP, IPv6 or MAC", () => {
    const rows = hostRows(HOSTS, splitSelector(undefined));
    deepStrictEqual(macsOf(visibleRows(rows, "192.168.1.8")), ["04"]);
    deepStrictEqual(macsOf(visibleRows(rows, "fd00::5")), ["01"]);
    deepStrictEqual(macsOf(visibleRows(rows, "AA-00-00-00-00-01")), ["01"]);
  });

  // Catches a flip moving a row, in either mode.
  it("does not move a row that is switched", () => {
    for (const mode of ["all", "only"] as Mode[]) {
      const p = splitSelector(undefined);
      const before = macsOf(visibleRows(hostRows(HOSTS, p), ""));
      const tv = hostRows(HOSTS, p)[0];
      const next = flipRow(p, tv, mode);
      strictEqual(next.macs.size, 1);
      deepStrictEqual(macsOf(visibleRows(hostRows(HOSTS, next), "")), before);
    }
  });
});

type Sel = { allow: string[]; deny: string[] };
const draftOf = (sel: Sel) => foldManual(splitSelector(sel));
const rowOf = (sel: Sel, mac: string) =>
  hostRows(HOSTS, draftOf(sel)).find((r) => r.mac === `aa:00:00:00:00:${mac}`)!;
const stateOf = (sel: Sel, mode: Mode, mac: string) =>
  rowState(rowOf(sel, mac), draftOf(sel), mode);
const flipped = (sel: Sel, mode: Mode, mac: string) =>
  joinSelector(flipRow(draftOf(sel), rowOf(sel, mac), mode));

describe("the mode a stored selector opens in", () => {
  // Catches a deny-only selector opening as only-selected, or any allow opening as all-devices.
  it("is «only» exactly when something is allowed", () => {
    strictEqual(selectorMode(splitSelector(undefined)), "all");
    strictEqual(selectorMode(splitSelector({ allow: [], deny: ["mac:aa:00:00:00:00:02"] })), "all");
    strictEqual(
      selectorMode(splitSelector({ allow: ["mac:aa:00:00:00:00:02"], deny: [] })),
      "only",
    );
    strictEqual(selectorMode(splitSelector({ allow: ["10.0.0.0/8"], deny: [] })), "only");
  });

  // Catches all-devices keeping an allow or dropping a deny, or only-selected writing anything.
  it("«для всех» drops every allow and keeps the denies", () => {
    const p = splitSelector({
      allow: ["mac:aa:00:00:00:00:01", "10.0.0.0/8"],
      deny: ["mac:aa:00:00:00:00:02", "fd00::/64"],
    });
    deepStrictEqual(joinSelector(setMode(p, "all")), {
      allow: [],
      deny: ["mac:aa:00:00:00:00:02", "fd00::/64"],
    });
    deepStrictEqual(joinSelector(setMode(p, "only")), joinSelector(p));
  });
});

describe("a device's switch, as the daemon decides", () => {
  // Catches all-devices not meaning every device not excluded.
  it("«для всех»: on, and off with its own deny", () => {
    deepStrictEqual(stateOf({ allow: [], deny: [] }, "all", "01"), {
      on: true,
      locked: false,
      note: null,
    });
    deepStrictEqual(stateOf({ allow: [], deny: ["mac:aa:00:00:00:00:02"] }, "all", "02"), {
      on: false,
      locked: false,
      note: { kind: "excluded" },
    });
  });

  // Catches a manual deny covering the host's address not being read or not locking it.
  it("is locked off by a manual deny that covers its address", () => {
    deepStrictEqual(stateOf({ allow: [], deny: ["192.168.1.8"] }, "all", "04"), {
      on: false,
      locked: true,
      note: { kind: "manual-off" },
    });
    deepStrictEqual(stateOf({ allow: [], deny: ["fd00::/64"] }, "all", "01"), {
      on: false,
      locked: true,
      note: { kind: "manual-off" },
    });
  });

  // Catches only-selected showing a host on that nothing allows, or off when its allow or manual line does.
  it("«только для выбранных»: on through its own allow or a manual line", () => {
    deepStrictEqual(stateOf({ allow: [], deny: [] }, "only", "01"), {
      on: false,
      locked: false,
      note: null,
    });
    deepStrictEqual(stateOf({ allow: ["mac:aa:00:00:00:00:02"], deny: [] }, "only", "02"), {
      on: true,
      locked: false,
      note: null,
    });
    const prefix = { allow: ["192.168.1.6/31"], deny: [] };
    deepStrictEqual(stateOf(prefix, "only", "02"), {
      on: true,
      locked: false,
      note: { kind: "manual-on" },
    });
    strictEqual(stateOf(prefix, "only", "01").on, false);
    strictEqual(stateOf({ allow: ["fd00::/64"], deny: [] }, "only", "01").on, true);
  });

  // Catches an own deny shown as anything but an exclusion.
  it("an own deny is an exclusion", () => {
    deepStrictEqual(
      stateOf({ allow: ["mac:aa:00:00:00:00:01"], deny: ["mac:aa:00:00:00:00:03"] }, "only", "03"),
      {
        on: false,
        locked: false,
        note: { kind: "excluded" },
      },
    );
  });
});

describe("flipping a switch", () => {
  const none = { allow: [], deny: [] };

  // Catches all-devices off being anything but a deny of the MAC, or on not removing it.
  it("«для всех»: off denies the device, on removes the deny", () => {
    deepStrictEqual(flipped(none, "all", "02"), { allow: [], deny: ["mac:aa:00:00:00:00:02"] });
    deepStrictEqual(flipped({ allow: [], deny: ["mac:aa:00:00:00:00:02"] }, "all", "02"), none);
  });

  // Catches only-selected on being anything but an allow of the MAC, or off leaving it.
  it("«только для выбранных»: on allows the device, off removes the allow", () => {
    deepStrictEqual(flipped(none, "only", "02"), { allow: ["mac:aa:00:00:00:00:02"], deny: [] });
    deepStrictEqual(flipped({ allow: ["mac:aa:00:00:00:00:02"], deny: [] }, "only", "02"), none);
  });

  // Catches switching off a host covered by a manual prefix only removing nothing, so it stays on.
  it("off for a host on through a manual line is an exception, and back", () => {
    deepStrictEqual(flipped({ allow: ["192.168.1.6/31"], deny: [] }, "only", "02"), {
      allow: ["192.168.1.6/31"],
      deny: ["mac:aa:00:00:00:00:02"],
    });
  });

  // Catches a locked row writing anything.
  it("leaves a host locked by a manual deny alone", () => {
    const sel = { allow: [], deny: ["192.168.1.5"] };
    deepStrictEqual(flipped(sel, "all", "01"), sel);
  });
});

describe("the card's label", () => {
  // Catches entries counted instead of devices, a host counted twice, or the plural chosen wrongly.
  it("counts devices once and subtracts the denied", () => {
    const say = (sel: Sel, locale = "en", hosts = HOSTS) => coverageLabel(sel, hosts, t, locale);
    strictEqual(say({ allow: [], deny: [] }), "Every device");
    strictEqual(say({ allow: ["mac:aa:00:00:00:00:01"], deny: [] }), "1 device");
    strictEqual(
      say({ allow: ["mac:aa:00:00:00:00:01"], deny: ["mac:aa:00:00:00:00:03"] }),
      "1 device",
    );
    strictEqual(
      say({ allow: [], deny: ["mac:aa:00:00:00:00:02", "192.168.1.0/30"] }),
      "All but 2 devices",
    );
    strictEqual(say({ allow: ["192.168.1.4/30"], deny: [] }, "ru"), "3 devices (2-4)");
    strictEqual(say({ allow: ["192.168.1.4/30"], deny: [] }, "en", []), "1 device");
    strictEqual(say({ allow: [], deny: ["mac:aa:00:00:00:00:02"] }), "All but 1 device");
    strictEqual(say({ allow: [], deny: ["mac:aa:00:00:00:00:02"] }, "ru"), "All but 1 device");
    strictEqual(
      say({ allow: [], deny: ["mac:aa:00:00:00:00:02", "mac:aa:00:00:00:00:03"] }, "ru"),
      "All but 2 devices (2-4)",
    );
  });
});

describe("a MAC the neighbour table lists twice", () => {
  // Two rows with one MAC are a duplicate-key error in Svelte.
  it("is one row, the first entry's", () => {
    const other: Host = { ...HOSTS[0], ip: "192.168.1.50" };
    const rows = hostRows([other, HOSTS[0], HOSTS[1]], splitSelector(undefined));
    deepStrictEqual(macsOf(rows), ["01", "02"]);
    deepStrictEqual([rows[0].ip], ["192.168.1.50"]);
    const twice = hostRows(
      [HOSTS[1], { ...HOSTS[1], ip: "192.168.1.60" }],
      splitSelector(undefined),
    );
    deepStrictEqual(
      twice.map((r) => r.ip),
      ["192.168.1.6"],
    );
  });
});

describe("an address entry covering an address", () => {
  // Catches a byte-rounded mask or a match crossing address families.
  it("masks by bits and never crosses families", () => {
    strictEqual(addressCovers("192.168.1.0/24", "192.168.1.200"), true);
    strictEqual(addressCovers("192.168.1.0/24", "192.168.2.1"), false);
    strictEqual(addressCovers("192.168.1.4/30", "192.168.1.8"), false);
    strictEqual(addressCovers("fd00::/64", "fd00::5"), true);
    strictEqual(addressCovers("192.168.1.5", "192.168.1.5"), true);
    strictEqual(addressCovers("192.168.1.5", "fd00::5"), false);
  });
});
