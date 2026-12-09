import type { DeviceSelector } from "../types";
import {
  flipRow,
  hasAllow,
  hostRows,
  joinSelector,
  rowState,
  selectorMode,
  setMode,
  splitSelector,
  type Host,
  type HostRow,
  type Mode,
  type Picked,
  type RowNote,
} from "./device-picker";

export type BulkMode = "keep" | Mode;

export type BulkEdits = { macs: Map<string, boolean> };

export type Refusal = { kind: "locked"; mac: string; note: RowNote } | { kind: "nothing-chosen" };

export type BulkResult = { sel: DeviceSelector | null; refused: Refusal[] };

const canonical = (sel: DeviceSelector | undefined) =>
  JSON.stringify(joinSelector(splitSelector(sel)));

function startOf(sel: DeviceSelector | undefined, mode: BulkMode): { p: Picked; m: Mode } {
  const p = splitSelector(sel);
  const m = mode === "keep" ? selectorMode(p) : mode;
  return { p: m === selectorMode(p) ? p : setMode(p, m), m };
}

const sided = (row: HostRow, p: Picked): HostRow => ({ ...row, side: p.macs.get(row.mac) ?? null });

export function bulkRows(selectors: (DeviceSelector | undefined)[], hosts: Host[]): HostRow[] {
  const named = selectors.flatMap((sel) => [...splitSelector(sel).macs.keys()]);
  return hostRows(hosts, splitSelector(undefined), named);
}

export function applyBulk(
  sel: DeviceSelector | undefined,
  edits: BulkEdits,
  mode: BulkMode,
  hosts: Host[],
): BulkResult {
  let { p, m } = startOf(sel, mode);
  const refused: Refusal[] = [];
  const rows = new Map(
    hostRows(hosts, splitSelector(undefined), edits.macs.keys()).map((r) => [r.mac, r]),
  );
  for (const [mac, target] of edits.macs) {
    const row = sided(rows.get(mac)!, p);
    const now = rowState(row, p, m);
    if (now.on === target) continue;
    if (now.locked) refused.push({ kind: "locked", mac, note: now.note });
    else p = flipRow(p, row, m);
  }
  if (m === "only" && !hasAllow(p))
    return { sel: null, refused: [...refused, { kind: "nothing-chosen" }] };
  const joined = joinSelector(p);
  return { sel: JSON.stringify(joined) === canonical(sel) ? null : joined, refused };
}

export function aggregate(
  selectors: (DeviceSelector | undefined)[],
  mode: BulkMode,
  hosts: Host[],
): { macs: Map<string, number> } {
  const rows = bulkRows(selectors, hosts);
  const out = { macs: new Map(rows.map((r) => [r.mac, 0])) };
  for (const sel of selectors) {
    const { p, m } = startOf(sel, mode);
    for (const row of rows)
      if (rowState(sided(row, p), p, m).on) out.macs.set(row.mac, out.macs.get(row.mac)! + 1);
  }
  return out;
}

export function replaceWith(
  sel: DeviceSelector | undefined,
  value: DeviceSelector,
): DeviceSelector | null {
  if (canonical(sel) === canonical(value)) return null;
  return { allow: [...value.allow], deny: [...value.deny] };
}
