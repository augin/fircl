import type { DeviceSelector, Host } from "../types";
import {
  isValidDeviceEntry,
  MAC_PREFIX,
  normalizeMac,
  parseV4,
  parseV6,
} from "./device-validators";
import { counted } from "./plural";

export type Side = "allow" | "deny";

export type { Host };

export type Translate = (key: string) => string;

export type Picked = {
  macs: Map<string, Side>;
  manual: { allow: string[]; deny: string[] };
};

export function entryKey(entry: string): string | null {
  const mac = entry.startsWith(MAC_PREFIX) ? normalizeMac(entry.slice(MAC_PREFIX.length)) : null;
  return mac === null ? null : `${MAC_PREFIX}${mac}`;
}

export function splitSelector(sel: DeviceSelector | undefined): Picked {
  const picked: Picked = { macs: new Map(), manual: { allow: [], deny: [] } };
  const allow = sel?.allow ?? [];
  const deny = sel?.deny ?? [];
  const denied = new Set(deny.map(entryKey));
  const both = new Set(allow.map(entryKey).filter((k) => k !== null && denied.has(k)));
  const take = (entries: string[], side: Side) => {
    for (const entry of entries) {
      const key = entryKey(entry);
      if (key === null || both.has(key)) {
        picked.manual[side].push(entry);
      } else {
        picked.macs.set(key.slice(MAC_PREFIX.length), side);
      }
    }
  };
  take(allow, "allow");
  take(deny, "deny");
  return picked;
}

export function foldManual(p: Picked): Picked {
  const typed = splitSelector({ allow: p.manual.allow, deny: p.manual.deny });
  const macs = new Map(p.macs);
  for (const [k, side] of typed.macs) if (side === "deny" || !macs.has(k)) macs.set(k, side);
  return { macs, manual: typed.manual };
}

export function joinSelector(p: Picked): DeviceSelector {
  const folded = foldManual(p);
  const out: DeviceSelector = { allow: [], deny: [] };
  for (const [mac, side] of folded.macs) out[side].push(`${MAC_PREFIX}${mac}`);
  out.allow.push(...folded.manual.allow);
  out.deny.push(...folded.manual.deny);
  return out;
}

export function setEntry(p: Picked, mac: string, side: Side | null): Picked {
  const next: Picked = {
    macs: new Map(p.macs),
    manual: { allow: [...p.manual.allow], deny: [...p.manual.deny] },
  };
  if (side === null) next.macs.delete(mac);
  else next.macs.set(mac, side);
  return next;
}

export type HostRow = Host & { side: Side | null; unknown: boolean };

function oneHostPerMac(hosts: Host[]): Host[] {
  const byMac = new Map<string, Host>();
  for (const h of hosts) if (!byMac.has(h.mac)) byMac.set(h.mac, h);
  return [...byMac.values()];
}

export function hostRows(listed: Host[], p: Picked, keep: Iterable<string> = []): HostRow[] {
  const hosts = oneHostPerMac(listed);
  const rows: HostRow[] = hosts.map((h) => ({
    ...h,
    side: p.macs.get(h.mac) ?? null,
    unknown: false,
  }));
  const known = new Set(hosts.map((h) => h.mac));
  for (const mac of [...p.macs.keys(), ...keep]) {
    if (known.has(mac)) continue;
    known.add(mac);
    rows.push({
      mac,
      ip: "",
      ip6: [],
      side: p.macs.get(mac) ?? null,
      unknown: true,
    });
  }
  return rows;
}

export type Mode = "all" | "only";

export function hasAllow(p: Picked): boolean {
  return [...p.macs.values()].includes("allow") || p.manual.allow.length > 0;
}

export function selectorMode(p: Picked): Mode {
  return hasAllow(p) ? "only" : "all";
}

export function setMode(p: Picked, mode: Mode): Picked {
  if (mode === "only") return p;
  const keepDeny = new Map([...p.macs].filter(([, s]) => s === "deny"));
  return { macs: keepDeny, manual: { allow: [], deny: [...p.manual.deny] } };
}

export type RowNote = { kind: "manual-off" } | { kind: "excluded" } | { kind: "manual-on" } | null;

export type RowState = { on: boolean; locked: boolean; note: RowNote };

function manualCovers(entry: string, row: HostRow): boolean {
  if (entry.startsWith(MAC_PREFIX)) return normalizeMac(entry.slice(MAC_PREFIX.length)) === row.mac;
  return [row.ip, ...row.ip6].some((a) => a !== "" && addressCovers(entry, a));
}

export function rowState(row: HostRow, p: Picked, mode: Mode): RowState {
  if (p.manual.deny.some((e) => manualCovers(e, row)))
    return { on: false, locked: true, note: { kind: "manual-off" } };
  if (row.side === "deny") return { on: false, locked: false, note: { kind: "excluded" } };
  if (mode === "all" || row.side === "allow") return { on: true, locked: false, note: null };
  if (p.manual.allow.some((e) => manualCovers(e, row)))
    return { on: true, locked: false, note: { kind: "manual-on" } };
  return { on: false, locked: false, note: null };
}

export function flipRow(p: Picked, row: HostRow, mode: Mode): Picked {
  const now = rowState(row, p, mode);
  if (now.locked) return p;
  const cleared = setEntry(p, row.mac, null);
  const plain = rowState({ ...row, side: null }, cleared, mode);
  if (plain.on !== now.on) return cleared;
  return setEntry(p, row.mac, now.on ? "deny" : "allow");
}

export function visibleRows(rows: HostRow[], query: string): HostRow[] {
  const q = query.trim().toLowerCase();
  const qMac = q.replaceAll("-", ":");
  const hit = (r: HostRow) =>
    q === "" ||
    [...r.ip6].some((f) => f.toLowerCase().includes(q)) ||
    r.ip.toLowerCase().includes(q) ||
    r.mac.includes(qMac);
  return rows.filter(hit).sort((a, b) => a.mac.localeCompare(b.mac));
}

/* Whether an address or prefix entry covers `addr`; families never cross. */
export function addressCovers(entry: string, addr: string): boolean {
  const slash = entry.indexOf("/");
  const netText = slash === -1 ? entry : entry.slice(0, slash);
  const net = netText.includes(":") ? parseV6(netText) : parseV4(netText);
  const ip = addr.includes(":") ? parseV6(addr) : parseV4(addr);
  if (net === null || ip === null || net.length !== ip.length) return false;
  const prefix = slash === -1 ? net.length * 8 : Number(entry.slice(slash + 1));
  if (!Number.isInteger(prefix) || prefix < 0 || prefix > net.length * 8) return false;
  const full = Math.floor(prefix / 8);
  for (let i = 0; i < full; i++) if (net[i] !== ip[i]) return false;
  const rest = prefix % 8;
  if (rest === 0) return true;
  const mask = (0xff << (8 - rest)) & 0xff;
  return (net[full] & mask) === (ip[full] & mask);
}

function coveredKeys(entries: string[], hosts: Host[]): Set<string> {
  const keys = new Set<string>();
  for (const entry of entries) {
    if (entry.startsWith(MAC_PREFIX)) {
      const mac = normalizeMac(entry.slice(MAC_PREFIX.length));
      if (mac !== null) keys.add(mac);
      continue;
    }
    const covered = hosts.filter((h) =>
      [h.ip, ...h.ip6].some((a) => a !== "" && addressCovers(entry, a)),
    );
    if (covered.length === 0) keys.add(`entry:${entry}`);
    for (const h of covered) keys.add(h.mac);
  }
  return keys;
}

export function coverageLabel(
  sel: DeviceSelector | undefined,
  hosts: Host[],
  t: Translate,
  locale: string,
): string {
  const allowEntries = sel?.allow ?? [];
  const denyEntries = sel?.deny ?? [];
  const deny = coveredKeys(denyEntries, hosts);
  if (allowEntries.length === 0) {
    if (denyEntries.length === 0) return t("Every device");
    return counted(
      deny.size,
      locale,
      t("All but {n} device"),
      t("All but {n} devices (2-4)"),
      t("All but {n} devices"),
    );
  }
  let n = 0;
  for (const k of coveredKeys(allowEntries, hosts)) if (!deny.has(k)) n++;
  return counted(n, locale, t("{n} device"), t("{n} devices (2-4)"), t("{n} devices"));
}
