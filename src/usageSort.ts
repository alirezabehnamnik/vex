import type { Split, UsageView } from "./api";

export const down = (s: Split) => s.vpn.down + s.direct.down;
export const up = (s: Split) => s.vpn.up + s.direct.up;

export type Column = "app" | "down" | "up" | "total" | "share";
export type Sort = { by: Column; descending: boolean };
export const FIRST: Sort = { by: "total", descending: true };

/** The usage without what went around the VPN: programs with none through it are left out. */
export function vpnOnly(view: UsageView): UsageView {
  const only = ({ vpn }: Split): Split => ({ vpn, direct: { up: 0, down: 0 } });
  return {
    since: view.since,
    total: only(view.total),
    apps: view.apps.filter((a) => a.bytes.vpn.up + a.bytes.vpn.down > 0).map((a) => ({ path: a.path, bytes: only(a.bytes) })),
  };
}

/** A click on a header: the same column turns around. Names start at A, figures at the largest. */
export const next = (sort: Sort, by: Column): Sort => ({ by, descending: sort.by === by ? !sort.descending : by !== "app" });

type Row = UsageView["apps"][number];

/** A share is its total's part of all of them, so both order alike. */
const figure: Record<Exclude<Column, "app">, (s: Split) => number> = {
  down,
  up,
  total: (s) => down(s) + up(s),
  share: (s) => down(s) + up(s),
};

export function sortRows(rows: Row[], { by, descending }: Sort, name: (path: string) => string, language: string): Row[] {
  const compare = new Intl.Collator(language, { numeric: true }).compare;
  const value = by === "app" ? null : figure[by];
  const ascending = (a: Row, b: Row) => (value ? value(a.bytes) - value(b.bytes) : compare(name(a.path), name(b.path)));
  return [...rows].sort((a, b) => (descending ? -ascending(a, b) : ascending(a, b)));
}
