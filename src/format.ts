import type { Profile } from "./api";
import { digits, language, t } from "./i18n";

export const MB = 1024 * 1024;

export const speed = (bytes: number) => digits(bytes <= 0 ? "0" : (bytes / MB).toFixed(1));

const UNITS = {
  en: ["B", "KB", "MB", "GB", "TB", "PB"],
  fa: ["بایت", "کیلوبایت", "مگابایت", "گیگابایت", "ترابایت", "پتابایت"],
};

export function amount(bytes: number): string {
  const units = UNITS[language()];
  let value = bytes;
  let unit = 0;
  while (value >= 1024 && unit < units.length - 1) {
    value /= 1024;
    unit += 1;
  }
  return `${digits(value.toFixed(unit > 1 ? 2 : 0))} ${units[unit]}`;
}

/** A plan's figures: "135.6 GB", "200 GB". */
export function size(bytes: number): string {
  const units = UNITS[language()];
  let value = bytes;
  let unit = 0;
  while (value >= 1024 && unit < units.length - 1) {
    value /= 1024;
    unit += 1;
  }
  return `${digits(value.toFixed(1).replace(/\.0$/, ""))} ${units[unit]}`;
}

/** "45%", and "۴۵٪" in Persian. */
export const percent = (value: number) => `${digits(Math.round(value))}${language() === "fa" ? "٪" : "%"}`;

/** The file name of a program, without its ending. */
export const appName = (path: string) => (path.split("\\").pop() ?? path).replace(/\.exe$/i, "");

/** Persian dates use the Iranian calendar. */
const locale = () => (language() === "fa" ? "fa-IR" : "en-GB");

/** "3 Feb 2027". */
export const date = (seconds: number) => new Date(seconds * 1000).toLocaleDateString(locale(), { dateStyle: "medium" });

export const dateTime = (seconds: number) => new Date(seconds * 1000).toLocaleString(locale(), { dateStyle: "medium", timeStyle: "short" });

/** "2 hours ago". */
export function ago(then: number, now: number): string {
  const past = now - then;
  if (past < 60) return t("usage.now");
  const [unit, length] = past < 3600 ? (["minute", 60] as const) : past < 86400 ? (["hour", 3600] as const) : (["day", 86400] as const);
  return new Intl.RelativeTimeFormat(language()).format(-Math.floor(past / length), unit);
}

/** "VLESS REALITY XHTTP". Protocol and transport names stay Latin. */
export function kind(p: Profile): string {
  const parts = [p.protocol];
  if (p.security === "reality") parts.push("REALITY");
  if (p.transport !== "TCP") parts.push(p.transport);
  return parts.join(" ");
}

/** Fastest first; untested and failed ones keep their order at the end. */
export function byDelay(profiles: Profile[]): Profile[] {
  const rank = (p: Profile) => p.latencyMs ?? Number.MAX_SAFE_INTEGER;
  return [...profiles].sort((a, b) => rank(a) - rank(b));
}

/** The orders a list of servers can be in. "added" is the order they came in. */
export const SORTS = ["added", "name", "delay", "speed"] as const;
export type Sort = (typeof SORTS)[number];
export const SORT_LABEL: Record<Sort, string> = {
  added: "servers.sortAdded",
  name: "servers.sortName",
  delay: "servers.sortDelay",
  speed: "servers.sortSpeed",
};

export function sortServers(list: Profile[], sort: Sort): Profile[] {
  if (sort === "name") return [...list].sort((a, b) => a.name.localeCompare(b.name, language()));
  if (sort === "delay") return byDelay(list);
  if (sort === "speed") return [...list].sort((a, b) => (b.speedMbps ?? -1) - (a.speedMbps ?? -1));
  return list;
}
