import en from "./en.json";
import fa from "./fa.json";
import type { AppError, Language } from "../api";
import { phone } from "../phone";

type Vars = Record<string, string | number>;
const texts: Record<Language, Record<string, Record<string, string>>> = { en, fa };
let current: Language = "en";

export const language = () => current;
export function setLanguage(next: Language) {
  current = next;
}

/** Persian digits in Persian. Addresses, ports and versions are strings and stay Latin. */
export const digits = (value: string | number) =>
  current === "fa" ? String(value).replace(/[0-9]/g, (d) => "۰۱۲۳۴۵۶۷۸۹"[Number(d)]).replace(".", "٫") : String(value);

/** A Latin name inside a Persian sentence must not turn the words around it. */
function shown(value: string | number): string {
  if (typeof value === "number") return digits(value);
  return current === "fa" && value ? `\u2068${value}\u2069` : value;
}

/** `t("servers.ms", { ms: 80 })`. An unknown key comes back as it is. The section `phone` has what reads differently there. */
export function t(key: string, vars: Vars = {}): string {
  const [section, name] = key.split(".");
  const text = (phone() && texts[current].phone[`${section}_${name}`]) || (texts[current][section]?.[name] ?? key);
  return text.replace(/\{(\w+)\}/g, (all, v: string) => (v in vars ? shown(vars[v]) : all));
}

export function plural(key: string, n: number, vars: Vars = {}): string {
  return t(`${key}_${n === 1 ? "one" : "other"}`, { ...vars, n });
}

export function errorText(error: AppError): string {
  const key = `error.${error.code}`;
  const text = t(key, { detail: error.detail ?? "" });
  return text === key ? t("error.internal") : text;
}

/** What the engine or system said, when it adds to the translated text. */
export function errorDetail(error: AppError): string | null {
  const says = ["engineExited", "engineSpawn", "tunnelFailed", "unsupported", "test", "store", "proxy", "autostart", "saveFailed", "updateInstall"];
  return says.includes(error.code) && error.detail ? error.detail : null;
}
