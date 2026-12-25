import { emit } from "@tauri-apps/api/event";
import { mockIPC, mockWindows } from "@tauri-apps/api/mocks";
import type { AppData, AppError, ClipboardOffer, ImportSummary, LogLine, Profile, Program, ShareView, State, UsageView, VpnSetup } from "../src/api";

const server = (id: string, name: string, rest: Partial<Profile>): Profile => ({
  id,
  groupId: "g1",
  name,
  server: `${id}.example.net`,
  port: 443,
  protocol: "VLESS",
  transport: "TCP",
  security: "tls",
  engine: "sing-box",
  warning: null,
  latencyMs: null,
  speedMbps: null,
  testError: null,
  ...rest,
});

const GB = 1024 ** 3;

/** 64.4 of 200 GB used, 42 days left. */
export const sampleUsage = () => ({
  upload: 4.4 * GB,
  download: 60 * GB,
  total: 200 * GB,
  expire: Math.floor(Date.now() / 1000) + 42 * 86400 + 3600,
});

export function sampleData(): AppData {
  return {
    groups: [
      { id: "g1", name: "Sample plan", hasSubscription: true, subscriptionHost: "sub.example.org", updateHours: 12, lastUpdate: 1798000000, updateError: null, usage: sampleUsage(), announce: null, announceUrl: null },
      { id: "g2", name: "Testing", hasSubscription: false, subscriptionHost: null, updateHours: null, lastUpdate: null, updateError: null, usage: null, announce: null, announceUrl: null },
    ],
    profiles: [
      server("fra", "Frankfurt 2", { security: "reality", transport: "XHTTP", engine: "Xray", latencyMs: 86, speedMbps: 74.2 }),
      server("ist", "Istanbul", { protocol: "Trojan", transport: "WebSocket", latencyMs: 112 }),
      server("ams", "Amsterdam", { protocol: "Hysteria2", latencyMs: 139 }),
      server("hel", "Helsinki", { protocol: "Shadowsocks 2022", security: "none", port: 8388, latencyMs: 171 }),
      server("waw", "Warsaw, self signed", { groupId: "g2", protocol: "Trojan", warning: "certificate" }),
      server("sof", "Sofia plain", { groupId: null, protocol: "VMess", security: "none", port: 80, warning: "unencrypted", testError: { code: "test", detail: "no answer within 10 s" } }),
    ],
    settings: { language: "en", mixedPort: 2090, startWithWindows: false, autoConnect: true, lastProfile: "fra", mode: "SystemProxy", strict: false, rules: { preset: "Everything", app_mode: "Except", apps: [], custom: [] } },
    notices: [],
    reconnect: false,
  };
}

export type Options = {
  data?: AppData;
  state?: State;
  logs?: LogLine[];
  summary?: ImportSummary;
  /** What Android says when Vex asks to add its tile. */
  tile?: boolean;
  /** What the clipboard holds, as the Rust side would describe it. */
  offer?: ClipboardOffer;
  slowConnect?: boolean;
  loading?: boolean;
  /** The Whole PC helper. Missing unless said. */
  vpn?: VpnSetup;
  sharing?: boolean;
  /** Why sharing cannot start. */
  shareError?: string;
  /** Leave sharing in its start. */
  slowShare?: boolean;
  /** The newer version GitHub has. None unless said. */
  release?: string;
  /** GitHub cannot be asked. */
  releaseFails?: boolean;
  /** How far the download gets, in percent. It stays there, or fails with `updateError`. */
  updateTo?: number;
  updateError?: AppError;
};

/** Looks like a QR code, and holds nothing. */
const sampleQr = (seed: number) =>
  Array.from({ length: 41 }, (_, y) =>
    Array.from({ length: 41 }, (_, x) => {
      const [cx, cy] = [Math.min(x, 40 - x), Math.min(y, 40 - y)];
      if (cx < 8 && cy < 8 && !(x > 20 && y > 20)) {
        const ring = Math.max(Math.abs(cx - 3), Math.abs(cy - 3));
        return ring === 3 || ring < 2 ? "1" : "0";
      }
      return (x * 7 + y * 13 + x * y * seed) % 5 < 2 ? "1" : "0";
    }).join(""),
  );

export const counts = (up: number, down: number) => ({ up, down });
const none = () => ({ vpn: counts(0, 0), direct: counts(0, 0) });
const sampleCounts = (): UsageView => ({
  since: 1790000000,
  total: { vpn: counts(5e7, 9e8), direct: counts(1e7, 2e8) },
  apps: [
    { path: "C:\\Games\\Sample\\game.exe", bytes: { vpn: counts(3e7, 7e8), direct: counts(0, 0) } },
    { path: "C:\\Games\\Sample\\launcher.exe", bytes: { vpn: counts(0, 0), direct: counts(1e7, 2e8) } },
    { path: "", bytes: { vpn: counts(2e7, 2e8), direct: counts(0, 0) } },
  ],
});

const sampleApps: Program[] = [
  { name: "game", path: "C:\\Games\\Sample\\game.exe" },
  { name: "launcher", path: "C:\\Games\\Sample\\launcher.exe" },
];

export function mockBackend(options: Options = {}) {
  const data = options.data ?? sampleData();
  let state: State = options.state ?? { status: "disconnected", error: null, proxyError: null };
  let logs = options.logs ?? [];
  let vpn: VpnSetup = options.vpn ?? "missing";
  let code = 1;
  let used = sampleCounts();
  let share: ShareView = { on: false, link: null, qr: null, error: null };
  const setShare = (on: boolean, error: AppError | null = null) => {
    share = on ? { on, link: `ss://made-up-code-${code}@192.168.1.20:2091#Vex`, qr: sampleQr(code), error } : { on, link: null, qr: null, error };
    void emit("share", null);
  };
  const calls: [string, unknown][] = [];

  const set = (next: State) => {
    state = next;
    void emit("state", state);
  };
  const off = (error: AppError | null = null): State => ({ status: "disconnected", error, proxyError: null });

  mockWindows("main");
  mockIPC(
    (cmd, args) => {
      calls.push([cmd, args]);
      const a = (args ?? {}) as Record<string, any>;
      switch (cmd) {
        case "check_update":
          if (options.releaseFails) throw { code: "network", detail: null };
          return options.release ?? null;
        case "install_update":
          void emit("update", options.updateTo ?? 100);
          if (options.updateError) throw options.updateError;
          return options.updateTo === undefined ? null : new Promise(() => {});
        case "open_release_page":
        case "open_project_page":
          return null;
        case "get_state":
          return state;
        case "list_data":
          return options.loading ? new Promise(() => {}) : structuredClone(data);
        case "get_logs":
          return logs;
        case "connect":
          if (data.settings.mode === "WholePc" && (vpn === "missing" || vpn === "needsUpdate")) {
            const error = { code: vpn === "missing" ? "vpnSetup" : "vpnUpdate", detail: null };
            set(off(error));
            throw error;
          }
          set({ status: "connecting", id: a.id });
          data.reconnect = false;
          if (!options.slowConnect) set({ status: "connected", id: a.id, since: Date.now(), proxyError: null });
          void emit("data", null);
          return null;
        case "select_server":
          data.settings.lastProfile = a.id;
          void emit("data", null);
          return null;
        case "disconnect":
          set(off());
          setShare(false);
          return null;
        case "confirm_insecure": {
          const p = data.profiles.find((p) => p.id === a.id);
          if (p) p.warning = null;
          void emit("data", null);
          return null;
        }
        case "get_share":
          return share;
        case "set_share":
          if (!a.on) {
            setShare(false);
            return null;
          }
          if (vpn !== "ready") throw { code: vpn === "needsUpdate" ? "vpnUpdate" : "vpnSetup", detail: null };
          if (options.shareError) {
            setShare(false, { code: options.shareError, detail: null });
            throw share.error;
          }
          if (options.slowShare) return new Promise(() => {});
          setShare(true);
          return null;
        case "new_share_code":
          code++;
          if (share.on) setShare(true);
          return null;
        case "read_clipboard":
          return options.offer ?? { kind: "none", host: null, count: 0 };
        
        case "add_text":
        case "add_clipboard":
          return options.summary ?? { added: 1, failures: [] };
        case "update_group": {
          const group = data.groups.find((g) => g.id === a.id);
          if (group) group.lastUpdate = Math.floor(Date.now() / 1000);
          void emit("data", null);
          return { added: 0, failures: [] };
        }
        case "clear_logs":
          logs = [];
          return null;
        case "save_logs":
          return true;
        case "vpn_setup":
          return vpn;
        case "set_up_vpn":
          vpn = "ready";
          void emit("vpnSetup", { state: vpn, open: false });
          return true;
        case "move_group": {
          const at = data.groups.findIndex((g) => g.id === a.id);
          const to = at + (a.up ? -1 : 1);
          if (at >= 0 && data.groups[to]) [data.groups[at], data.groups[to]] = [data.groups[to], data.groups[at]];
          void emit("data", null);
          return null;
        }
        case "save_group": {
          const group = data.groups.find((g) => g.id === a.group.id);
          if (group) group.name = a.group.name;
          else data.groups.push({ id: `g${data.groups.length + 1}`, name: a.group.name, hasSubscription: false, subscriptionHost: null, updateHours: null, lastUpdate: null, updateError: null, usage: null, announce: null, announceUrl: null });
          void emit("data", null);
          return group?.id ?? data.groups[data.groups.length - 1].id;
        }
        case "open_announce_link":
          return null;
        case "delete_group":
          data.groups = data.groups.filter((g) => g.id !== a.id);
          data.profiles = data.profiles.filter((p) => p.groupId !== a.id);
          void emit("data", null);
          return null;
        case "delete_profiles":
          data.profiles = data.profiles.filter((p) => !a.ids.includes(p.id));
          void emit("data", null);
          return null;
        case "remove_vpn":
          vpn = "missing";
          data.settings.mode = "SystemProxy";
          void emit("data", null);
          return true;
        case "set_mode":
          if (a.mode === "WholePc" && vpn !== "ready") throw { code: vpn === "missing" ? "vpnSetup" : "vpnUpdate", detail: null };
          data.settings.mode = a.mode;
          void emit("data", null);
          return null;
        case "save_rules": {
          for (const rule of a.rules.custom) {
            const domain = rule.target.Domain;
            if (domain !== undefined && !/^[^\s.]+(\.[^\s.]+)+$/.test(domain.trim())) throw { code: "ruleDomain", detail: rule.id };
          }
          if (a.rules.apps.some((app: { path: string }) => !/\.exe$/i.test(app.path))) throw { code: "ruleApp", detail: null };
          data.settings.rules = a.rules;
          data.reconnect = state.status === "connected";
          void emit("data", null);
          return null;
        }
        case "save_settings":
          if (state.status === "connected" && data.settings.mode === "WholePc" && a.settings.strict !== undefined) {
            data.reconnect ||= a.settings.strict !== data.settings.strict;
          }
          Object.assign(data.settings, a.settings);
          void emit("data", null);
          return null;
        case "running_apps":
          return sampleApps;
        case "app_info":
          return (a.paths as string[]).map((path) => ({ path, name: path.split("\\").pop()!.replace(/\.exe$/i, ""), icon: null }));
        case "get_usage":
          return used;
        case "reset_usage":
          used = { since: used.since, total: none(), apps: [] };
          return null;
        case "pick_app":
          return { name: "picked", path: "C:\\Apps\\picked.exe" };
        case "test_latency":
          for (const id of a.ids as string[]) {
            const p = data.profiles.find((x) => x.id === id)!;
            p.latencyMs = 90;
            p.testError = null;
            void emit("probe", { id, kind: "latency", latencyMs: 90, speedMbps: null, error: null });
          }
          void emit("data", null);
          return null;
        case "test_speed":
          return 50;
        case "add_tile":
          return options.tile ?? true;
        default:
          return null;
      }
    },
    { shouldMockEvents: true },
  );
  if (options.sharing) setShare(true);
  return { calls, set, names: () => calls.map(([cmd]) => cmd) };
}
