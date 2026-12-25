// The commands, events and shapes of the Rust side (src-tauri/src/commands.rs).
import { invoke } from "@tauri-apps/api/core";
import { listen } from "@tauri-apps/api/event";

export type AppError = { code: string; detail: string | null };

export type State =
  | { status: "disconnected"; error: AppError | null; proxyError: AppError | null }
  | { status: "connecting"; id: string }
  | { status: "connected"; id: string; since: number; mode?: Mode; proxyError: AppError | null }
  /** The VPN dropped and strict mode still blocks the internet. */
  | { status: "blocked"; error: AppError };

export type Mode = "SystemProxy" | "WholePc";
export type VpnSetup = "missing" | "leftover" | "needsUpdate" | "broken" | "ready";
export type Action = "Vpn" | "Direct" | "Block";
export type Target = { App: string } | { Domain: string } | { Ip: string };
export type Rule = { id: string; target: Target; action: Action; enabled: boolean };
/** An app of the list; off keeps it at hand without using it. */
export type AppRule = { path: string; on: boolean };
/** Every app but the listed ones uses the VPN, or only the listed ones. */
export type AppMode = "Except" | "Only";
export type RuleSet = { preset: "Everything" | "IranDirect"; app_mode: AppMode; apps: AppRule[]; custom: Rule[] };
/** A program a rule can name. */
export type Program = { name: string; path: string; icon?: string | null };
export type Counts = { up: number; down: number };
/** What went through the VPN, and what went around it. */
export type Split = { vpn: Counts; direct: Counts };
/** An empty path is what no program could be named for. */
export type UsageView = { since: number; total: Split; apps: { path: string; bytes: Split }[] };

export type Group = {
  id: string;
  name: string;
  hasSubscription: boolean;
  subscriptionHost: string | null;
  updateHours: number | null;
  lastUpdate: number | null;
  updateError: AppError | null;
  usage: Usage | null;
  /** The provider's notice. Their text: only ever shown as text. */
  announce: string | null;
  announceUrl: string | null;
};

/** What the provider says about a plan. 0 in `total` or `expire` is unlimited. */
export type Usage = {
  upload: number | null;
  download: number | null;
  total: number | null;
  expire: number | null;
};

/** What the clipboard would add. */
export type ClipboardOffer = { kind: "subscription" | "links" | "none"; host: string | null; count: number };

export type Profile = {
  id: string;
  groupId: string | null;
  name: string;
  server: string;
  port: number;
  protocol: string;
  transport: string;
  security: "none" | "tls" | "reality";
  engine: "sing-box" | "Xray";
  warning: "certificate" | "unencrypted" | null;
  latencyMs: number | null;
  speedMbps: number | null;
  testError: AppError | null;
};

export type Language = "en" | "fa";

export type Settings = {
  language: Language;
  mixedPort: number;
  startWithWindows: boolean;
  autoConnect: boolean;
  lastProfile: string | null;
  mode: Mode;
  strict: boolean;
  rules: RuleSet;
};

export type AppData = {
  groups: Group[];
  profiles: Profile[];
  settings: Settings;
  notices: AppError[];
  /** The connection was made with other rules than those saved now. */
  reconnect: boolean;
};
export type ImportSummary = {
  added: number;
  /** Servers that were already there. */
  existing?: number;
  failures: { line: number; reason: string }[];
  /** The subscription group that was added. */
  group?: string | null;
  /** Why its list could not be had. */
  error?: AppError | null;
};
/** Sharing with a phone. The link and the rows of its QR code are there only while it is on. */
export type ShareView = { on: boolean; link: string | null; qr: string[] | null; error: AppError | null };
export type LogLine = { seq: number; time: number; text: string };
export type Traffic = { up: number; down: number; totalUp: number; totalDown: number };
export type Probe = {
  id: string;
  kind: "latency" | "speed";
  latencyMs: number | null;
  speedMbps: number | null;
  error: AppError | null;
};
export type GroupInput = { id?: string; name: string; subscriptionUrl?: string; updateHours?: number };
export type SettingsInput = Pick<Settings, "mixedPort" | "startWithWindows" | "autoConnect"> & { strict?: boolean; language?: Language };

export const api = {
  /** The newer version on GitHub, or null. Fails if it could not be asked. */
  checkUpdate: () => invoke<string | null>("check_update"),
  /** Downloads it, checks it and starts its installer. Each percent is an `update` event. On Windows this ends Vex. */
  installUpdate: () => invoke<void>("install_update"),
  /** Phone only. Asks to add the Quick Settings tile; whether it is there now. */
  addTile: () => invoke<boolean>("add_tile"),
  openReleasePage: () => invoke<void>("open_release_page"),
  openProjectPage: () => invoke<void>("open_project_page"),
  getState: () => invoke<State>("get_state"),
  listData: () => invoke<AppData>("list_data"),
  connect: (id: string) => invoke<void>("connect", { id }),
  disconnect: () => invoke<void>("disconnect"),
  selectServer: (id: string) => invoke<void>("select_server", { id }),
  addText: (text: string) => invoke<ImportSummary>("add_text", { text }),
  readClipboard: () => invoke<ClipboardOffer>("read_clipboard"),
  addClipboard: () => invoke<ImportSummary>("add_clipboard"),
  importQr: (source: "file" | "screen") => invoke<ImportSummary | null>("import_qr", { source }),
  importNekoray: () => invoke<ImportSummary | null>("import_nekoray"),
  saveGroup: (group: GroupInput) => invoke<string>("save_group", { group }),
  moveGroup: (id: string, up: boolean) => invoke<void>("move_group", { id, up }),
  /** Opens the link of a group's notice. The address stays on the other side. */
  openAnnounceLink: (id: string) => invoke<void>("open_announce_link", { id }),
  deleteGroup: (id: string) => invoke<void>("delete_group", { id }),
  updateGroup: (id: string) => invoke<ImportSummary>("update_group", { id }),
  deleteProfiles: (ids: string[]) => invoke<void>("delete_profiles", { ids }),
  confirmInsecure: (id: string) => invoke<void>("confirm_insecure", { id }),
  testLatency: (ids: string[]) => invoke<void>("test_latency", { ids }),
  testSpeed: (id: string) => invoke<number>("test_speed", { id }),
  saveSettings: (settings: SettingsInput) => invoke<void>("save_settings", { settings }),
  getLogs: () => invoke<LogLine[]>("get_logs"),
  clearLogs: () => invoke<void>("clear_logs"),
  saveLogs: () => invoke<boolean>("save_logs"),
  vpnSetup: () => invoke<VpnSetup>("vpn_setup"),
  /** False if the user said no to the Windows prompt. */
  setUpVpn: () => invoke<boolean>("set_up_vpn"),
  removeVpn: () => invoke<boolean>("remove_vpn"),
  setMode: (mode: Mode) => invoke<void>("set_mode", { mode }),
  saveRules: (rules: RuleSet) => invoke<void>("save_rules", { rules }),
  runningApps: () => invoke<Program[]>("running_apps"),
  getShare: () => invoke<ShareView>("get_share"),
  setShare: (on: boolean) => invoke<void>("set_share", { on }),
  newShareCode: () => invoke<void>("new_share_code"),
  pickApp: () => invoke<Program | null>("pick_app"),
  appInfo: (paths: string[]) => invoke<Program[]>("app_info", { paths }),
  getUsage: (server: string | null) => invoke<UsageView>("get_usage", { server }),
  resetUsage: (server: string | null) => invoke<void>("reset_usage", { server }),
};

/** `refused` is a connect that failed and left the current connection as it was. */
type Events = { state: State; refused: AppError; log: LogLine; traffic: Traffic; probe: Probe; data: null; vpnSetup: { state: VpnSetup; open: boolean }; share: null; update: number };

export function on<K extends keyof Events>(event: K, handler: (payload: Events[K]) => void) {
  return listen<Events[K]>(event, (e) => handler(e.payload));
}

/** A rejected command is an `AppError`; anything else is a bug. */
export function asError(value: unknown): AppError {
  const known = typeof value === "object" && value !== null && "code" in value;
  return known ? (value as AppError) : { code: "internal", detail: null };
}
