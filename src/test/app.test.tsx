// @vitest-environment jsdom
import { act, cleanup, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { emit } from "@tauri-apps/api/event";
import { clearMocks } from "@tauri-apps/api/mocks";
import { afterEach, describe, expect, it, vi } from "vitest";
import { mockBackend, sampleData, sampleUsage } from "../../dev/backend";
import { setLanguage, t } from "../i18n";
import en from "../i18n/en.json";
import fa from "../i18n/fa.json";
import { ago, date, size } from "../format";
import type { Group, ImportSummary } from "../api";
import App from "../App";

afterEach(async () => {
  cleanup();
  // Listeners are removed a tick after unmounting; the mocks must still be there.
  await new Promise((done) => setTimeout(done, 20));
  clearMocks();
  localStorage.clear();
  setLanguage("en");
});

const go = async (name: string) => {
  await screen.findByRole("heading", { level: 1, name: "Not connected" });
  fireEvent.click(screen.getByRole("button", { name }));
};
const click = (name: string | RegExp) => fireEvent.click(screen.getByRole("button", { name }));

describe("import", () => {
  it("lists every line that failed with its number", async () => {
    mockBackend({
      summary: {
        added: 1,
        failures: [
          { line: 2, reason: "unknown link type" },
          { line: 7, reason: "invalid port" },
        ],
      },
    });
    render(<App />);
    await go("Servers");
    click("Add servers");
    fireEvent.change(await screen.findByLabelText("Paste a link here"), { target: { value: "a\nb" } });
    click("Add these");
    expect(await screen.findByText("Line 2: unknown link type")).toBeTruthy();
    expect(screen.getByText("Line 7: invalid port")).toBeTruthy();
    expect(screen.getByText("2 lines were not imported:")).toBeTruthy();
    expect(screen.getByText("Added 1 server.")).toBeTruthy();
  });
});

describe("insecure profile", () => {
  it("shows the warning before anything connects", async () => {
    const backend = mockBackend();
    render(<App />);
    await go("Servers");
    click("Connect to Warsaw, self signed");
    const dialog = await screen.findByRole("dialog");
    expect(dialog.textContent).toContain("not to check its certificate");
    expect(backend.names()).not.toContain("connect");
    expect(backend.names()).not.toContain("confirm_insecure");

    fireEvent.click(within(dialog).getByRole("button", { name: "Connect anyway" }));
    await waitFor(() => expect(backend.names()).toContain("connect"));
    const names = backend.names();
    expect(names.indexOf("confirm_insecure")).toBeLessThan(names.indexOf("connect"));
  });

  it("does nothing when declined", async () => {
    const backend = mockBackend();
    render(<App />);
    await go("Servers");
    click("Connect to Sofia plain");
    fireEvent.click(within(await screen.findByRole("dialog")).getByRole("button", { name: "Cancel" }));
    expect(screen.queryByRole("dialog")).toBeNull();
    expect(backend.names()).not.toContain("connect");
    expect(backend.names()).not.toContain("confirm_insecure");
  });

  it("asks when a connect from the tray was refused", async () => {
    const backend = mockBackend();
    render(<App />);
    await screen.findByRole("heading", { level: 1, name: "Not connected" });
    backend.set({ status: "disconnected", error: { code: "insecureNotConfirmed", detail: "waw" }, proxyError: null });
    expect((await screen.findByRole("dialog")).textContent).toContain("Warsaw");
  });
});

describe("connecting", () => {
  it("shows the wait and can be cancelled", async () => {
    const backend = mockBackend({ slowConnect: true });
    render(<App />);
    await screen.findByRole("heading", { level: 1, name: "Not connected" });
    click("Connect");
    expect(await screen.findByRole("heading", { level: 1, name: "Connecting" })).toBeTruthy();
    expect(screen.getByText(/up to a minute/)).toBeTruthy();
    click("Cancel");
    expect(await screen.findByRole("heading", { level: 1, name: "Not connected" })).toBeTruthy();
    expect(backend.names()).toContain("disconnect");
  });
});

describe("errors", () => {
  it("shows the proxy error next to the connection error until it clears", async () => {
    const backend = mockBackend({
      state: { status: "disconnected", error: { code: "portInUse", detail: "2090" }, proxyError: { code: "proxy", detail: "denied" } },
    });
    render(<App />);
    expect(await screen.findByText(/Port 2090 is in use/)).toBeTruthy();
    expect(screen.getByText(/Could not put your Windows proxy settings back/)).toBeTruthy();
    backend.set({ status: "disconnected", error: null, proxyError: null });
    await waitFor(() => expect(screen.queryByRole("alert")).toBeNull());
  });
});

describe("Windows proxy while connected", () => {
  const connected = { status: "connected", id: "fra", since: 0 } as const;

  it("does not claim a connection Windows does not use, and offers to take it back", async () => {
    const backend = mockBackend({ state: { ...connected, proxyError: { code: "proxyChanged", detail: null } } });
    render(<App />);
    expect(await screen.findByRole("heading", { level: 1, name: "Windows is not using Vex" })).toBeTruthy();
    expect(document.querySelector(".hero.connected")).toBeNull();
    expect(screen.getByRole("alert").textContent).toContain("Another program or a Windows setting");
    await waitFor(() => expect(screen.getByText(/Frankfurt 2, VLESS/)).toBeTruthy());
    click("Use Vex again");
    await waitFor(() => expect(backend.calls).toContainEqual(["connect", { id: "fra" }]));
    backend.set({ ...connected, proxyError: null });
    expect(await screen.findByRole("heading", { level: 1, name: "Connected" })).toBeTruthy();
    expect(screen.queryByRole("alert")).toBeNull();
  });

  it.each([
    { ...connected, proxyError: { code: "proxyBackup", detail: null } },
    { status: "disconnected", error: null, proxyError: { code: "proxyBackup", detail: null } },
  ] as const)("says once that the earlier settings are lost: %o", async (state) => {
    mockBackend({ state });
    render(<App />);
    expect((await screen.findByRole("alert")).textContent).toContain("proxy settings is damaged");
    expect(screen.queryByText(/keeps trying/)).toBeNull();
    click("Dismiss");
    expect(screen.queryByRole("alert")).toBeNull();
  });
});

describe("a refused switch", () => {
  const state = { status: "connected", id: "fra", since: 0, proxyError: null } as const;

  it("shows why and stays connected", async () => {
    mockBackend({ state });
    render(<App />);
    await screen.findByRole("heading", { level: 1, name: "Connected" });
    await emit("refused", { code: "proxy", detail: "denied" });
    expect((await screen.findByRole("alert")).textContent).toContain("Could not change the Windows proxy settings");
    expect(screen.getByRole("heading", { level: 1, name: "Connected" })).toBeTruthy();
  });

  it("asks about an insecure server chosen in the tray", async () => {
    mockBackend({ state });
    render(<App />);
    await screen.findByText(/Frankfurt 2, VLESS/);
    await emit("refused", { code: "insecureNotConfirmed", detail: "waw" });
    expect((await screen.findByRole("dialog")).textContent).toContain("Warsaw");
    expect(screen.queryByRole("alert")).toBeNull();
  });
});

describe("events", () => {
  it("shows a log line once and test results on their row", async () => {
    mockBackend({ data: sampleData(), logs: [{ seq: 1, time: 0, text: "first line" }] });
    render(<App />);
    await go("Logs");
    await emit("log", { seq: 1, time: 0, text: "first line" });
    await emit("log", { seq: 2, time: 0, text: "second line" });
    expect(await screen.findByText(/second line/)).toBeTruthy();
    expect(screen.getAllByText(/first line/)).toHaveLength(1);
    click("Servers");
    await emit("probe", { id: "waw", kind: "latency", latencyMs: 42, speedMbps: null, error: null });
    expect(await screen.findByText("42 ms")).toBeTruthy();
  });
});

describe("server gone from the list while in use", () => {
  // A timed subscription update can drop or replace the profile without disconnecting.
  it.each([
    [{ status: "connected", id: "gone", since: 0, proxyError: null }, "Connected", "Current server", "Disconnect"],
    [{ status: "connecting", id: "gone" }, "Connecting", /Connecting to the current server\./, "Cancel connecting"],
  ] as const)("names no other server: %o", async (state, title, line, power) => {
    const backend = mockBackend({ state });
    render(<App />);
    expect(await screen.findByRole("heading", { level: 1, name: title })).toBeTruthy();
    const hero = document.querySelector<HTMLElement>(".hero")!;
    await waitFor(() => expect(within(hero).getAllByText(line).length).toBeGreaterThan(0));
    expect(hero.textContent).not.toContain("Frankfurt");
    expect(document.querySelector(".srv[aria-pressed=true]")).toBeNull();
    fireEvent.click(screen.getByRole("button", { name: power }));
    await waitFor(() => expect(backend.names()).toContain("disconnect"));
  });
});

const home = () => screen.findByRole("heading", { level: 1, name: "Not connected" });
const group = (name: string) => screen.getByRole("region", { name });
const groups = () => screen.queryAllByRole("region").map((e) => e.dataset.group).filter(Boolean);
const inGroup = (name: string, button: string) => fireEvent.click(within(group(name)).getByRole("button", { name: button }));
/** The names of the servers in one card. */
const rowsOf = (name: string) => [...group(name).querySelectorAll(".srv-row b")].map((b) => b.textContent);
const card = () => document.querySelector<HTMLElement>(".usage")!;
const paste = (target: Element, text: string) => fireEvent.paste(target, { clipboardData: { getData: () => text } });

/** Sample data with the first subscription changed. */
function plan(change: Partial<Group>) {
  const data = sampleData();
  Object.assign(data.groups[0], change);
  return data;
}

describe("home cards", () => {
  it("lists every group as a card with its servers, loose servers last", async () => {
    mockBackend();
    render(<App />);
    await home();
    expect(groups()).toEqual(["g1", "g2", "manual"]);
    expect(within(group("Sample plan")).getByText(/^4 servers, updated /)).toBeTruthy();
    expect(rowsOf("My servers")).toEqual(["Sofia plain"]);
    expect(group("My servers").querySelector(".usage")).toBeNull();
    expect(screen.queryByRole("tab")).toBeNull();
    for (const name of ["Update My servers", "Edit My servers", "Delete My servers", "Update Testing"]) expect(screen.queryByRole("button", { name })).toBeNull();
  });

  it("choosing a server while disconnected does not connect, the connect button does", async () => {
    const backend = mockBackend();
    render(<App />);
    await home();
    click(/^Istanbul/);
    await waitFor(() => expect(screen.getByRole("button", { name: /^Istanbul/ }).getAttribute("aria-pressed")).toBe("true"));
    expect(backend.calls).toContainEqual(["select_server", { id: "ist" }]);
    expect(backend.names()).not.toContain("connect");
    expect(screen.getByRole("heading", { level: 1, name: "Not connected" })).toBeTruthy();
    click("Connect");
    await screen.findByRole("heading", { level: 1, name: "Connected" });
    expect(backend.calls).toContainEqual(["connect", { id: "ist" }]);
    click(/^Istanbul/);
    expect(backend.names().filter((n) => n === "connect")).toHaveLength(1);
    expect(backend.names()).not.toContain("disconnect");
  });

  it("choosing another server while connected switches to it", async () => {
    const backend = mockBackend({ state: { status: "connected", id: "fra", since: 0, proxyError: null } });
    render(<App />);
    await screen.findByRole("heading", { level: 1, name: "Connected" });
    fireEvent.click(await screen.findByRole("button", { name: /^Istanbul/ }));
    await waitFor(() => expect(backend.calls).toContainEqual(["connect", { id: "ist" }]));
    expect(backend.names()).not.toContain("select_server");
  });

  it("a row on Servers only chooses while disconnected", async () => {
    const backend = mockBackend();
    render(<App />);
    await go("Servers");
    click(/^Istanbul/);
    await waitFor(() => expect(screen.getByRole("button", { name: /^Istanbul/ }).getAttribute("aria-pressed")).toBe("true"));
    expect(backend.names()).not.toContain("connect");
    click("Connect to Istanbul");
    await waitFor(() => expect(backend.calls).toContainEqual(["connect", { id: "ist" }]));
  });

  it("tests the delay of the servers of one card", async () => {
    const backend = mockBackend();
    render(<App />);
    await home();
    inGroup("Testing", "Test delay in Testing");
    await waitFor(() => expect(backend.calls).toContainEqual(["test_latency", { ids: ["waw"] }]));
  });

  it("lists the servers as they were added and marks the one in use", async () => {
    mockBackend();
    render(<App />);
    await home();
    const rows = [...group("Sample plan").querySelectorAll(".srv-row")];
    expect(rows.map((row) => row.querySelector("b")?.textContent)).toEqual(["Frankfurt 2", "Istanbul", "Amsterdam", "Helsinki"]);
    expect(rows.map((row) => row.classList.contains("selected"))).toEqual([true, false, false, false]);
  });

  it("sorts the servers and closes a card, and remembers both", async () => {
    const data = sampleData();
    data.profiles.find((p) => p.id === "fra")!.latencyMs = null;
    mockBackend({ data });
    render(<App />);
    await home();
    const names = () => rowsOf("Sample plan");
    expect(names()).toEqual(["Frankfurt 2", "Istanbul", "Amsterdam", "Helsinki"]);
    fireEvent.click(screen.getByRole("button", { name: "Sort by: Added" }));
    fireEvent.click(screen.getByRole("option", { name: "Delay" }));
    expect(names()).toEqual(["Istanbul", "Amsterdam", "Helsinki", "Frankfurt 2"]);
    const fold = () => group("Sample plan").querySelector<HTMLButtonElement>(".fold")!;
    fireEvent.click(fold());
    expect(fold().getAttribute("aria-expanded")).toBe("false");
    expect(names()).toEqual([]);
    expect([localStorage.getItem("homeSort"), localStorage.getItem("homeFolded")]).toEqual(["delay", "g1"]);
  });

  it("deletes one server after asking", async () => {
    const backend = mockBackend();
    render(<App />);
    await home();
    click("Delete Istanbul");
    const dialog = await screen.findByRole("dialog", { name: "Delete Istanbul?" });
    expect(backend.names()).not.toContain("delete_profiles");
    fireEvent.click(within(dialog).getByRole("button", { name: "Delete" }));
    await waitFor(() => expect(sent(backend, "delete_profiles")).toEqual([{ ids: ["ist"] }]));
    await waitFor(() => expect(screen.queryByRole("button", { name: /^Istanbul/ })).toBeNull());
  });

  it("deletes a group with its servers after asking", async () => {
    const backend = mockBackend();
    render(<App />);
    await home();
    click("Delete Sample plan");
    const dialog = await screen.findByRole("dialog", { name: /Sample plan/ });
    expect(backend.names()).not.toContain("delete_group");
    fireEvent.click(within(dialog).getByRole("button", { name: "Delete" }));
    await waitFor(() => expect(sent(backend, "delete_group")).toEqual([{ id: "g1" }]));
    await waitFor(() => expect(groups()).toEqual(["g2", "manual"]));
  });

  it("renames a group and moves it", async () => {
    const backend = mockBackend();
    render(<App />);
    await home();
    click("Edit Testing");
    const dialog = await screen.findByRole("dialog", { name: "Edit group" });
    const up = within(dialog).getByRole("button", { name: "Move up" });
    fireEvent.click(up);
    await waitFor(() => expect(groups()).toEqual(["g2", "g1", "manual"]));
    expect(within(dialog).getByText("Place 1 of 2")).toBeTruthy();
    expect(up.getAttribute("aria-disabled")).toBe("true");
    fireEvent.click(up);
    expect(sent(backend, "move_group")).toEqual([{ id: "g2", up: true }]);
    fireEvent.change(within(dialog).getByRole("textbox", { name: "Name" }), { target: { value: "Work" } });
    fireEvent.click(within(dialog).getByRole("button", { name: "Save" }));
    await waitFor(() => expect(group("Work")).toBeTruthy());
    expect(sent(backend, "save_group")).toEqual([{ group: { id: "g2", name: "Work", updateHours: 0 } }]);
  });

  it("shows the provider's notice as text and opens its link by group", async () => {
    const backend = mockBackend({ data: plan({ announce: "<b>news</b>", announceUrl: "https://sub.example.org/news" }) });
    render(<App />);
    await home();
    expect(within(group("Sample plan")).getByText("<b>news</b>")).toBeTruthy();
    inGroup("Sample plan", "Open link");
    await waitFor(() => expect(sent(backend, "open_announce_link")).toEqual([{ id: "g1" }]));
    expect(within(group("Testing")).queryByRole("button", { name: "Open link" })).toBeNull();
  });

  it("draws the way of the traffic and the speed", async () => {
    mockBackend({ state: { status: "connected", id: "fra", since: 0, proxyError: null } });
    render(<App />);
    await screen.findByRole("heading", { level: 1, name: "Connected" });
    const route = screen.getByRole("img", { name: /^Traffic goes from this PC/ });
    expect([...route.querySelectorAll("text")].map((x) => x.textContent)).toEqual(["This PC", "Frankfurt 2", "Internet"]);
    expect(route.querySelector(".around")).toBeNull();
    expect(screen.getByRole("img", { name: /^Download and upload speed/ })).toBeTruthy();
  });

  it("points to Add when there is nothing", async () => {
    mockBackend({ data: { ...sampleData(), groups: [], profiles: [] } });
    render(<App />);
    await home();
    expect(screen.getByText(/Press Add/)).toBeTruthy();
    expect(screen.getByRole("button", { name: "Add" })).toBeTruthy();
    expect(groups()).toEqual([]);
  });
});

describe("share with a phone", () => {
  const connected = { status: "connected", id: "fra", since: 0, proxyError: null } as const;
  const toggle = () => screen.getByRole("switch", { name: "Share with your phone" }) as HTMLButtonElement;
  const code = () => screen.queryByRole("img", { name: "QR code for your phone" });

  it("share is disabled until connected", async () => {
    const backend = mockBackend({ vpn: "ready" });
    render(<App />);
    await home();
    expect(toggle().disabled).toBe(true);
    expect(screen.getByText("Connect first, then share.")).toBeTruthy();
    act(() => backend.set(connected));
    await waitFor(() => expect(toggle().disabled).toBe(false));
  });

  it("turning it on shows the QR and turning it off removes it", async () => {
    const backend = mockBackend({ state: connected, vpn: "ready" });
    render(<App />);
    await screen.findByRole("heading", { level: 1, name: "Connected" });
    expect(code()).toBeNull();
    fireEvent.click(toggle());
    await waitFor(() => expect(code()).toBeTruthy());
    expect(toggle().getAttribute("aria-checked")).toBe("true");
    expect(screen.getByText(/^Scan with v2rayNG, v2RayTun or any v2ray app/)).toBeTruthy();
    expect(screen.getByText(/Do not post a picture of it/)).toBeTruthy();
    // A border of 4 modules on every side.
    expect(code()!.getAttribute("viewBox")).toBe("0 0 49 49");
    expect(code()!.querySelector("path")!.getAttribute("d")).toMatch(/^M4 4h7v1h-7z/);

    fireEvent.click(toggle());
    await waitFor(() => expect(code()).toBeNull());
    expect(toggle().getAttribute("aria-checked")).toBe("false");
    expect(sent(backend, "set_share")).toEqual([{ on: true }, { on: false }]);
  });

  it("goes when the connection does", async () => {
    mockBackend({ state: connected, vpn: "ready", sharing: true });
    render(<App />);
    await waitFor(() => expect(code()).toBeTruthy());
    click("Disconnect");
    await waitFor(() => expect(code()).toBeNull());
    expect(toggle().disabled).toBe(true);
  });

  it("a start can be taken back", async () => {
    const backend = mockBackend({ state: connected, vpn: "ready", slowShare: true });
    render(<App />);
    await screen.findByRole("heading", { level: 1, name: "Connected" });
    fireEvent.click(toggle());
    expect(await screen.findByRole("status", { name: "Starting" })).toBeTruthy();
    fireEvent.click(toggle());
    await waitFor(() => expect(screen.queryByRole("status", { name: "Starting" })).toBeNull());
    expect(toggle().getAttribute("aria-checked")).toBe("false");
    expect(sent(backend, "set_share")).toEqual([{ on: true }, { on: false }]);
  });

  it("missing helper opens the setup and keeps the mode", async () => {
    const backend = mockBackend({ state: connected, vpn: "missing" });
    render(<App />);
    await screen.findByRole("heading", { level: 1, name: "Connected" });
    fireEvent.click(toggle());
    const dialog = await screen.findByRole("dialog");
    expect(dialog.textContent).toContain("lets phones on your home network connect when you turn sharing on");
    fireEvent.click(within(dialog).getByRole("button", { name: "Set up" }));
    await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull());
    expect(sent(backend, "set_up_vpn")).toHaveLength(1);
    expect(backend.names()).not.toContain("set_mode");
    // Nothing is shared until it is asked for again.
    expect(toggle().getAttribute("aria-checked")).toBe("false");
    fireEvent.click(toggle());
    await waitFor(() => expect(code()).toBeTruthy());
  });

  it("public network shows what to change", async () => {
    mockBackend({ state: connected, vpn: "ready", shareError: "sharePublic" });
    render(<App />);
    await screen.findByRole("heading", { level: 1, name: "Connected" });
    fireEvent.click(toggle());
    expect((await screen.findByRole("alert")).textContent).toContain("choose Private network");
    expect(screen.queryByRole("dialog")).toBeNull();
    expect(code()).toBeNull();
    expect(toggle().getAttribute("aria-checked")).toBe("false");
  });

  it("new code asks first", async () => {
    const backend = mockBackend({ state: connected, vpn: "ready", sharing: true });
    render(<App />);
    await waitFor(() => expect(code()).toBeTruthy());
    const path = () => code()?.querySelector("path")!.getAttribute("d");
    const before = path();
    click("New code");
    fireEvent.click(within(await screen.findByRole("dialog")).getByRole("button", { name: "Cancel" }));
    expect(backend.names()).not.toContain("new_share_code");
    expect(path()).toBe(before);

    click("New code");
    fireEvent.click(within(await screen.findByRole("dialog")).getByRole("button", { name: "Make a new code" }));
    await waitFor(() => expect(code()).toBeTruthy());
    await waitFor(() => expect(path()).not.toBe(before));
    expect(sent(backend, "new_share_code")).toHaveLength(1);
  });

  it("copies the link", async () => {
    const copied: string[] = [];
    Object.defineProperty(navigator, "clipboard", { configurable: true, value: { writeText: async (text: string) => void copied.push(text) } });
    mockBackend({ state: connected, vpn: "ready", sharing: true });
    render(<App />);
    await waitFor(() => expect(code()).toBeTruthy());
    click("Copy link");
    expect(await screen.findByText("Copied")).toBeTruthy();
    expect(copied).toEqual(["ss://made-up-code-1@192.168.1.20:2091#Vex"]);
  });
});

describe("subscription card", () => {
  it("shows data and time left, and updates", async () => {
    const backend = mockBackend();
    render(<App />);
    await home();
    for (const text of ["64.4 GB / 200 GB", "42 days left"]) expect(card().textContent).toContain(text);
    expect(card().querySelector<HTMLElement>(".bar i")!.style.width).toBe("32%");
    expect(card().querySelector(".bad")).toBeNull();
    click("Update Sample plan");
    await waitFor(() => expect(backend.calls).toContainEqual(["update_group", { id: "g1" }]));
  });

  it("says when the provider sends nothing", async () => {
    mockBackend({ data: plan({ usage: null }) });
    render(<App />);
    await home();
    expect(card().textContent).toContain("Your provider does not send usage info");
    expect(card().querySelector(".bar")).toBeNull();
  });

  it("claims nothing about a provider not yet asked", async () => {
    mockBackend({ data: plan({ usage: null, lastUpdate: null }) });
    render(<App />);
    await home();
    expect(screen.getByText("4 servers, not updated yet")).toBeTruthy();
    expect(card().textContent).not.toContain("does not send");
  });

  it("hides the figures that were not sent", async () => {
    mockBackend({ data: plan({ usage: { upload: null, download: 1024 ** 3, total: null, expire: null } }) });
    render(<App />);
    await home();
    expect(card().textContent).toContain("1 GB");
    for (const text of ["/", "left", "does not send"]) expect(card().textContent).not.toContain(text);
    expect(card().querySelector(".bar")).toBeNull();
  });

  it("shows unlimited as unlimited", async () => {
    mockBackend({ data: plan({ usage: { upload: 0, download: 0, total: 0, expire: 0 } }) });
    render(<App />);
    await home();
    expect(card().textContent).toContain("0 B / Unlimited");
    expect(card().textContent).toContain("No end date");
    expect(card().querySelector(".bad")).toBeNull();
    expect(card().querySelector(".bar")).toBeNull();
  });

  it("marks an expired or used up plan", async () => {
    mockBackend({ data: plan({ usage: { ...sampleUsage(), download: 300 * 1024 ** 3, expire: 1000 } }) });
    render(<App />);
    await home();
    expect([...card().querySelectorAll("b.bad")].map((e) => e.textContent)).toEqual(["304.4 GB / 200 GB", "Expired"]);
    expect(card().querySelector(".bar.bad")).toBeTruthy();
  });
});

describe("update buttons", () => {
  const two = () => {
    const data = sampleData();
    Object.assign(data.groups[1], { hasSubscription: true });
    return data;
  };

  it("Update all fetches every subscription", async () => {
    const backend = mockBackend({ data: two() });
    render(<App />);
    await home();
    click("Update all");
    await waitFor(() => expect(sent(backend, "update_group")).toEqual([{ id: "g1" }, { id: "g2" }]));
    await waitFor(() => expect((screen.getByRole("button", { name: "Update all" }) as HTMLButtonElement).disabled).toBe(false));
    expect(screen.getByText("4 servers, updated just now")).toBeTruthy();
  });

  it("shows why an update failed", async () => {
    mockBackend({ data: plan({ updateError: { code: "httpStatus", detail: "403" } }) });
    render(<App />);
    await home();
    expect(screen.getByRole("alert").textContent).toContain("403");
    expect(group("Sample plan").querySelector<HTMLElement>(".group-head .bad")!.title).toContain("403");
  });
});

describe("add", () => {
  it("reads the clipboard only when opened and adds a subscription in one click", async () => {
    const backend = mockBackend({
      offer: { kind: "subscription", host: "sub.example.org", count: 0 },
      summary: { added: 3, failures: [], group: "g2", error: null },
    });
    render(<App />);
    await home();
    expect(backend.names()).not.toContain("read_clipboard");
    click("Add");
    const dialog = await screen.findByRole("dialog");
    expect(await within(dialog).findByText("sub.example.org")).toBeTruthy();
    expect(within(dialog).queryByRole("textbox")).toBeNull();
    fireEvent.click(within(dialog).getByRole("button", { name: "Add this subscription" }));
    expect(await screen.findByText("Added 3 servers.")).toBeTruthy();
    expect(screen.queryByRole("dialog")).toBeNull();
    expect(backend.names()).toContain("add_clipboard");
    expect(within(group("Testing")).getByRole("button", { expanded: true })).toBeTruthy();
  });

  it("offers the server links it found", async () => {
    mockBackend({ offer: { kind: "links", host: null, count: 2 } });
    render(<App />);
    await home();
    click("Add");
    expect(await screen.findByRole("button", { name: "Add 2 servers" })).toBeTruthy();
  });

  it("has a paste box when the clipboard holds nothing", async () => {
    const backend = mockBackend();
    render(<App />);
    await home();
    click("Add");
    const box = await screen.findByRole("textbox");
    fireEvent.change(box, { target: { value: "trojan://made-up" } });
    click("Add these");
    await waitFor(() => expect(backend.calls).toContainEqual(["add_text", { text: "trojan://made-up" }]));
    expect(await screen.findByText("Added 1 server.")).toBeTruthy();

  });

  it("keeps the other ways in the dialog", async () => {
    const backend = mockBackend();
    render(<App />);
    await home();
    for (const [name, command] of [
      ["Scan a QR code on my screen", "import_qr"],
      ["Choose a QR image", "import_qr"],
      ["Import from Nekoray", "import_nekoray"],
    ]) {
      click("Add");
      click(name);
      await waitFor(() => expect(backend.names()).toContain(command));
    }
  });

  it("uses the same dialog on Servers", async () => {
    mockBackend({ offer: { kind: "links", host: null, count: 2 } });
    render(<App />);
    await go("Servers");
    expect(screen.queryByRole("textbox")).toBeNull();
    click("Add servers");
    expect(await screen.findByRole("button", { name: "Add 2 servers" })).toBeTruthy();
    expect(screen.getByRole("dialog").textContent).toContain("Scan a QR code on my screen");
  });

  it("says when nothing was new", async () => {
    mockBackend({ summary: { added: 0, existing: 2, failures: [] } });
    render(<App />);
    await home();
    paste(document.body, "trojan://made-up");
    expect(await screen.findByText("Already added.")).toBeTruthy();
    expect(screen.queryByText(/^Added \d/)).toBeNull();
  });

  it("ignores Ctrl+V while another dialog is open", async () => {
    const backend = mockBackend();
    render(<App />);
    await go("Servers");
    click("Connect to Warsaw, self signed");
    await screen.findByRole("dialog");
    paste(document.body, "trojan://made-up");
    expect(backend.names()).not.toContain("add_text");
  });

  it("ignores a held Ctrl+V outside text fields", async () => {
    mockBackend();
    render(<App />);
    await go("Servers");
    const held = { code: "KeyV", key: "v", ctrlKey: true, repeat: true };
    // `false`: the default, which is the paste, was prevented.
    expect(fireEvent.keyDown(document.body, held)).toBe(false);
    expect(fireEvent.keyDown(document.body, { ...held, repeat: false })).toBe(true);
    expect(fireEvent.keyDown(screen.getByRole("searchbox"), held)).toBe(true);
  });

  it("queues an add made while another runs", async () => {
    let finish = (_: ImportSummary) => {};
    const first = new Promise<ImportSummary>((done) => (finish = done));
    const options = { summary: first as unknown as ImportSummary };
    const backend = mockBackend(options);
    render(<App />);
    await home();
    paste(document.body, "trojan://one");
    paste(document.body, "trojan://two");
    await waitFor(() => expect(backend.names()).toContain("add_text"));
    expect(backend.names().filter((n) => n === "add_text")).toHaveLength(1);
    options.summary = { added: 2, failures: [] };
    finish({ added: 1, failures: [] });
    expect(await screen.findByText("Added 2 servers.")).toBeTruthy();
    expect(screen.getByText("Added 1 server.")).toBeTruthy();
    expect(backend.calls).toContainEqual(["add_text", { text: "trojan://two" }]);
  });

  it("adds on Ctrl+V outside text fields only", async () => {
    const backend = mockBackend({ summary: { added: 0, failures: [], group: "g2", error: { code: "network", detail: null } } });
    render(<App />);
    await go("Servers");
    paste(screen.getByRole("searchbox"), "https://sub.example.org/made-up");
    expect(backend.names()).not.toContain("add_text");
    paste(document.body, "https://sub.example.org/made-up");
    await waitFor(() => expect(backend.calls).toContainEqual(["add_text", { text: "https://sub.example.org/made-up" }]));
    expect((await screen.findByRole("alert")).textContent).toContain("Could not reach the address");
  });
});

const sent = (backend: ReturnType<typeof mockBackend>, cmd: string) => backend.calls.filter(([name]) => name === cmd).map(([, args]) => args);

describe("Whole PC mode", () => {
  it("whole_pc_without_setup_opens_dialog", async () => {
    const backend = mockBackend();
    render(<App />);
    await home();
    click("Whole PC (VPN)");
    const dialog = await screen.findByRole("dialog");
    expect(dialog.textContent).toContain("Vex needs permission once to install a small helper.");
    expect(backend.names()).not.toContain("set_up_vpn");

    fireEvent.click(within(dialog).getByRole("button", { name: "Set up" }));
    await waitFor(() => expect(screen.getByRole("button", { name: "Whole PC (VPN)" }).getAttribute("aria-pressed")).toBe("true"));
    expect(screen.queryByRole("dialog")).toBeNull();
    expect(backend.names()).toContain("set_up_vpn");
  });

  it("strict_change_while_connected_shows_reconnect_in_settings_and_home", async () => {
    const data = sampleData();
    data.settings.mode = "WholePc";
    const state = { status: "connected", id: "fra", since: 0, mode: "WholePc", proxyError: null } as const;
    const backend = mockBackend({ data, state, vpn: "ready" });
    render(<App />);
    await screen.findByRole("heading", { level: 1, name: "Connected" });
    click("Settings");
    const note = "Reconnect to use your changes.";
    expect(screen.queryByText(note)).toBeNull();
    fireEvent.click(screen.getByRole("switch", { name: en.settings.strict }));
    expect(await screen.findByText(note)).toBeTruthy();
    click("Home");
    expect(screen.getByText(note)).toBeTruthy();
    click("Settings");
    click("Reconnect");
    await waitFor(() => expect(screen.queryByText(note)).toBeNull());
    expect(sent(backend, "connect")).toEqual([{ id: "fra" }]);
  });

  it("broken_helper_can_be_set_up_again", async () => {
    const data = sampleData();
    data.settings.mode = "WholePc";
    const backend = mockBackend({ data, vpn: "broken" });
    render(<App />);
    await home();
    // From Home, by choosing the mode that is already on.
    click("Whole PC (VPN)");
    fireEvent.click(within(await screen.findByRole("dialog")).getByRole("button", { name: "Cancel" }));
    // And from Settings, next to Remove.
    click("Settings");
    expect(await screen.findByText("The helper does not answer. Set it up again.")).toBeTruthy();
    expect(screen.getByRole("button", { name: "Remove" })).toBeTruthy();
    click("Set up");
    fireEvent.click(within(await screen.findByRole("dialog")).getByRole("button", { name: "Set up" }));
    expect(await screen.findByText("Set up and ready.")).toBeTruthy();
    expect(sent(backend, "set_up_vpn")).toHaveLength(1);
  });

  it("choosing_the_mode_in_use_asks_nothing_when_the_helper_works", async () => {
    const data = sampleData();
    data.settings.mode = "WholePc";
    const backend = mockBackend({ data, vpn: "ready" });
    render(<App />);
    await home();
    click("Whole PC (VPN)");
    await waitFor(() => expect(backend.names()).toContain("vpn_setup"));
    expect(screen.queryByRole("dialog")).toBeNull();
    expect(backend.names()).not.toContain("set_mode");
  });

  it("connect_that_needed_setup_goes_on_after_it", async () => {
    const data = sampleData();
    data.settings.mode = "WholePc";
    const backend = mockBackend({ data, vpn: "missing" });
    render(<App />);
    await home();
    click("Connect");
    fireEvent.click(within(await screen.findByRole("dialog")).getByRole("button", { name: "Set up" }));
    expect(await screen.findByRole("heading", { level: 1, name: "Connected" })).toBeTruthy();
    expect(sent(backend, "connect")).toEqual([{ id: "fra" }, { id: "fra" }]);
  });

  it("the_same_error_is_shown_once", async () => {
    const error = { code: "vpnTimeout", detail: null };
    mockBackend({ state: { status: "disconnected", error, proxyError: null } });
    render(<App />);
    expect(await screen.findAllByRole("alert")).toHaveLength(1);
    await act(() => emit("refused", { ...error }));
    expect(screen.getAllByRole("alert")).toHaveLength(1);
    await act(() => emit("refused", { code: "vpnBusy", detail: null }));
    expect(screen.getAllByRole("alert")).toHaveLength(2);
  });

  it("custom_server_disables_whole_pc_with_reason", async () => {
    const data = sampleData();
    data.profiles[0].protocol = "Custom";
    mockBackend({ data });
    render(<App />);
    await home();
    expect((screen.getByRole("button", { name: "Whole PC (VPN)" }) as HTMLButtonElement).disabled).toBe(true);
    expect(screen.getByText("Custom configs only work in System proxy mode.")).toBeTruthy();
  });

  it("blocked_state_offers_unblock", async () => {
    const backend = mockBackend({ state: { status: "blocked", error: { code: "vpnGone", detail: null } } });
    render(<App />);
    expect(await screen.findByRole("heading", { level: 1, name: "Internet blocked" })).toBeTruthy();
    expect(screen.getByText("The VPN is not running, so the internet stays blocked. Reconnect, or unblock to go online without it.")).toBeTruthy();
    click("Reconnect");
    await waitFor(() => expect(sent(backend, "connect")).toEqual([{ id: "fra" }]));
    backend.set({ status: "blocked", error: { code: "vpnGone", detail: null } });
    fireEvent.click(await screen.findByRole("button", { name: "Unblock" }));
    expect(await home()).toBeTruthy();
    expect(backend.names()).toContain("disconnect");
  });
});

describe("rules", () => {
  const addDomain = async (value: string) => {
    click("Add rule");
    fireEvent.change(screen.getByLabelText("Domain or address"), { target: { value } });
    click("Save rule");
  };

  const pick = async () => {
    const dialog = await screen.findByRole("dialog");
    fireEvent.change(within(dialog).getByLabelText("Search running apps"), { target: { value: "game.exe" } });
    fireEvent.click(await within(dialog).findByRole("button", { name: /game\.exe/ }));
  };
  const GAME = "C:\\Games\\Sample\\game.exe";
  const saved = (backend: ReturnType<typeof mockBackend>) => sent(backend, "save_rules").map((a) => (a as any).rules);

  it("has no tab of its own", async () => {
    mockBackend();
    render(<App />);
    await home();
    expect(within(screen.getByRole("navigation")).queryByRole("button", { name: "Rules" })).toBeNull();
    expect(screen.getByRole("heading", { level: 2, name: "Rules" })).toBeTruthy();
  });

  it("an app is added, turned off and removed on Home", async () => {
    const backend = mockBackend();
    render(<App />);
    await home();
    expect(screen.getByRole("heading", { level: 2, name: "Apps that skip the VPN" })).toBeTruthy();
    click("Add app");
    await pick();
    const chip = await screen.findByRole("button", { name: "game" });
    expect(chip.getAttribute("aria-pressed")).toBe("true");
    expect(screen.getByText("1 app goes around it")).toBeTruthy();
    fireEvent.click(chip);
    expect(chip.getAttribute("aria-pressed")).toBe("false");
    expect(screen.queryByText("1 app goes around it")).toBeNull();
    click("Remove game from the list");
    await waitFor(() => expect(saved(backend)).toHaveLength(3));
    expect(saved(backend).map((r) => r.apps)).toEqual([[{ path: GAME, on: true }], [{ path: GAME, on: false }], []]);
    expect(saved(backend)[0].app_mode).toBe("Except");
  });

  it("only the chosen apps can use the VPN", async () => {
    const backend = mockBackend();
    render(<App />);
    await home();
    click("Only selected");
    expect(screen.getByRole("heading", { level: 2, name: "Apps that use the VPN" })).toBeTruthy();
    expect(screen.getByText(/^No app is chosen yet, so for now everything uses the VPN/)).toBeTruthy();
    click("Add app");
    await pick();
    expect(await screen.findByText("All but 1 app go around it")).toBeTruthy();
    await waitFor(() => expect(saved(backend)).toHaveLength(2));
    expect(saved(backend)[1]).toMatchObject({ app_mode: "Only", apps: [{ path: GAME, on: true }] });
  });

  it("a refused change goes back and says why", async () => {
    const data = sampleData();
    data.settings.rules.apps = [{ path: "C:\\Games\\Sample\\not a program", on: true }];
    mockBackend({ data });
    render(<App />);
    await home();
    click("Only selected");
    expect(await screen.findByText("Pick a program file ending in .exe.")).toBeTruthy();
    expect(screen.getByRole("button", { name: "All except selected" }).getAttribute("aria-pressed")).toBe("true");
  });

  it("an app can still be blocked", async () => {
    const backend = mockBackend();
    render(<App />);
    await home();
    click("Add rule");
    fireEvent.click(screen.getByRole("button", { name: /^Rule type/ }));
    fireEvent.click(screen.getByRole("option", { name: "App" }));
    click("Choose an app");
    await pick();
    click("Save rule");
    await waitFor(() => expect(saved(backend)).toHaveLength(1));
    expect(saved(backend)[0].custom).toMatchObject([{ target: { App: GAME } }]);
  });

  it("bad_domain_shows_error_on_its_row", async () => {
    mockBackend();
    render(<App />);
    await home();
    await addDomain("not a domain");
    const error = await screen.findByText("Enter a domain like example.com.");
    expect(error.closest("li")!.querySelector("input")!.value).toBe("not a domain");
    expect(screen.queryByRole("button", { name: /^Delete the rule/ })).toBeNull();
  });

  it("rule_change_shows_reconnect", async () => {
    const backend = mockBackend({ state: { status: "connected", id: "fra", since: 0, proxyError: null } });
    render(<App />);
    await screen.findByRole("heading", { level: 1, name: "Connected" });
    expect(screen.queryByText("Reconnect to use your changes.")).toBeNull();
    await addDomain("example.org");
    expect(await screen.findByText("Reconnect to use your changes.")).toBeTruthy();
    click("Reconnect");
    await waitFor(() => expect(screen.queryByText("Reconnect to use your changes.")).toBeNull());
    expect(sent(backend, "connect")).toEqual([{ id: "fra" }]);
  });

  it("listbox_works_with_keyboard", async () => {
    const backend = mockBackend();
    render(<App />);
    await home();
    await addDomain("example.org");
    const button = await screen.findByRole("button", { name: "Action for example.org: Direct" });
    fireEvent.keyDown(button, { key: "ArrowDown" });
    const list = screen.getByRole("listbox");
    expect(document.activeElement).toBe(list);
    fireEvent.keyDown(list, { key: "Escape" });
    expect(screen.queryByRole("listbox")).toBeNull();
    expect(document.activeElement).toBe(button);

    fireEvent.keyDown(button, { key: "ArrowDown" });
    fireEvent.keyDown(screen.getByRole("listbox"), { key: "ArrowDown" });
    fireEvent.keyDown(screen.getByRole("listbox"), { key: "Enter" });
    expect(await screen.findByRole("button", { name: "Action for example.org: Block" })).toBeTruthy();
    await waitFor(() => expect(sent(backend, "save_rules")).toHaveLength(2));
  });

  it("moves a rule by button and by keyboard", async () => {
    mockBackend();
    render(<App />);
    await home();
    const names = () => within(screen.getByRole("list", { name: "Rules" })).getAllByRole("listitem").map((li) => li.querySelector("b")?.textContent);
    await addDomain("one.example.org");
    await screen.findByText("one.example.org");
    await addDomain("two.example.org");
    await screen.findByText("two.example.org");
    click("Move two.example.org up");
    expect(names()).toEqual(["two.example.org", "one.example.org"]);
    fireEvent.keyDown(screen.getByText("two.example.org"), { key: "ArrowDown", altKey: true });
    expect(names()).toEqual(["one.example.org", "two.example.org"]);
  });
});

describe("desktop window", () => {
  it("has its own window buttons, also over a dialog", async () => {
    const backend = mockBackend();
    render(<App />);
    await screen.findByRole("heading", { level: 1, name: "Not connected" });
    click("Minimize");
    click("Maximize");
    click("Close");
    await waitFor(() => expect(backend.names()).toEqual(expect.arrayContaining(["plugin:window|minimize", "plugin:window|toggle_maximize", "plugin:window|close"])));
    click("Delete Istanbul");
    expect(within(await screen.findByRole("dialog")).getByRole("button", { name: "Minimize" })).toBeTruthy();
  });

  it("keeps the browser menu and reload away, except the menu in a text field", async () => {
    mockBackend();
    render(<App />);
    await go("Servers");
    expect(fireEvent.contextMenu(document.body)).toBe(false);
    expect(fireEvent.contextMenu(screen.getByRole("searchbox"))).toBe(true);
    expect(fireEvent.keyDown(document.body, { code: "F5" })).toBe(false);
    expect(fireEvent.keyDown(document.body, { code: "KeyC", ctrlKey: true })).toBe(true);
  });
});

describe("on a phone", () => {
  it("shows only what works there, and says phone", async () => {
    const agent = vi.spyOn(navigator, "userAgent", "get").mockReturnValue("Mozilla/5.0 (Linux; Android 14; wv)");
    try {
      const backend = mockBackend();
      render(<App />);
      await home();
      expect(document.querySelector(".titlebar, .modes, .share-card, .share")).toBeNull();
      expect(document.querySelector(".route")?.textContent).toContain("This phone");
      click("Servers");
      expect(screen.queryByRole("button", { name: /^Test speed/ })).toBeNull();
      expect(screen.queryByRole("button", { name: "Speed" })).toBeNull();
      click("Add servers");
      const dialog = await screen.findByRole("dialog");
      expect(within(dialog).queryByRole("button", { name: /QR|Nekoray/ })).toBeNull();
      expect(dialog.textContent).not.toContain("Ctrl");
      fireEvent.click(within(dialog).getByRole("button", { name: "Cancel" }));
      click("Logs");
      expect(screen.queryByRole("button", { name: "Save to file" })).toBeNull();
      click("Settings");
      expect(screen.getByRole("button", { name: "Language: English" })).toBeTruthy();
      expect(screen.queryByRole("switch")).toBeNull();
      expect(screen.queryByLabelText(/Proxy port/)).toBeNull();
      expect(backend.names()).not.toContain("vpn_setup");
    } finally {
      agent.mockRestore();
    }
  });

  it("puts the servers first on Home, and tests their delay there and in Servers", async () => {
    const agent = vi.spyOn(navigator, "userAgent", "get").mockReturnValue("Mozilla/5.0 (Linux; Android 14; wv)");
    try {
      const backend = mockBackend();
      render(<App />);
      await home();
      expect(document.querySelector(".board > .stack")?.querySelector(".servers")).toBeTruthy();
      inGroup("Sample plan", "Test delay in Sample plan");
      await waitFor(() => expect(backend.calls).toContainEqual(["test_latency", { ids: ["fra", "ist", "ams", "hel"] }]));
      await waitFor(() => expect(document.querySelector(".servers .srv-list")?.textContent).toContain("90 ms"));
      click("Servers");
      click("Delay");
      click("Test delay");
      await waitFor(() => expect(backend.names().filter((name) => name === "test_latency")).toHaveLength(2));
    } finally {
      agent.mockRestore();
    }
  });

  it("asks for the Quick Settings button, and says how to add it by hand", async () => {
    const agent = vi.spyOn(navigator, "userAgent", "get").mockReturnValue("Mozilla/5.0 (Linux; Android 14; wv)");
    try {
      for (const [tile, says] of [
        [true, "The Vex button is in Quick Settings."],
        [false, "swipe down twice"],
      ] as const) {
        const backend = mockBackend({ tile });
        const { unmount } = render(<App />);
        await home();
        click("Settings");
        click("Add button");
        await waitFor(() => expect(document.querySelector("main")?.textContent).toContain(says));
        expect(backend.names()).toContain("add_tile");
        unmount();
      }
    } finally {
      agent.mockRestore();
    }
  });
});

describe("copy and controls", () => {
  it("no_native_select", async () => {
    mockBackend();
    render(<App />);
    await home();
    for (const name of ["Home", "Servers", "Logs", "Settings"]) {
      click(name);
      expect(document.querySelector("select")).toBeNull();
    }
  });

  it("strings_have_no_em_dash", () => {
    expect(JSON.stringify([en, fa])).not.toMatch(/[\u2013\u2014]/);
  });
});

describe("Persian", () => {
  const flat = (all: Record<string, Record<string, string>>) =>
    Object.entries(all).flatMap(([section, texts]) => Object.entries(texts).map(([key, text]) => [`${section}.${key}`, text] as const));

  it("has every text, with the same places to fill in", () => {
    const places = (text: string) => (text.match(/\{\w+\}/g) ?? []).sort();
    const persian = new Map(flat(fa));
    expect([...persian.keys()].sort()).toEqual(flat(en).map(([key]) => key).sort());
    for (const [key, text] of flat(en)) expect([key, places(persian.get(key)!)]).toEqual([key, places(text)]);
  });

  it("is written with Persian letters", () => {
    // Arabic yeh and kaf look alike but are other letters.
    expect(JSON.stringify(fa)).not.toMatch(/[\u064a\u0643]/);
  });

  it("is switched on in Settings and turns the window around", async () => {
    const backend = mockBackend();
    render(<App />);
    await go("Settings");
    click("Language: English");
    fireEvent.click(screen.getByRole("option", { name: "فارسی" }));
    expect(await screen.findByRole("heading", { level: 1, name: "تنظیمات" })).toBeTruthy();
    expect(backend.calls.some(([name, args]) => name === "save_settings" && (args as { settings: { language: string } }).settings.language === "fa")).toBe(true);
    expect([document.documentElement.lang, document.documentElement.dir]).toEqual(["fa", "rtl"]);
    click("خانه");
    // This PC is where reading starts, so the traffic runs to the left.
    expect(document.querySelector(".route .base")?.getAttribute("d")).toBe("M690 40H110");
    expect(document.querySelector(".chart")?.getAttribute("dir")).toBe("ltr");
    click("تنظیمات");
    click("زبان: فارسی");
    fireEvent.click(screen.getByRole("option", { name: "English" }));
    expect(await screen.findByRole("heading", { level: 1, name: "Settings" })).toBeTruthy();
    expect(document.documentElement.dir).toBe("ltr");
  });

  it("uses Persian digits and dates, and leaves ports and names alone", () => {
    setLanguage("fa");
    expect(size(135.6 * 1024 ** 3)).toBe("۱۳۵٫۶ گیگابایت");
    expect(ago(0, 7200)).toBe("۲ ساعت پیش");
    expect(date(1801612800)).toContain("بهمن");
    expect(t("servers.ms", { ms: 80 })).toContain("۸۰");
    expect(t("error.portInUse", { detail: "2090" })).toContain("2090");
    expect(t("servers.connect", { name: "Frankfurt 2" })).toContain("\u2068Frankfurt 2\u2069");
  });
});

describe("data usage", () => {
  it("lists each program's traffic and resets the chosen server after a yes", async () => {
    const backend = mockBackend();
    render(<App />);
    await screen.findByRole("heading", { level: 1 });
    click(t("nav.usage"));
    expect(await screen.findByText("launcher")).toBeTruthy();
    expect(screen.getByText(t("data.other"))).toBeTruthy();
    click(t("data.reset"));
    expect(sent(backend, "reset_usage")).toHaveLength(0);
    fireEvent.click(within(screen.getByRole("dialog")).getByRole("button", { name: t("data.reset") }));
    expect(await screen.findByText(t("data.none"))).toBeTruthy();
    expect(sent(backend, "reset_usage")).toEqual([{ server: null }]);
  });
});

describe("usage, VPN only", () => {
  it("hides what went around the VPN, counts shares without it and is remembered", async () => {
    mockBackend();
    render(<App />);
    await screen.findByRole("heading", { level: 1 });
    click(t("nav.usage"));
    await screen.findByText("launcher");
    click(t("data.vpnOnly"));
    expect([...document.querySelectorAll(".used tbody b")].map((b) => b.textContent)).toEqual(["game", "Other"]);
    expect([...document.querySelectorAll(".used .portion .small-note")].map((s) => s.textContent)).toEqual(["77%", "23%"]);
    expect(screen.queryByRole("heading", { name: t("data.direct") })).toBeNull();
    expect(localStorage.getItem("usageVpnOnly")).toBe("1");
    click(t("data.vpnOnly"));
    expect(screen.getByText("launcher")).toBeTruthy();
  });
});

describe("usage table", () => {
  const names = () => [...document.querySelectorAll(".used tbody b")].map((b) => b.textContent);
  const header = (key: string) => screen.getByRole("columnheader", { name: t(`data.${key}`) });
  const sortBy = (key: string) => fireEvent.click(within(header(key)).getByRole("button"));

  it("starts with the largest total, sorts by a header and turns around on a second click", async () => {
    mockBackend();
    render(<App />);
    await screen.findByRole("heading", { level: 1 });
    click(t("nav.usage"));
    await screen.findByText("launcher");
    expect(names()).toEqual(["game", "Other", "launcher"]);
    expect(header("total").getAttribute("aria-sort")).toBe("descending");

    sortBy("total");
    expect(names()).toEqual(["launcher", "Other", "game"]);
    expect(header("total").getAttribute("aria-sort")).toBe("ascending");

    sortBy("app");
    expect(names()).toEqual(["game", "launcher", "Other"]);
    expect(header("app").getAttribute("aria-sort")).toBe("ascending");
    expect(header("total").hasAttribute("aria-sort")).toBe(false);

    sortBy("up");
    expect(names()).toEqual(["game", "Other", "launcher"]);
    sortBy("down");
    expect(names()).toEqual(["game", "launcher", "Other"]);
    sortBy("share");
    expect(names()).toEqual(["game", "Other", "launcher"]);
  });

  it("writes shares with Persian digits and the Persian percent sign", async () => {
    const data = sampleData();
    data.settings.language = "fa";
    mockBackend({ data });
    render(<App />);
    await screen.findByRole("heading", { level: 1 });
    click(fa.nav.usage);
    await screen.findByText("launcher");
    const shares = [...document.querySelectorAll(".used .portion .small-note")].map((s) => s.textContent);
    expect(shares).toHaveLength(3);
    for (const share of shares) expect(share).toMatch(/^[۰-۹]+٪$/);
  });
});

describe("credit in Settings", () => {
  it.each([
    ["en", "© 2026 The Vex author"],
    ["fa", "© ۲۰۲۶ سازندهٔ Vex"],
  ] as const)("shows it and opens the project page (%s)", async (language, line) => {
    const data = sampleData();
    data.settings.language = language;
    const backend = mockBackend({ data });
    render(<App />);
    fireEvent.click(await screen.findByRole("button", { name: (language === "fa" ? fa : en).nav.settings }));
    expect(await screen.findByText(line)).toBeTruthy();
    click("github.com/alirezabehnamnik/vex");
    await waitFor(() => expect(sent(backend, "open_project_page")).toHaveLength(1));
    expect(sent(backend, "open_project_page")[0]).toEqual({});
  });
});

describe("update check", () => {
  const notice = () => screen.queryByText("Vex 0.3.0 is available.");

  it("tells of a newer release at start, and installs nothing by itself", async () => {
    const backend = mockBackend({ release: "0.3.0" });
    render(<App />);
    await waitFor(() => expect(notice()).toBeTruthy());
    expect(screen.getByText("Vex disconnects, installs it and opens again.")).toBeTruthy();
    click("Dismiss");
    expect(notice()).toBeNull();
    expect(backend.names()).not.toContain("install_update");
  });

  it("shows how far the download is, on every screen", async () => {
    const backend = mockBackend({ release: "0.3.0", updateTo: 48 });
    render(<App />);
    await waitFor(() => expect(notice()).toBeTruthy());
    click("Update");
    expect(await screen.findByText("48%")).toBeTruthy();
    expect(screen.getByText("Downloading Vex 0.3.0")).toBeTruthy();
    expect(screen.getByRole("progressbar").getAttribute("aria-valuenow")).toBe("48");
    expect(screen.queryByRole("button", { name: "Update" })).toBeNull();
    expect(screen.queryByRole("button", { name: "Dismiss" })).toBeNull();
    await go("Settings");
    expect(screen.getByText("48%")).toBeTruthy();
    await act(() => emit("update", 100));
    expect(screen.getByText("Installing Vex 0.3.0")).toBeTruthy();
    expect(sent(backend, "install_update")).toHaveLength(1);
  });

  it("says why an update failed, and offers the release page and another try", async () => {
    const backend = mockBackend({ release: "0.3.0", updateError: { code: "updateNotGenuine", detail: null } });
    render(<App />);
    await waitFor(() => expect(notice()).toBeTruthy());
    click("Update");
    expect((await screen.findByRole("alert")).textContent).toContain("The file is not signed by Vex, so it was not installed.");
    expect(screen.queryByRole("progressbar")).toBeNull();
    click("Open release page");
    await waitFor(() => expect(sent(backend, "open_release_page")).toHaveLength(1));
    click("Try again");
    await waitFor(() => expect(sent(backend, "install_update")).toHaveLength(2));
    await screen.findByRole("alert");
    click("Dismiss");
    expect(screen.queryByRole("alert")).toBeNull();
  });

  it("shows what Windows said when the installer did not start", async () => {
    mockBackend({ release: "0.3.0", updateError: { code: "updateInstall", detail: "access denied" } });
    render(<App />);
    await waitFor(() => expect(notice()).toBeTruthy());
    click("Update");
    expect(await screen.findByText("access denied")).toBeTruthy();
  });

  it("offers the update again on a phone, where the user may say no to Android", async () => {
    const agent = vi.spyOn(navigator, "userAgent", "get").mockReturnValue("Mozilla/5.0 (Linux; Android 14; wv)");
    try {
      const backend = mockBackend({ release: "0.3.0" });
      render(<App />);
      expect(await screen.findByText("Android asks you before it installs it.")).toBeTruthy();
      click("Update");
      await waitFor(() => expect(sent(backend, "install_update")).toHaveLength(1));
      expect(await screen.findByRole("button", { name: "Update" })).toBeTruthy();
    } finally {
      agent.mockRestore();
    }
  });

  it("reads right in Persian", async () => {
    const data = sampleData();
    data.settings.language = "fa";
    mockBackend({ data, release: "0.3.0", updateTo: 48 });
    render(<App />);
    fireEvent.click(await screen.findByRole("button", { name: fa.update.install }));
    expect(await screen.findByText("۴۸٪")).toBeTruthy();
    expect(screen.getByText("در حال دانلود نسخه \u20680.3.0\u2069")).toBeTruthy();
  });

  it.each([{}, { releaseFails: true }])("says nothing at start otherwise %#", async (options) => {
    const backend = mockBackend(options);
    render(<App />);
    await screen.findByRole("heading", { level: 1 });
    await waitFor(() => expect(backend.names()).toContain("check_update"));
    expect(screen.queryByRole("button", { name: "Open release page" })).toBeNull();
    expect(screen.queryByText("Could not check for updates.")).toBeNull();
    expect(screen.queryByRole("alert")).toBeNull();
  });

  it.each([
    [{}, "Vex is up to date."],
    [{ releaseFails: true }, "Could not check for updates."],
  ])("answers the button in Settings %#", async (options, answer) => {
    mockBackend(options);
    render(<App />);
    await go("Settings");
    click("Check for updates");
    expect(await screen.findByText(answer)).toBeTruthy();
  });
});
