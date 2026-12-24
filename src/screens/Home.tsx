import { useEffect, useState } from "react";
import { api, asError, type Group, type Mode, type Profile } from "../api";
import { AppsCard } from "../components/AppsCard";
import { Chart } from "../components/Chart";
import { Icon } from "../components/Icon";
import { Listbox } from "../components/Listbox";
import { ReconnectNote } from "../components/ReconnectNote";
import { RemoveDialog } from "../components/RemoveDialog";
import { RouteMap } from "../components/RouteMap";
import { RulesCard } from "../components/RulesCard";
import { ShareCard } from "../components/ShareCard";
import { Subscription } from "../components/Subscription";
import { ago, amount, byDelay, kind, SORT_LABEL, SORTS, sortServers, speed, type Sort } from "../format";
import { errorText, plural, t } from "../i18n";
import { phone } from "../phone";
import type { Vex } from "../store";
import { useDelayTest } from "../useDelayTest";
import { useRules } from "../useRules";

/** The tab of the servers that have no group. */
export const MANUAL = "manual";
/** Speed is not tested on this screen. */
const HOME_SORTS = SORTS.filter((s) => s !== "speed");

type Props = {
  vex: Vex;
  onConnect: (id: string) => void;
  onPick: (id: string) => void;
  onDisconnect: () => void;
  /** Again to the server in use, with what is saved now. */
  onReconnect: () => void;
  cancelling: boolean;
  tab: string | null;
  onTab: (id: string) => void;
  onAdd: () => void;
  adding: boolean;
};

/** The server in use. Only when disconnected: the last used or the fastest, which the button would connect to. */
function chosen(vex: Vex): Profile | undefined {
  const { state, data } = vex;
  if (!data) return;
  // An update can drop the profile in use; traffic still goes to it, so never name another.
  if (state?.status === "connected" || state?.status === "connecting") return data.profiles.find((p) => p.id === state.id);
  const id = data.settings.lastProfile;
  return data.profiles.find((p) => p.id === id) ?? byDelay(data.profiles)[0];
}

function Elapsed({ name }: { name: string }) {
  const [seconds, setSeconds] = useState(0);
  useEffect(() => {
    const timer = setInterval(() => setSeconds((s) => s + 1), 1000);
    return () => clearInterval(timer);
  }, []);
  return <p className="sub">{t("home.waiting", { name, seconds })}</p>;
}

export function Home({ vex, onConnect, onPick, onDisconnect, onReconnect, cancelling, tab, onTab, onAdd, adding }: Props) {
  const { state, flow } = vex;
  const data = vex.data!;
  const { testing, testDelay } = useDelayTest(vex);
  const rules = useRules(vex);
  /** What is being updated: every subscription, or one of them. */
  const [updating, setUpdating] = useState<string | null>(null);
  const [removing, setRemoving] = useState<Group | Profile | null>(null);
  const [sort, setSort] = useState<Sort>(() => HOME_SORTS.find((s) => s === localStorage.getItem("homeSort")) ?? "added");
  /** The groups whose list is closed. */
  const [folded, setFolded] = useState(() => (localStorage.getItem("homeFolded") ?? "").split(",").filter(Boolean));
  const status = state?.status ?? "disconnected";
  const server = chosen(vex);
  const connected = status === "connected";
  const connecting = status === "connecting";
  const active = connected || connecting;
  const current = state?.status === "connected" || state?.status === "connecting" ? state.id : null;
  const blocked = status === "blocked";
  const mode = data.settings.mode;
  // Only the engine on this side can run a config of the user's own.
  const custom = server?.protocol === "Custom";
  // The server runs, but Windows does not send its traffic there.
  const bypassed = state?.status === "connected" && state.proxyError?.code === "proxyChanged";

  const title = blocked
    ? "home.blocked"
    : connecting
      ? cancelling
        ? "home.cancelling"
        : "home.connecting"
      : bypassed
        ? "home.bypassed"
        : connected
          ? "home.connected"
          : "home.disconnected";
  const power = connecting ? "home.cancelConnect" : connected ? "home.disconnect" : "home.connect";

  const tabs = data.groups.map((g) => ({ id: g.id, name: g.name }));
  if (data.profiles.some((p) => p.groupId === null)) tabs.push({ id: MANUAL, name: t("home.myServers") });
  const open = [tab, server && (server.groupId ?? MANUAL)].find((id) => tabs.some((x) => x.id === id)) ?? tabs[0]?.id;
  const group = data.groups.find((g) => g.id === open);
  const list = sortServers(data.profiles.filter((p) => (p.groupId ?? MANUAL) === open), sort);

  const subscriptions = data.groups.filter((g) => g.hasSubscription).map((g) => g.id);
  /** Its Update fetches the list again. Without a subscription it tests the servers. */
  const fetches = !!group?.hasSubscription;
  const busy = fetches ? updating !== null : testing.size > 0;
  const fetching = fetches && (updating === group.id || updating === "all");
  const updateLabel = t(fetching ? "servers.updating" : "usage.update");
  const updateAllLabel = t(updating === "all" ? "servers.updating" : "home.updateAll");
  const testLabel = t(testing.size ? "servers.testing" : "servers.testAll");
  const shut = !!open && folded.includes(open);
  const count = plural("servers.count", list.length);
  const summary = !fetches
    ? count
    : group.lastUpdate
      ? t("home.updated", { count, ago: ago(group.lastUpdate, Math.floor(Date.now() / 1000)) })
      : t("home.neverUpdated", { count });

  function update(ids: string[], what: string) {
    setUpdating(what);
    vex.setFailure(null);
    // A failure is kept on its group and shown on its tab.
    void Promise.allSettled(ids.map((id) => api.updateGroup(id))).finally(() => setUpdating(null));
  }

  function pickSort(next: Sort) {
    setSort(next);
    localStorage.setItem("homeSort", next);
  }

  function fold(id: string) {
    const next = folded.includes(id) ? folded.filter((x) => x !== id) : [...folded, id];
    setFolded(next);
    localStorage.setItem("homeFolded", next.join(","));
  }

  function pickMode(next: Mode) {
    if (next === mode) {
      // Chosen again because it does not work: offer the setup it may need.
      if (next === "WholePc" && status === "disconnected") {
        api.vpnSetup().then((setup) => {
          vex.setVpn(setup);
          if (setup !== "ready") vex.setSetup({ use: true });
        }, vex.fail);
      }
      return;
    }
    vex.setFailure(null);
    api.setMode(next).catch((e) => {
      const error = asError(e);
      if (error.code !== "vpnSetup" && error.code !== "vpnUpdate") return vex.setFailure(error);
      vex.setVpn(error.code === "vpnSetup" ? "missing" : "needsUpdate");
      vex.setSetup({ use: true });
    });
  }

  const traffic = (
    <div className="stack">
      <section className="card">
        <h2>
          {t("home.speed")}
          {connected && <small>{t("home.session", { amount: amount(flow.total) })}</small>}
        </h2>
        <div className="speeds">
          <span>
            <i className="key down" />
            <b className="num">{connected ? speed(flow.down[flow.down.length - 1]) : speed(0)}</b> {t("home.down")}
          </span>
          <span>
            <i className="key up" />
            <b className="num">{connected ? speed(flow.up[flow.up.length - 1]) : speed(0)}</b> {t("home.up")}
          </span>
        </div>
        <Chart flow={flow} live={connected} />
      </section>
      <AppsCard vex={vex} state={rules} />
      <RulesCard vex={vex} state={rules} />
    </div>
  );

  return (
    <div className="stack home">
      {connected && data.reconnect && <ReconnectNote onReconnect={onReconnect} />}
      <section className={`hero ${bypassed ? "disconnected" : status}`}>
        <button
          id="power"
          aria-label={t(power)}
          title={t(power)}
          disabled={(!active && !server) || cancelling}
          onClick={() => (active ? onDisconnect() : server && onConnect(server.id))}
        >
          <Icon name={connecting ? "stop" : "power"} />
        </button>
        <div className="headline">
          <h1 aria-live="polite">{t(title)}</h1>
          {blocked ? (
            <>
              <p className="sub">{t("home.blockedSub")}</p>
              <div className="row">
                <button className="ghost" disabled={!server} onClick={() => server && onConnect(server.id)}>
                  {t("home.reconnect")}
                </button>
                <button className="ghost" onClick={onDisconnect}>
                  {t("home.unblock")}
                </button>
              </div>
            </>
          ) : connecting ? (
            <Elapsed key={current ?? ""} name={server?.name ?? t("home.currentInline")} />
          ) : !server ? (
            <p className="sub">{t(connected ? "home.currentServer" : "home.noServer")}</p>
          ) : connected ? (
            <p className="sub">
              {server.latencyMs === null
                ? t("home.where", { name: server.name, kind: kind(server) })
                : t("home.whereMs", { name: server.name, kind: kind(server), ms: server.latencyMs })}
            </p>
          ) : (
            <p className="sub">{t("home.press", { name: server.name })}</p>
          )}
          {connecting && (
            <button className="ghost" disabled={cancelling} onClick={onDisconnect}>
              {t("common.cancel")}
            </button>
          )}
        </div>
        {!phone() && (
          <div className="modes">
            <div className="mode">
              <button aria-pressed={mode === "SystemProxy"} onClick={() => pickMode("SystemProxy")}>
                {t("home.modeProxy")}
              </button>
              <button aria-pressed={mode === "WholePc"} disabled={custom} title={custom ? t("error.vpnCustom") : undefined} onClick={() => pickMode("WholePc")}>
                {t("home.modeVpn")}
              </button>
            </div>
            {custom && <p className="small">{t("error.vpnCustom")}</p>}
          </div>
        )}
        <RouteMap name={server?.name ?? t("home.server")} apps={rules.rules.apps.filter((a) => a.on).length} only={rules.rules.app_mode === "Only"} room={rules.rules.apps.length > 0} />
      </section>

      <div className="board">
        {!phone() && traffic}

        <div className="stack">
          <section className="card list servers">
            <div className="row">
              <h2>{t("home.servers")}</h2>
              <span className="push" />
              {open && <Listbox label={t("servers.sortLabel")} value={sort} options={HOME_SORTS.map((s) => ({ value: s, label: t(SORT_LABEL[s]) }))} onChange={pickSort} />}
              {subscriptions.length > 0 && (
                <button className="icon-button" aria-busy={updating === "all"} aria-label={updateAllLabel} title={updateAllLabel} disabled={updating !== null} onClick={() => update(subscriptions, "all")}>
                  <Icon name="refreshAll" />
                </button>
              )}
              <button className="button sun" disabled={adding} onClick={onAdd}>
                <Icon name="plus" /> {t("home.add")}
              </button>
            </div>
            {tabs.length > 0 && (
              <div className="tabs" role="tablist" aria-label={t("servers.groupLabel")}>
                {tabs.map((x) => {
                  const failed = data.groups.find((g) => g.id === x.id)?.updateError;
                  return (
                    <button key={x.id} role="tab" aria-selected={x.id === open} title={failed ? errorText(failed) : undefined} onClick={() => onTab(x.id)}>
                      {x.name}
                      {failed && <Icon name="alert" size={14} />}
                    </button>
                  );
                })}
              </div>
            )}
            {!open ? (
              <p className="empty">{t("home.empty")}</p>
            ) : (
              <>
                <div className="row">
                  <button className="fold" aria-expanded={!shut} onClick={() => fold(open)}>
                    <Icon name="chevron" size={14} />
                    <span>
                      <b dir="auto">{group?.name ?? t("home.myServers")}</b>
                      <span className="count">{summary}</span>
                    </span>
                  </button>
                  <button
                    className="icon-button"
                    aria-busy={fetching}
                    aria-label={updateLabel}
                    title={updateLabel}
                    disabled={busy || (!fetches && !list.length)}
                    onClick={() => (fetches ? update([group.id], group.id) : testDelay(list.map((p) => p.id)))}
                  >
                    <Icon name="refresh" />
                  </button>
                  <button className="icon-button" aria-busy={testing.size > 0} aria-label={testLabel} title={testLabel} disabled={!list.length || testing.size > 0} onClick={() => testDelay(list.map((p) => p.id))}>
                    <Icon name="bolt" />
                  </button>
                  {group && (
                    <button className="icon-button" aria-label={t("servers.remove", { name: group.name })} title={t("servers.remove", { name: group.name })} onClick={() => setRemoving(group)}>
                      <Icon name="trash" />
                    </button>
                  )}
                </div>
                {!shut && (
                  <>
                    {group?.hasSubscription && <Subscription group={group} />}
                    {list.length === 0 && <p className="empty">{t("home.emptyGroup")}</p>}
                    <ul className="srv-list">
                      {list.map((p) => (
                        <li key={p.id} className={p.id === server?.id ? "srv-row selected" : "srv-row"}>
                          <button className="srv" aria-pressed={p.id === server?.id} onClick={() => onPick(p.id)}>
                            <b dir="auto">{p.name}</b>
                            <span dir="ltr">{kind(p)}</span>
                            <i className={p.testError ? "bad" : ""}>
                              {testing.has(p.id) ? (
                                <span className="skeleton" aria-label={t("servers.testing")} />
                              ) : p.latencyMs !== null ? (
                                t("servers.ms", { ms: p.latencyMs })
                              ) : (
                                p.testError && t("error.test")
                              )}
                            </i>
                          </button>
                          <button className="icon-button" aria-label={t("servers.remove", { name: p.name })} title={t("servers.remove", { name: p.name })} onClick={() => setRemoving(p)}>
                            <Icon name="trash" />
                          </button>
                        </li>
                      ))}
                    </ul>
                  </>
                )}
              </>
            )}
          </section>
          {!phone() && <ShareCard vex={vex} />}
        </div>
        {/* On a phone the servers come first: that is what one opens Vex for. */}
        {phone() && traffic}
      </div>
      {removing && <RemoveDialog item={removing} vex={vex} onClose={() => setRemoving(null)} />}
    </div>
  );
}
