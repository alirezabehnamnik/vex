import { useEffect, useState } from "react";
import { api, asError, type AppError, type UsageView } from "../api";
import { AppIcon } from "../components/AppIcon";
import { Dialog } from "../components/Dialog";
import { Icon } from "../components/Icon";
import { Listbox } from "../components/Listbox";
import { amount, date, percent } from "../format";
import { errorText, language, t } from "../i18n";
import type { Vex } from "../store";
import { useApps } from "../useApps";
import { FIRST, down, next, sortRows, up, vpnOnly, type Column } from "../usageSort";

const EVERY = 2000;

const COLUMNS: Column[] = ["app", "down", "up", "total", "share"];

export function Usage({ vex }: { vex: Vex }) {
  const { profiles, settings } = vex.data!;
  const [server, setServer] = useState("");
  const [view, setView] = useState<UsageView | null>(null);
  const [error, setError] = useState<AppError | null>(null);
  const [asking, setAsking] = useState(false);
  /** Read again after a reset. */
  const [round, setRound] = useState(0);
  const app = useApps(view?.apps.map((a) => a.path) ?? []);
  const [sort, setSort] = useState(FIRST);
  const [only, setOnly] = useState(() => localStorage.getItem("usageVpnOnly") === "1");

  useEffect(() => {
    let gone = false;
    const read = () =>
      api.getUsage(server || null).then(
        (next) => !gone && setView(next),
        (e) => !gone && setError(asError(e)),
      );
    void read();
    const timer = setInterval(read, EVERY);
    return () => {
      gone = true;
      clearInterval(timer);
    };
  }, [server, round]);

  function choose(id: string) {
    setView(null);
    setError(null);
    setServer(id);
  }

  function reset() {
    setAsking(false);
    setError(null);
    api.resetUsage(server || null).then(
      () => setRound((n) => n + 1),
      (e) => setError(asError(e)),
    );
  }

  function toggleOnly() {
    setOnly(!only);
    localStorage.setItem("usageVpnOnly", only ? "0" : "1");
  }

  const shown = view && only ? vpnOnly(view) : view;
  const chosen = profiles.find((p) => p.id === server);
  const all = shown ? down(shown.total) + up(shown.total) : 0;
  const name = (path: string) => (path ? app(path).name : t("data.other"));

  return (
    <div className="stack fill">
      <header className="page-head">
        <h1>{t("data.title")}</h1>
        {view && <span className="note">{t("data.since", { date: date(view.since) })}</span>}
        <Listbox
          label={t("data.server")}
          value={server}
          options={[{ value: "", label: t("data.allServers") }, ...profiles.map((p) => ({ value: p.id, label: p.name }))]}
          onChange={choose}
        />
        <button className="button toggle" aria-pressed={only} title={t("data.vpnOnlyHint")} onClick={toggleOnly}>
          <Icon name="shield" /> {t("data.vpnOnly")}
        </button>
        <button className="button" disabled={!view?.apps.length} onClick={() => setAsking(true)}>
          <Icon name="refresh" /> {t("data.reset")}
        </button>
      </header>
      {error && (
        <p className="bad small" role="alert">
          {errorText(error)}
        </p>
      )}
      {settings.mode === "SystemProxy" && <p className="hint">{t("data.proxyNote")}</p>}
      {shown ? (
        <>
          <div className="totals">
            {(only ? (["vpn"] as const) : (["vpn", "direct"] as const)).map((route) => (
              <section key={route} className="card">
                <h2>{t(`data.${route}`)}</h2>
                <strong className="num">{amount(shown.total[route].down + shown.total[route].up)}</strong>
                <p className="hint">{t("data.downUp", { down: amount(shown.total[route].down), up: amount(shown.total[route].up) })}</p>
              </section>
            ))}
          </div>
          <div className="card used">
            {shown.apps.length ? (
              <table aria-label={t("data.title")}>
                <thead>
                  <tr>
                    {COLUMNS.map((c) => (
                      <th key={c} scope="col" aria-sort={sort.by === c ? (sort.descending ? "descending" : "ascending") : undefined}>
                        <button onClick={() => setSort(next(sort, c))}>
                          {t(`data.${c}`)}
                          <span aria-hidden="true">{sort.by === c ? (sort.descending ? "▼" : "▲") : ""}</span>
                        </button>
                      </th>
                    ))}
                  </tr>
                </thead>
                <tbody>
                  {sortRows(shown.apps, sort, name, language()).map(({ path, bytes }) => {
                    const total = down(bytes) + up(bytes);
                    const share = all ? (total / all) * 100 : 0;
                    const direct = bytes.direct.down + bytes.direct.up;
                    return (
                      <tr key={path}>
                        <th scope="row">
                          <div className="app-cell">
                            <AppIcon icon={app(path).icon} size={28} />
                            <div>
                              <b title={path || undefined}>{name(path)}</b>
                              {direct > 0 && <span className="small-note">{t("data.outside", { amount: amount(direct) })}</span>}
                            </div>
                          </div>
                        </th>
                        <td className="num">{amount(down(bytes))}</td>
                        <td className="num">{amount(up(bytes))}</td>
                        <td className="num total">{amount(total)}</td>
                        <td className="portion">
                          <span className="small-note">{percent(share)}</span>
                          <span className="bar" aria-hidden="true">
                            <i style={{ width: `${share}%` }} />
                          </span>
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            ) : (
              <p className="empty">{t(view?.apps.length ? "data.noVpn" : "data.none")}</p>
            )}
          </div>
        </>
      ) : (
        !error && <span className="skeleton block" role="status" aria-label={t("common.loading")} />
      )}
      {asking && (
        <Dialog title={t("data.resetTitle")} onClose={() => setAsking(false)}>
          <p>{chosen ? t("data.resetOne", { name: chosen.name }) : t("data.resetAll")}</p>
          <div className="actions">
            <button className="button" data-first onClick={() => setAsking(false)}>
              {t("common.cancel")}
            </button>
            <button className="button danger" onClick={reset}>
              {t("data.reset")}
            </button>
          </div>
        </Dialog>
      )}
    </div>
  );
}
