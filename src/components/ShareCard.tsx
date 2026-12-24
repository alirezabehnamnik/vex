import { useCallback, useEffect, useRef, useState } from "react";
import { api, asError, on, type AppError, type ShareView } from "../api";
import { errorDetail, errorText, t } from "../i18n";
import type { Vex } from "../store";
import { Dialog } from "./Dialog";
import { Icon } from "./Icon";
import { Switch } from "./Switch";

/** The empty border a reader needs, in modules. */
const MARGIN = 4;

/** One path, dark on white in both themes, or phones cannot read it. */
function Qr({ rows }: { rows: string[] }) {
  const side = rows.length + 2 * MARGIN;
  const path = rows
    .flatMap((row, y) => [...row.matchAll(/1+/g)].map((run) => `M${run.index + MARGIN} ${y + MARGIN}h${run[0].length}v1h-${run[0].length}z`))
    .join("");
  return (
    <svg className="qr" viewBox={`0 0 ${side} ${side}`} role="img" aria-label={t("share.qr")} shapeRendering="crispEdges">
      <path d={path} />
    </svg>
  );
}

export function ShareCard({ vex }: { vex: Vex }) {
  const { state, setVpn, setSetup } = vex;
  const [view, setView] = useState<ShareView | null>(null);
  /** What was asked for and is not done yet. */
  const [wanted, setWanted] = useState<boolean | null>(null);
  const [failure, setFailure] = useState<AppError | null>(null);
  const [asking, setAsking] = useState(false);
  const [note, setNote] = useState<"copied" | "copyFailed" | null>(null);
  const request = useRef(0);
  const task = useRef(0);

  /** Only the newest answer counts. */
  const load = useCallback(async () => {
    const mine = ++request.current;
    try {
      const next = await api.getShare();
      if (mine === request.current) setView(next);
    } catch (e) {
      setFailure(asError(e));
    }
  }, []);

  useEffect(() => {
    const listening = on("share", () => void load());
    void listening.then(load, (e) => setFailure(asError(e)));
    return () => {
      request.current++;
      listening.then((off) => off(), () => {});
    };
  }, [load]);

  useEffect(() => {
    if (!note) return;
    const timer = setTimeout(() => setNote(null), 3000);
    return () => clearTimeout(timer);
  }, [note]);

  /** A second press during a start turns it off again. */
  async function change(on: boolean, work: Promise<void>) {
    const mine = ++task.current;
    setWanted(on);
    setFailure(null);
    setNote(null);
    try {
      await work;
    } catch (e) {
      const error = asError(e);
      if (error.code === "vpnSetup" || error.code === "vpnUpdate") {
        // The mode stays as it is. Afterwards the user turns the switch on again.
        setVpn(error.code === "vpnSetup" ? "missing" : "needsUpdate");
        setSetup({ use: false, share: true });
      } else if (mine === task.current) setFailure(error);
    }
    await load();
    if (mine === task.current) setWanted(null);
  }

  const shared = view?.on ?? false;
  const checked = wanted ?? shared;
  const starting = wanted === true;
  const ready = checked || state?.status === "connected";
  const error = wanted === null ? (view?.error ?? failure) : null;
  const detail = error && errorDetail(error);

  return (
    <section className="card share-card" aria-busy={wanted !== null}>
      <div className="share">
        <Icon name="phone" size={30} />
        <div>
          <h2>{t("share.title")}</h2>
          <p>{t(starting ? "share.starting" : checked ? "share.on" : ready ? "share.off" : "share.connectFirst")}</p>
        </div>
        <Switch label={t("share.title")} checked={checked} disabled={!ready} onChange={(on) => void change(on, api.setShare(on))} />
      </div>
      {error && (
        <div role="alert">
          <p className="bad small">{errorText(error)}</p>
          {detail && (
            <p className="detail" dir="ltr">
              {detail}
            </p>
          )}
        </div>
      )}
      {starting ? (
        <div className="skeleton block qr" role="status" aria-label={t("share.starting")} />
      ) : (
        checked &&
        view?.qr &&
        view.link && (
          <>
            <div className="qrbox">
              <Qr rows={view.qr} />
              <div>
                <p className="hint">{t("share.scan")}</p>
                <div className="row">
                  <button className="button" onClick={() => navigator.clipboard.writeText(view.link!).then(() => setNote("copied"), () => setNote("copyFailed"))}>
                    <Icon name="copy" /> {t("share.copy")}
                  </button>
                  <button className="button" onClick={() => setAsking(true)}>
                    <Icon name="refresh" /> {t("share.newCode")}
                  </button>
                  <span className="note" role="status">
                    {note && t(`logs.${note}`)}
                  </span>
                </div>
              </div>
            </div>
            <p className="warn small">{t("share.warning")}</p>
            <p className="hint">{t("share.help")}</p>
          </>
        )
      )}
      {asking && (
        <Dialog title={t("share.newTitle")} onClose={() => setAsking(false)}>
          <p>{t("share.newBody")}</p>
          <div className="actions">
            <button className="button" data-first onClick={() => setAsking(false)}>
              {t("common.cancel")}
            </button>
            <button
              className="button primary"
              onClick={() => {
                setAsking(false);
                void change(true, api.newShareCode());
              }}
            >
              {t("share.newConfirm")}
            </button>
          </div>
        </Dialog>
      )}
    </section>
  );
}
