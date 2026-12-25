import { useCallback, useEffect, useState } from "react";
import { api, asError, on, type AppError } from "../api";
import { errorDetail, errorText, t } from "../i18n";

/** A newer release, until its notice is closed. Kept by the app, as the notice goes with every change of screen. */
export function useUpdate() {
  const [version, setVersion] = useState<string | null>(null);
  /** How much is downloaded, or null while nothing runs. */
  const [percent, setPercent] = useState<number | null>(null);
  const [error, setError] = useState<AppError | null>(null);

  const found = useCallback((version: string | null) => {
    setVersion(version);
    setError(null);
  }, []);

  useEffect(() => {
    const listening = on("update", setPercent);
    // Nothing is said when the check at start finds nothing or fails.
    api.checkUpdate().then(
      (version) => version && found(version),
      () => {},
    );
    return () => void listening.then((stop) => stop());
  }, [found]);

  function install() {
    setError(null);
    setPercent(0);
    // On Windows this ends Vex. On a phone Android asks next, and the user may say no.
    api
      .installUpdate()
      .catch((e) => setError(asError(e)))
      .finally(() => setPercent(null));
  }

  return { version, percent, error, found, install };
}

export function UpdateNotice({ update, onFail }: { update: ReturnType<typeof useUpdate>; onFail: (error: unknown) => void }) {
  const { version, percent, error, found, install } = update;
  if (!version) return null;

  if (percent !== null) {
    const working = t(percent < 100 ? "update.downloading" : "update.installing", { version });
    const done = t("update.percent", { percent });
    return (
      <section className="notice">
        <p role="status">{working}</p>
        {percent < 100 && <span className="hint">{done}</span>}
        <div className="bar" role="progressbar" aria-label={working} aria-valuenow={percent} aria-valuetext={done}>
          <i style={{ width: `${percent}%` }} />
        </div>
      </section>
    );
  }

  const detail = error && errorDetail(error);
  const page = (
    <button className={error ? "button primary" : "button"} onClick={() => api.openReleasePage().catch(onFail)}>
      {t("update.open")}
    </button>
  );
  return (
    <section className="notice" role={error ? "alert" : "status"}>
      <div>
        <p>{error ? errorText(error) : t("update.available", { version })}</p>
        {detail ? <p className="detail" dir="ltr">{detail}</p> : !error && <p className="hint">{t("update.note")}</p>}
      </div>
      {error && page}
      <button className={error ? "button" : "button primary"} onClick={install}>
        {t(error ? "update.again" : "update.install")}
      </button>
      <button className="button" onClick={() => found(null)}>
        {t("common.dismiss")}
      </button>
    </section>
  );
}
