import { useCallback, useEffect, useState } from "react";
import { api, asError, type AppError, type Program } from "../api";
import { errorText, t } from "../i18n";
import { phone } from "../phone";
import { useApps } from "../useApps";
import { AppIcon } from "./AppIcon";
import { Dialog } from "./Dialog";
import { Icon } from "./Icon";

export function AppPicker({ onPick, onClose }: { onPick: (app: Program) => void; onClose: () => void }) {
  const [apps, setApps] = useState<Program[] | null>(null);
  const [error, setError] = useState<AppError | null>(null);
  const [search, setSearch] = useState("");

  const load = useCallback(() => {
    setError(null);
    setApps(null);
    api.runningApps().then(setApps, (e) => setError(asError(e)));
  }, []);
  useEffect(load, [load]);

  // A phone lists its apps without their icons, as reading them all takes a while.
  const read = useApps(phone() ? (apps ?? []).map((a) => a.path) : []);
  const icon = (a: Program) => a.icon ?? read(a.path).icon;

  const browse = () => {
    setError(null);
    api.pickApp().then(
      (app) => app && onPick(app),
      (e) => setError(asError(e)),
    );
  };

  const wanted = search.trim().toLowerCase();
  const shown = apps?.filter((a) => `${a.name} ${a.path}`.toLowerCase().includes(wanted));

  return (
    <Dialog title={t("apps.title")} onClose={onClose}>
      <p className="hint">{t("apps.note")}</p>
      <label className="search wide">
        <Icon name="search" />
        <input data-first type="search" aria-label={t("apps.search")} placeholder={t("apps.search")} value={search} onChange={(e) => setSearch(e.target.value)} />
      </label>
      {error && (
        <p className="bad small" role="alert">
          {errorText(error)}
        </p>
      )}
      <div className="apps">
        {shown ? (
          shown.length ? (
            shown.map((a) => (
              <button key={a.path} className="srv" onClick={() => onPick({ ...a, icon: icon(a) })}>
                <b>
                  <AppIcon icon={icon(a)} /> {a.name}
                </b>
                <span dir="ltr">{a.path}</span>
              </button>
            ))
          ) : (
            <p className="empty">{t(wanted ? "apps.noMatch" : "apps.none")}</p>
          )
        ) : error ? (
          <button className="button" onClick={load}>
            <Icon name="refresh" /> {t("apps.retry")}
          </button>
        ) : (
          <span className="skeleton block" role="status" aria-label={t("common.loading")} />
        )}
      </div>
      <div className="actions">
        {!phone() && (
          <button className="button push-start" onClick={browse}>
            <Icon name="folder" /> {t("apps.browse")}
          </button>
        )}
        <button className="button" onClick={onClose}>
          {t("common.cancel")}
        </button>
      </div>
    </Dialog>
  );
}
