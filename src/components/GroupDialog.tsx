import { useState, type FormEvent } from "react";
import { api, asError, type AppError, type Group } from "../api";
import { digits, t } from "../i18n";
import { Banner } from "./Banner";
import { Dialog } from "./Dialog";

type Props = {
  group: Group | null;
  /** Every group in the order shown, for moving this one. */
  groups: Group[];
  onClose: () => void;
  onSaved?: (id: string) => void;
};

export function GroupDialog({ group, groups, onClose, onSaved }: Props) {
  const [name, setName] = useState(group?.name ?? "");
  const [url, setUrl] = useState("");
  const [removeUrl, setRemoveUrl] = useState(false);
  const [hours, setHours] = useState(String(group?.updateHours ?? 0));
  const [error, setError] = useState<AppError | null>(null);
  const at = groups.findIndex((g) => g.id === group?.id);

  function save(e: FormEvent) {
    e.preventDefault();
    api
      .saveGroup({
        id: group?.id,
        name,
        // Left out keeps the stored address; "" removes it.
        subscriptionUrl: removeUrl ? "" : url.trim() || undefined,
        updateHours: Math.max(0, Math.floor(Number(hours) || 0)),
      })
      .then(
        (id) => {
          onSaved?.(id);
          onClose();
        },
        (e) => setError(asError(e)),
      );
  }

  /** Saved at once. The buttons stay focusable at the ends of the list. */
  function move(up: boolean) {
    if (!group || (up ? at === 0 : at === groups.length - 1)) return;
    api.moveGroup(group.id, up).catch((e) => setError(asError(e)));
  }

  return (
    <Dialog title={t(group ? "group.edit" : "group.new")} onClose={onClose}>
      <form onSubmit={save}>
        <label className="field">
          <span>{t("group.name")}</span>
          <input data-first dir="auto" value={name} onChange={(e) => setName(e.target.value)} />
        </label>
        <label className="field">
          <span>{t("group.url")}</span>
          <input type="url" dir="ltr" disabled={removeUrl} value={url} onChange={(e) => setUrl(e.target.value)} />
        </label>
        {group?.hasSubscription && (
          <>
            <p className="hint">{t("group.keepUrl", { host: group.subscriptionHost ?? "" })}</p>
            <label className="check">
              <input type="checkbox" checked={removeUrl} onChange={(e) => setRemoveUrl(e.target.checked)} /> {t("group.removeUrl")}
            </label>
          </>
        )}
        <label className="field">
          <span>{t("group.hours")}</span>
          <input type="number" min={0} max={720} value={hours} onChange={(e) => setHours(e.target.value)} />
        </label>
        {group && groups.length > 1 && (
          <div className="row order" role="group" aria-label={t("group.order")}>
            <span role="status">{t("group.position", { n: digits(String(at + 1)), total: digits(String(groups.length)) })}</span>
            <button type="button" className="button push" aria-disabled={at === 0} onClick={() => move(true)}>
              {t("group.moveUp")}
            </button>
            <button type="button" className="button" aria-disabled={at === groups.length - 1} onClick={() => move(false)}>
              {t("group.moveDown")}
            </button>
          </div>
        )}
        {error && <Banner error={error} />}
        <div className="actions">
          <button type="button" className="button" onClick={onClose}>
            {t("common.cancel")}
          </button>
          <button type="submit" className="button primary">
            {t("common.save")}
          </button>
        </div>
      </form>
    </Dialog>
  );
}
