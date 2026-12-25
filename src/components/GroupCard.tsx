import { useCallback, useState, type ReactNode } from "react";
import { api, type Group } from "../api";
import { errorText, t } from "../i18n";
import { Icon } from "./Icon";
import { Subscription } from "./Subscription";

/** Which cards are closed, the same on every screen that lists them. */
export function useFolded() {
  const [folded, setFolded] = useState(() => (localStorage.getItem("homeFolded") ?? "").split(",").filter(Boolean));
  const set = useCallback((id: string, closed: boolean) => {
    setFolded((all) => {
      const next = closed ? [...all.filter((x) => x !== id), id] : all.filter((x) => x !== id);
      localStorage.setItem("homeFolded", next.join(","));
      return next;
    });
  }, []);
  return { folded, set };
}

type Props = {
  id: string;
  name: string;
  meta: ReactNode;
  /** None for the servers that have no group. */
  group?: Group;
  open: boolean;
  onFold: () => void;
  updating: boolean;
  /** Another update is running. */
  locked: boolean;
  onUpdate: () => void;
  testing: boolean;
  canTest: boolean;
  onTest: () => void;
  onEdit: () => void;
  onRemove: () => void;
  onFail: (error: unknown) => void;
  children: ReactNode;
};

export function GroupCard({ id, name, meta, group, open, onFold, updating, locked, onUpdate, testing, canTest, onTest, onEdit, onRemove, onFail, children }: Props) {
  const failed = group?.updateError;
  const updateLabel = updating ? t("servers.updating") : t("group.update", { name });
  const testLabel = testing ? t("servers.testing") : t("group.test", { name });
  return (
    <section className="card group-card" data-group={id} aria-label={name}>
      <div className="group-head">
        <button className="fold" aria-expanded={open} onClick={onFold}>
          <Icon name="chevron" size={14} />
          <span>
            <b><bdi>{name}</bdi></b>
            <span className="count">{meta}</span>
          </span>
        </button>
        {failed && (
          <span className="bad" title={errorText(failed)}>
            <Icon name="alert" size={14} />
          </span>
        )}
        <div className="group-tools">
          {group?.hasSubscription && (
            <button className="icon-button" aria-busy={updating} aria-label={updateLabel} title={updateLabel} disabled={locked} onClick={onUpdate}>
              <Icon name="refresh" />
            </button>
          )}
          <button className="icon-button" aria-busy={testing} aria-label={testLabel} title={testLabel} disabled={!canTest} onClick={onTest}>
            <Icon name="bolt" />
          </button>
          {group && (
            <>
              <button className="icon-button" aria-label={t("group.editName", { name })} title={t("group.editName", { name })} onClick={onEdit}>
                <Icon name="pencil" />
              </button>
              <button className="icon-button" aria-label={t("servers.remove", { name })} title={t("servers.remove", { name })} onClick={onRemove}>
                <Icon name="trash" />
              </button>
            </>
          )}
        </div>
      </div>
      {open && (
        <>
          {group && (group.hasSubscription || failed) && <Subscription group={group} />}
          {group && (group.announce || group.announceUrl) && (
            <div className="announce">
              <p dir="auto">{group.announce ?? t("group.openLink")}</p>
              {group.announceUrl && (
                <button className="icon-button" aria-label={t("group.openLink")} title={t("group.openLink")} onClick={() => api.openAnnounceLink(group.id).catch(onFail)}>
                  <Icon name="external" />
                </button>
              )}
            </div>
          )}
          {children}
        </>
      )}
    </section>
  );
}
