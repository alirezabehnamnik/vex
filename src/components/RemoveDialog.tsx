import { api, type Group, type Profile } from "../api";
import { plural, t } from "../i18n";
import type { Vex } from "../store";
import { Dialog } from "./Dialog";

export function RemoveDialog({ item, vex, onClose }: { item: Group | Profile; vex: Vex; onClose: () => void }) {
  const isGroup = "hasSubscription" in item;

  function remove() {
    onClose();
    const work = isGroup ? api.deleteGroup(item.id) : api.deleteProfiles([item.id]);
    work.catch(vex.fail);
  }

  return (
    <Dialog title={t(isGroup ? "group.deleteTitle" : "remove.title", { name: item.name })} onClose={onClose}>
      <p>{isGroup ? plural("group.deleteBody", vex.data!.profiles.filter((p) => p.groupId === item.id).length) : t("remove.body")}</p>
      <div className="actions">
        <button className="button" data-first onClick={onClose}>
          {t("common.cancel")}
        </button>
        <button className="button danger" onClick={remove}>
          {t("common.delete")}
        </button>
      </div>
    </Dialog>
  );
}
