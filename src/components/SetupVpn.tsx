import { useState } from "react";
import { api, asError, type AppError, type VpnSetup } from "../api";
import { errorText, t } from "../i18n";
import { Dialog } from "./Dialog";

type Props = {
  state: VpnSetup | null;
  /** Asked for by the share card. */
  share?: boolean;
  onDone: () => void;
  onClose: () => void;
};

/** Asks before Windows does. */
export function SetupVpn({ state, share, onDone, onClose }: Props) {
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<AppError | null>(null);
  const update = state === "needsUpdate";

  function setUp() {
    setBusy(true);
    setError(null);
    api.setUpVpn().then(
      // False is a "no" to the Windows prompt.
      (done) => (done ? onDone() : setBusy(false)),
      (e) => {
        setError(asError(e));
        setBusy(false);
      },
    );
  }

  return (
    <Dialog title={t(share ? (update ? "setup.shareUpdateTitle" : "setup.shareTitle") : update ? "setup.updateTitle" : "setup.title")} onClose={() => !busy && onClose()}>
      <p>{t("setup.body")}</p>
      <p className="hint">{t("setup.remove")}</p>
      {error && (
        <p className="bad small" role="alert">
          {errorText(error)}
        </p>
      )}
      <div className="actions">
        <button className="button" data-first disabled={busy} onClick={onClose}>
          {t("common.cancel")}
        </button>
        <button className="button primary" disabled={busy} onClick={setUp}>
          {t(busy ? "setup.working" : update ? "setup.update" : "setup.confirm")}
        </button>
      </div>
    </Dialog>
  );
}
