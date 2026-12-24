import { useEffect, useState } from "react";
import { api, type ClipboardOffer, type ImportSummary } from "../api";
import { plural, t } from "../i18n";
import { phone } from "../phone";
import { Dialog } from "./Dialog";

/** `loose` servers have no group of their own, so they show under "My servers". */
export type Add = (work: () => Promise<ImportSummary | null>, loose: boolean) => void;

const NOTHING: ClipboardOffer = { kind: "none", host: null, count: 0 };

export function AddDialog({ onClose, onAdd }: { onClose: () => void; onAdd: Add }) {
  const [offer, setOffer] = useState<ClipboardOffer | null>(null);
  const [text, setText] = useState("");

  // Only now that the dialog is open is the clipboard read.
  useEffect(() => {
    api.readClipboard().then(setOffer, () => setOffer(NOTHING));
  }, []);

  return (
    <Dialog title={t("add.title")} onClose={onClose} paste className="add">
      <p className="hint">{t("add.hint")}</p>
      {!offer ? (
        <span className="skeleton block found-size" role="status" aria-label={t("common.loading")} />
      ) : offer.kind === "none" ? (
        <div className="found">
          <label className="field">
            <span>{t("add.paste")}</span>
            <textarea dir="ltr" rows={3} spellCheck={false} value={text} onChange={(e) => setText(e.target.value)} />
          </label>
          <button className="button sun" disabled={!text.trim()} onClick={() => onAdd(() => api.addText(text), true)}>
            {t("add.these")}
          </button>
        </div>
      ) : (
        <div className="found">
          <b>{t(offer.kind === "subscription" ? "add.subscriptionFound" : "add.linksFound")}</b>
          {offer.host && (
            <span className="hint" dir="ltr">
              {offer.host}
            </span>
          )}
          <button className="button sun" onClick={() => onAdd(api.addClipboard, true)}>
            {offer.kind === "subscription" ? t("add.subscription") : plural("add.links", offer.count)}
          </button>
        </div>
      )}
      <div className="alt">
        {!phone() && (
          <>
            <button className="button" onClick={() => onAdd(() => api.importQr("screen"), true)}>
              {t("add.qrScreen")}
            </button>
            <button className="button" onClick={() => onAdd(() => api.importQr("file"), true)}>
              {t("add.qrFile")}
            </button>
            <button className="button" onClick={() => onAdd(api.importNekoray, false)}>
              {t("add.nekoray")}
            </button>
          </>
        )}
        <button className="button" onClick={onClose}>
          {t("common.cancel")}
        </button>
      </div>
    </Dialog>
  );
}
