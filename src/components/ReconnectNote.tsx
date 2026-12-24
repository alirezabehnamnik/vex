import { t } from "../i18n";

export function ReconnectNote({ onReconnect }: { onReconnect: () => void }) {
  return (
    <div className="notice" role="status">
      <p>{t("home.reconnectNote")}</p>
      <button className="button" onClick={onReconnect}>
        {t("home.reconnect")}
      </button>
    </div>
  );
}
