import { getCurrentWindow } from "@tauri-apps/api/window";
import { useEffect, useState } from "react";
import mark from "../../brand/logo/vex-icon.svg";
import { t } from "../i18n";
import { Icon, type IconName } from "./Icon";

/** The window's own bar, as it has no Windows frame: a place to drag it by, and its three buttons. Like the native ones they are not in the tab order. */
export function TitleBar() {
  const [maximized, setMaximized] = useState(false);

  useEffect(() => {
    const window = getCurrentWindow();
    const look = () => window.isMaximized().then(setMaximized, () => {});
    look();
    const listening = window.onResized(look);
    return () => {
      listening.then((off) => off(), () => {});
    };
  }, []);

  const button = (label: string, icon: IconName, press: () => Promise<void>, extra = "") => (
    <button type="button" tabIndex={-1} className={extra} aria-label={t(label)} title={t(label)} onClick={() => void press()}>
      <Icon name={icon} size={14} />
    </button>
  );

  return (
    <div className="titlebar" data-tauri-drag-region>
      <div className="brand" data-tauri-drag-region="deep">
        <img src={mark} alt="" width={18} height={18} />
        <span>Vex</span>
      </div>
      <div className="wb">
        {button("window.minimize", "minimize", () => getCurrentWindow().minimize())}
      {button(maximized ? "window.restore" : "window.maximize", maximized ? "restore" : "maximize", () => getCurrentWindow().toggleMaximize())}
        {/* Closing hides to the tray, as the native button did (lib.rs). */}
        {button("window.close", "close", () => getCurrentWindow().close(), "shut")}
      </div>
    </div>
  );
}
