import { useEffect, useState, type FormEvent } from "react";
import { api, type SettingsInput } from "../api";
import { Icon } from "../components/Icon";
import { Listbox } from "../components/Listbox";
import { ReconnectNote } from "../components/ReconnectNote";
import { Switch } from "../components/Switch";
import { t } from "../i18n";
import { phone } from "../phone";
import type { Vex } from "../store";

export function Settings({ vex, onReconnect, onRelease }: { vex: Vex; onReconnect: () => void; onRelease: (version: string) => void }) {
  const { language, mixedPort, startWithWindows, autoConnect, strict } = vex.data!.settings;
  const [port, setPort] = useState(String(mixedPort));
  const [saved, setSaved] = useState(false);

  useEffect(() => setPort(String(mixedPort)), [mixedPort]);

  const { vpn, setVpn, setSetup, fail } = vex;
  const [removing, setRemoving] = useState(false);
  useEffect(() => {
    if (!phone()) api.vpnSetup().then(setVpn, fail);
  }, [setVpn, fail]);

  const [check, setCheck] = useState<"idle" | "checking" | "upToDate" | "found" | "failed">("idle");
  function checkUpdate() {
    setCheck("checking");
    api.checkUpdate().then(
      (version) => {
        if (version) onRelease(version);
        setCheck(version ? "found" : "upToDate");
      },
      () => setCheck("failed"),
    );
  }

  const [tile, setTile] = useState<"hint" | "added" | "byHand">("hint");
  const [asking, setAsking] = useState(false);
  function addTile() {
    setAsking(true);
    api
      .addTile()
      .then((there) => setTile(there ? "added" : "byHand"), fail)
      .finally(() => setAsking(false));
  }

  function remove() {
    setRemoving(true);
    vex.setFailure(null);
    api
      .removeVpn()
      .then((done) => done && setVpn("missing"), fail)
      .finally(() => setRemoving(false));
  }

  function save(change: Partial<SettingsInput>) {
    setSaved(false);
    vex.setFailure(null);
    api.saveSettings({ mixedPort, startWithWindows, autoConnect, ...change }).then(() => setSaved(true), vex.fail);
  }

  function savePort(e: FormEvent) {
    e.preventDefault();
    const value = Number(port);
    if (!Number.isInteger(value) || value < 1 || value > 65535) {
      vex.setFailure({ code: "invalidPort", detail: null });
      return;
    }
    save({ mixedPort: value });
  }

  const toggle = (key: "startWithWindows" | "autoConnect", on: boolean) => (
    <div className="setting">
      <div>
        <b>{t(`settings.${key}`)}</b>
        <p className="hint">{t(`settings.${key}Hint`)}</p>
      </div>
      <Switch label={t(`settings.${key}`)} checked={on} onChange={(v) => save({ [key]: v })} />
    </div>
  );

  return (
    <div className="stack">
      <header className="page-head">
        <h1>{t("settings.title")}</h1>
        <span className="note" role="status">{saved ? t("settings.saved") : ""}</span>
      </header>
      {vex.data!.reconnect && <ReconnectNote onReconnect={onReconnect} />}
      <section className="card">
        <div className="setting">
          <div>
            <b>{t("settings.language")}</b>
            {/* The word in the other language, for who cannot read this one. */}
            <p className="hint">{t("settings.languageHint")}</p>
          </div>
          <Listbox
            label={t("settings.language")}
            value={language}
            options={[
              { value: "en", label: "English" },
              { value: "fa", label: "فارسی" },
            ]}
            onChange={(v) => save({ language: v })}
          />
        </div>
        {!phone() && (
          <>
            <form className="setting" onSubmit={savePort} noValidate>
              <label htmlFor="port">
                <b>{t("settings.port")}</b>
                <span className="hint">{t("settings.portHint")}</span>
              </label>
              <input id="port" className="port" type="number" min={1} max={65535} value={port} onChange={(e) => setPort(e.target.value)} />
              <button className="button primary" type="submit" disabled={port === String(mixedPort)}>
                {t("common.save")}
              </button>
            </form>
            {toggle("startWithWindows", startWithWindows)}
            {toggle("autoConnect", autoConnect)}
          </>
        )}
      </section>
      <section className="card">
        <div className="setting">
          <div>
            <b>{t("update.title")}</b>
            <p className="hint" role="status">
              {check === "idle" ? t("update.hint") : t(`update.${check}`)}
            </p>
          </div>
          <button className="button" disabled={check === "checking"} onClick={checkUpdate}>
            <Icon name="refresh" /> {t("update.check")}
          </button>
        </div>
      </section>
      {phone() && (
        <section className="card">
          <div className="setting">
            <div>
              <b>{t("tile.title")}</b>
              <p className="hint" role="status">
                {t(`tile.${tile}`)}
              </p>
            </div>
            <button className="button" disabled={asking || tile === "added"} onClick={addTile}>
              <Icon name="plus" /> {t("tile.add")}
            </button>
          </div>
        </section>
      )}
      {!phone() && (
        <section className="card">
          <div className="setting">
            <div>
              <b>{t("settings.vpn")}</b>
              {vpn ? <p className="hint">{t(`settings.vpn_${vpn}`)}</p> : <span className="skeleton" role="status" aria-label={t("common.loading")} />}
            </div>
            {vpn && vpn !== "ready" && (
              <button className="button primary" onClick={() => setSetup({ use: false })}>
                {t(vpn === "needsUpdate" ? "setup.update" : "setup.confirm")}
              </button>
            )}
            {vpn && vpn !== "missing" && (
              <button className="button" disabled={removing} onClick={remove}>
                {t("settings.vpnRemove")}
              </button>
            )}
          </div>
          <div className="setting">
            <div>
              <b>{t("settings.strict")}</b>
              <p className="hint">{t("settings.strictHint")}</p>
            </div>
            <Switch label={t("settings.strict")} checked={strict} onChange={(v) => save({ strict: v })} />
          </div>
        </section>
      )}
      <footer className="card hint credit">
        <span>{t("settings.copyright")}</span>
        <button onClick={() => api.openProjectPage().catch(fail)}>
          <bdi dir="ltr">github.com/alirezabehnamnik/vex</bdi>
        </button>
      </footer>
    </div>
  );
}
