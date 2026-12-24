import { useState } from "react";
import type { AppRule, Program, RuleSet } from "../api";
import { t } from "../i18n";
import type { Vex } from "../store";
import { useApps } from "../useApps";
import type { RulesState } from "../useRules";
import { AppIcon } from "./AppIcon";
import { AppPicker } from "./AppPicker";
import { Icon } from "./Icon";

export function AppsCard({ vex, state }: { vex: Vex; state: RulesState }) {
  const { app_mode: mode, apps } = state.rules;
  const [picking, setPicking] = useState(false);
  const only = mode === "Only";
  const info = useApps(apps.map((a) => a.path));
  /** Chosen, but it changes nothing yet. */
  const none = only && !apps.some((a) => a.on);

  const save = (patch: Partial<RuleSet>) => void state.save(patch).then((error) => error && vex.setFailure(error));
  const set = (list: AppRule[]) => save({ apps: list });

  function pick(app: Program) {
    setPicking(false);
    const same = (a: AppRule) => a.path.toLowerCase() === app.path.toLowerCase();
    set(apps.some(same) ? apps.map((a) => (same(a) ? { ...a, on: true } : a)) : [...apps, { path: app.path, on: true }]);
  }

  return (
    <section className="card">
      <h2>{t(only ? "home.appsOnly" : "home.apps")}</h2>
      <div className="segments" role="group" aria-label={t("home.appMode")}>
        {(["Except", "Only"] as const).map((m) => (
          <button key={m} aria-pressed={mode === m} onClick={() => m !== mode && save({ app_mode: m })}>
            {t(`home.appMode${m}`)}
          </button>
        ))}
      </div>
      <div className="chips">
        {apps.map((app) => {
          const { name, icon } = info(app.path);
          return (
            <span key={app.path} className="app-chip">
              <button
                className="chip"
                dir="ltr"
                title={app.path}
                aria-pressed={app.on}
                onClick={() => set(apps.map((a) => (a.path === app.path ? { ...a, on: !a.on } : a)))}
              >
                <AppIcon icon={icon} size={16} /> {name}
              </button>
              <button className="icon-button" aria-label={t("home.forgetApp", { name })} title={t("home.forgetApp", { name })} onClick={() => set(apps.filter((a) => a.path !== app.path))}>
                <Icon name="close" size={14} />
              </button>
            </span>
          );
        })}
        <button className="chip" onClick={() => setPicking(true)}>
          <Icon name="plus" size={14} /> {t("home.addApp")}
        </button>
      </div>
      {none && (
        <p className="warn small caution" role="status">
          <Icon name="alert" size={16} /> {t("home.appsOnlyNone")}
        </p>
      )}
      {vex.data!.settings.mode === "SystemProxy" && <p className="hint">{t("rules.proxyNote")}</p>}
      {picking && <AppPicker onPick={pick} onClose={() => setPicking(false)} />}
    </section>
  );
}
