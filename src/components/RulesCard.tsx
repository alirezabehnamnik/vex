import { useState, type FormEvent, type KeyboardEvent } from "react";
import type { Action, AppError, Program, Rule } from "../api";
import { errorText, t } from "../i18n";
import type { Vex } from "../store";
import type { RulesState } from "../useRules";
import { useApps } from "../useApps";
import { AppIcon } from "./AppIcon";
import { AppPicker } from "./AppPicker";
import { Icon } from "./Icon";
import { Listbox } from "./Listbox";
import { Switch } from "./Switch";

type Kind = "Domain" | "Ip" | "App";

const actions = () => (["Vpn", "Direct", "Block"] as const).map((value) => ({ value, label: t(`rules.action${value}`) }));

function describe(rule: Rule, app: (path: string) => Program): { name: string; detail: string } {
  const { target } = rule;
  if ("App" in target) return { name: app(target.App).name, detail: target.App };
  if ("Domain" in target) return { name: target.Domain, detail: t("rules.domainDetail") };
  return { name: target.Ip, detail: t("rules.ipDetail") };
}

function NewRule({ onAdd, onClose }: { onAdd: (rule: Rule) => Promise<AppError | null>; onClose: () => void }) {
  const [program, setProgram] = useState<Program | null>(null);
  const [kind, setKind] = useState<Kind>("Domain");
  const [value, setValue] = useState("");
  const [action, setAction] = useState<Action>("Direct");
  const [picking, setPicking] = useState(false);
  const [error, setError] = useState<AppError | null>(null);

  async function submit(e: FormEvent) {
    e.preventDefault();
    const target = kind === "Domain" ? { Domain: value } : kind === "Ip" ? { Ip: value } : { App: value };
    const failed = await onAdd({ id: crypto.randomUUID(), target, action, enabled: true });
    if (failed) setError(failed);
    else onClose();
  }

  return (
    <li className="rule new">
      <form onSubmit={submit} noValidate>
        <Listbox
          label={t("rules.kind")}
          value={kind}
          options={[
            { value: "Domain", label: t("rules.kindDomain") },
            { value: "Ip", label: t("rules.kindIp") },
            { value: "App", label: t("rules.kindApp") },
          ]}
          onChange={(k) => {
            // A path is no address, and the other way round.
            if ((k === "App") !== (kind === "App")) setValue("");
            setKind(k);
            setError(null);
          }}
        />
        {kind === "App" ? (
          <button className="button" type="button" title={value || undefined} onClick={() => setPicking(true)}>
            <AppIcon icon={value ? program?.icon : null} size={16} /> {value ? program?.name : t("apps.title")}
          </button>
        ) : (
          <input
            autoFocus
            dir="ltr"
            spellCheck={false}
            aria-label={t("rules.value")}
            aria-invalid={!!error}
            placeholder={kind === "Domain" ? "example.com" : "203.0.113.0/24"}
            value={value}
            onChange={(e) => setValue(e.target.value)}
          />
        )}
        <Listbox label={t("rules.action")} value={action} options={actions()} onChange={setAction} />
        <button className="button primary" type="submit" disabled={!value.trim()}>
          {t("rules.save")}
        </button>
        <button className="button" type="button" onClick={onClose}>
          {t("common.cancel")}
        </button>
      </form>
      {error && (
        <p className="bad small" role="alert">
          {errorText(error)}
        </p>
      )}
      {kind === "App" && action === "Block" && <p className="hint">{t("rules.blockHint")}</p>}
      {picking && (
        <AppPicker
          onPick={(app) => {
            setPicking(false);
            setError(null);
            setProgram(app);
            setValue(app.path);
          }}
          onClose={() => setPicking(false)}
        />
      )}
    </li>
  );
}

/** What is on the VPN by site and address: the preset, and the rules that come before it. */
export function RulesCard({ vex, state }: { vex: Vex; state: RulesState }) {
  const app = useApps(state.rules.custom.flatMap((r) => ("App" in r.target ? [r.target.App] : [])));
  const { rules } = state;
  const [adding, setAdding] = useState(false);
  const [bad, setBad] = useState<AppError | null>(null);

  /** A change to what is already listed. */
  function change(custom: Rule[], preset = rules.preset) {
    setBad(null);
    void state.save({ preset, custom }).then((error) => {
      if (!error) return;
      if (custom.some((r) => r.id === error.detail)) setBad(error);
      else vex.setFailure(error);
    });
  }

  const add = (rule: Rule) =>
    state.save({ custom: [...rules.custom, rule] }).then((error) => {
      // The form shows what is wrong with its own rule.
      if (error && error.detail !== rule.id) vex.setFailure(error);
      return error;
    });

  const edit = (id: string, patch: Partial<Rule>) => change(rules.custom.map((r) => (r.id === id ? { ...r, ...patch } : r)));

  function move(index: number, by: -1 | 1) {
    const to = index + by;
    if (to < 0 || to >= rules.custom.length) return;
    const custom = [...rules.custom];
    [custom[index], custom[to]] = [custom[to], custom[index]];
    change(custom);
  }

  function keys(e: KeyboardEvent, index: number) {
    if (!e.altKey || (e.key !== "ArrowUp" && e.key !== "ArrowDown")) return;
    e.preventDefault();
    move(index, e.key === "ArrowUp" ? -1 : 1);
  }

  return (
    <section className="card">
      <h2>{t("rules.title")}</h2>
      <div className="row">
        {(["Everything", "IranDirect"] as const).map((preset) => (
          <button key={preset} className="chip" aria-pressed={rules.preset === preset} onClick={() => preset !== rules.preset && change(rules.custom, preset)}>
            {t(`rules.preset${preset}`)}
          </button>
        ))}
        <button className="chip push" disabled={adding} onClick={() => setAdding(true)}>
          <Icon name="plus" size={14} /> {t("rules.add")}
        </button>
      </div>
      {(rules.custom.length > 0 || adding) && (
        <ul className="rules" aria-label={t("rules.title")}>
          {rules.custom.map((rule, index) => {
            const { name, detail } = describe(rule, app);
            return (
              <li key={rule.id} className={rule.enabled ? "rule" : "rule off"} onKeyDown={(e) => keys(e, index)}>
                <span className="who">
                  <b dir="ltr">{name}</b>
                  <span className="meta" dir="auto">
                    {detail}
                  </span>
                </span>
                <span className="controls">
                  <Listbox label={t("rules.actionOf", { name })} value={rule.action} options={actions()} onChange={(action) => edit(rule.id, { action })} />
                  <Switch label={t("rules.enabled", { name })} checked={rule.enabled} onChange={(enabled) => edit(rule.id, { enabled })} />
                  <button className="icon-button up" aria-label={t("rules.up", { name })} title={t("rules.upHint")} disabled={index === 0} onClick={() => move(index, -1)}>
                    <Icon name="chevron" />
                  </button>
                  <button
                    className="icon-button down"
                    aria-label={t("rules.down", { name })}
                    title={t("rules.downHint")}
                    disabled={index === rules.custom.length - 1}
                    onClick={() => move(index, 1)}
                  >
                    <Icon name="chevron" />
                  </button>
                  <button
                    className="icon-button"
                    aria-label={t("rules.delete", { name })}
                    title={t("common.delete")}
                    onClick={() => change(rules.custom.filter((r) => r.id !== rule.id))}
                  >
                    <Icon name="trash" />
                  </button>
                </span>
                {bad?.detail === rule.id && (
                  <p className="bad small" role="alert">
                    {errorText(bad)}
                  </p>
                )}
              </li>
            );
          })}
          {adding && <NewRule onAdd={add} onClose={() => setAdding(false)} />}
        </ul>
      )}
    </section>
  );
}
