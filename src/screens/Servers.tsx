import { useState, type FormEvent } from "react";
import { api, type Group, type ImportSummary, type Profile, type State } from "../api";
import { Banner } from "../components/Banner";
import { Dialog } from "../components/Dialog";
import { Icon } from "../components/Icon";
import { RemoveDialog } from "../components/RemoveDialog";
import { Result } from "../components/Result";
import { dateTime, kind, SORT_LABEL, SORTS, sortServers, type Sort } from "../format";
import { digits, errorText, plural, t } from "../i18n";
import { phone } from "../phone";
import type { Vex } from "../store";
import { useDelayTest } from "../useDelayTest";

const MANUAL = "manual";

type Props = {
  vex: Vex;
  onConnect: (id: string) => void;
  onPick: (id: string) => void;
  onDisconnect: () => void;
  onAdd: () => void;
  adding: boolean;
};

export function Servers({ vex, onConnect, onPick, onDisconnect, onAdd, adding }: Props) {
  const data = vex.data!;
  const [search, setSearch] = useState("");
  const [sort, setSort] = useState<Sort>("added");
  const [picked, setPicked] = useState<string | null>(null);
  const [result, setResult] = useState<ImportSummary | null>(null);
  const { testing, testDelay } = useDelayTest(vex);
  const [speeding, setSpeeding] = useState<ReadonlySet<string>>(new Set());
  const [updating, setUpdating] = useState<string | null>(null);
  const [editing, setEditing] = useState<Group | "new" | null>(null);
  const [removing, setRemoving] = useState<Profile | Group | null>(null);

  const group = data.groups.find((g) => g.id === picked);
  const tab = group || picked === MANUAL ? picked : null;
  const hasManual = data.profiles.some((p) => p.groupId === null);
  const needle = search.trim().toLowerCase();
  const list = sortServers(
    data.profiles.filter(
      (p) =>
        (tab === null || (tab === MANUAL ? p.groupId === null : p.groupId === tab)) &&
        (!needle || `${p.name} ${p.server} ${kind(p)}`.toLowerCase().includes(needle)),
    ),
    sort,
  );
  const current = vex.state?.status === "connected" || vex.state?.status === "connecting" ? vex.state : null;

  function testSpeed(id: string) {
    setSpeeding((s) => new Set(s).add(id));
    // A failed test arrives as a `probe` event and shows on the row.
    api
      .testSpeed(id)
      .catch((e) => e?.code !== "test" && vex.fail(e))
      .finally(() => setSpeeding((s) => new Set([...s].filter((x) => x !== id))));
  }

  function update(g: Group) {
    setUpdating(g.id);
    setResult(null);
    api
      .updateGroup(g.id)
      .then(setResult)
      .catch(() => {
        // Kept on the group and shown under its name.
      })
      .finally(() => setUpdating(null));
  }

  return (
    <div className="stack">
      <header className="page-head">
        <h1>{t("servers.title")}</h1>
        <button className="button" onClick={() => setEditing("new")}>
          <Icon name="folder" /> {t("servers.newGroup")}
        </button>
        <button className="button primary" disabled={adding} onClick={onAdd}>
          <Icon name="plus" /> {t("servers.add")}
        </button>
      </header>

      {result && <Result summary={result} updated onClose={() => setResult(null)} />}

      <section className="card">
        <div className="row">
          <label className="search">
            <Icon name="search" />
            <input type="search" aria-label={t("servers.search")} placeholder={t("servers.search")} value={search} onChange={(e) => setSearch(e.target.value)} />
          </label>
          <div className="segments" role="group" aria-label={t("servers.sortLabel")}>
            {SORTS.filter((s) => !phone() || s !== "speed").map((s) => (
              <button key={s} aria-pressed={sort === s} onClick={() => setSort(s)}>
                {t(SORT_LABEL[s])}
              </button>
            ))}
          </div>
          <button className="button push" disabled={!list.length || testing.size > 0} onClick={() => testDelay(list.map((p) => p.id))}>
            <Icon name="bolt" /> {t(testing.size ? "servers.testing" : "servers.testAll")}
          </button>
        </div>

        {data.groups.length > 0 && (
          <div className="chips" role="group" aria-label={t("servers.groupLabel")}>
            <button className="chip" aria-pressed={tab === null} onClick={() => setPicked(null)}>
              {t("servers.all")}
            </button>
            {data.groups.map((g) => (
              <button key={g.id} className="chip" aria-pressed={tab === g.id} onClick={() => setPicked(g.id)}>
                {g.updateError && <Icon name="alert" size={14} />}
                {g.name}
              </button>
            ))}
            {hasManual && (
              <button className="chip" aria-pressed={tab === MANUAL} onClick={() => setPicked(MANUAL)}>
                {t("servers.manual")}
              </button>
            )}
          </div>
        )}

        {group && (
          <div className="group-bar">
            <p>
              {plural("servers.count", data.profiles.filter((p) => p.groupId === group.id).length)}
              {group.hasSubscription && (
                <>
                  {" · "}
                  <span dir="ltr">{group.subscriptionHost}</span>
                  {" · "}
                  {group.lastUpdate
                    ? t("servers.lastUpdate", { time: dateTime(group.lastUpdate) })
                    : t("servers.neverUpdated")}
                  {" · "}
                  {group.updateHours ? t("servers.everyHours", { hours: group.updateHours }) : t("servers.noAuto")}
                </>
              )}
            </p>
            {group.hasSubscription && (
              <button className="button" disabled={updating !== null} onClick={() => update(group)}>
                <Icon name="refresh" /> {t(updating === group.id ? "servers.updating" : "servers.updateNow")}
              </button>
            )}
            <button className="icon-button" aria-label={t("servers.editGroup")} title={t("servers.editGroup")} onClick={() => setEditing(group)}>
              <Icon name="pencil" />
            </button>
            <button className="icon-button" aria-label={t("group.delete")} title={t("group.delete")} onClick={() => setRemoving(group)}>
              <Icon name="trash" />
            </button>
            {group.updateError && <Banner error={group.updateError} />}
          </div>
        )}

        {list.length === 0 ? (
          <p className="empty">{t(data.profiles.length ? "servers.noMatch" : "servers.empty")}</p>
        ) : (
          <ul className="server-list">
            {list.map((p) => (
              <Row
                key={p.id}
                p={p}
                state={current?.id === p.id ? current.status : "disconnected"}
                selected={p.id === (current?.id ?? data.settings.lastProfile)}
                testing={testing.has(p.id)}
                speeding={speeding.has(p.id)}
                onPick={() => onPick(p.id)}
                onConnect={() => (current?.id === p.id ? onDisconnect() : onConnect(p.id))}
                onSpeed={() => testSpeed(p.id)}
                onRemove={() => setRemoving(p)}
              />
            ))}
          </ul>
        )}
      </section>

      {editing && <GroupDialog group={editing === "new" ? null : editing} onClose={() => setEditing(null)} onSaved={setPicked} />}
      {removing && <RemoveDialog item={removing} vex={vex} onClose={() => setRemoving(null)} />}
    </div>
  );
}

type RowProps = {
  p: Profile;
  state: State["status"];
  selected: boolean;
  testing: boolean;
  speeding: boolean;
  onPick: () => void;
  onConnect: () => void;
  onSpeed: () => void;
  onRemove: () => void;
};

function Row({ p, state, selected, testing, speeding, onPick, onConnect, onSpeed, onRemove }: RowProps) {
  const on = state !== "disconnected";
  return (
    <li className={selected ? "selected" : ""}>
      <button className="pick" aria-pressed={selected} onClick={onPick}>
        <span className={`dot ${state}`} />
        <span className="who">
          <b>
            <bdi>{p.name}</bdi>
          </b>
          <span className="meta">
            <span dir="ltr">{kind(p)}</span>
            <span dir="ltr">{`${p.server}:${p.port}`}</span>
          </span>
          {p.warning && (
            <span className="badge">
              <Icon name="alert" size={14} /> {t(`servers.${p.warning}`)}
            </span>
          )}
          {p.testError && <span className="bad small" dir="auto">{p.testError.detail ?? errorText(p.testError)}</span>}
        </span>
      </button>
      <span className="figure">
        {speeding ? <span className="skeleton" aria-label={t("servers.testing")} /> : p.speedMbps !== null && t("servers.mbps", { mbps: digits(p.speedMbps.toFixed(1)) })}
      </span>
      <span className="figure delay">
        {testing ? (
          <span className="skeleton" aria-label={t("servers.testing")} />
        ) : p.latencyMs !== null ? (
          t("servers.ms", { ms: p.latencyMs })
        ) : (
          p.testError && <span className="bad">{t("error.test")}</span>
        )}
      </span>
      <button className="icon-button" aria-label={t(on ? "servers.disconnect" : "servers.connect", { name: p.name })} title={t(on ? "servers.disconnect" : "servers.connect", { name: p.name })} onClick={onConnect}>
        <Icon name={on ? "stop" : "power"} />
      </button>
      {!phone() && (
        <button className="icon-button" disabled={speeding} aria-label={t("servers.testSpeed", { name: p.name })} title={t("servers.testSpeed", { name: p.name })} onClick={onSpeed}>
          <Icon name="gauge" />
        </button>
      )}
      <button className="icon-button" aria-label={t("servers.remove", { name: p.name })} title={t("servers.remove", { name: p.name })} onClick={onRemove}>
        <Icon name="trash" />
      </button>
    </li>
  );
}

function GroupDialog({ group, onClose, onSaved }: { group: Group | null; onClose: () => void; onSaved: (id: string) => void }) {
  const [name, setName] = useState(group?.name ?? "");
  const [url, setUrl] = useState("");
  const [removeUrl, setRemoveUrl] = useState(false);
  const [hours, setHours] = useState(String(group?.updateHours ?? 0));
  const [error, setError] = useState<{ code: string; detail: string | null } | null>(null);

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
      .then((id) => {
        onSaved(id);
        onClose();
      }, setError);
  }

  return (
    <Dialog title={t(group ? "group.edit" : "group.new")} onClose={onClose}>
      <form onSubmit={save}>
        <label className="field">
          <span>{t("group.name")}</span>
          <input data-first value={name} onChange={(e) => setName(e.target.value)} />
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
