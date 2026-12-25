import { useState } from "react";
import { api, type Group, type ImportSummary, type Profile, type State } from "../api";
import { GroupCard, useFolded } from "../components/GroupCard";
import { GroupDialog } from "../components/GroupDialog";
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
  const [result, setResult] = useState<ImportSummary | null>(null);
  const { testing, testDelay } = useDelayTest(vex);
  const [speeding, setSpeeding] = useState<ReadonlySet<string>>(new Set());
  const [updating, setUpdating] = useState<string | null>(null);
  /** The id of the group being edited, or "new". */
  const [editing, setEditing] = useState<string | null>(null);
  const [removing, setRemoving] = useState<Profile | Group | null>(null);
  const { folded, set: setFolded } = useFolded();

  const needle = search.trim().toLowerCase();
  const list = sortServers(
    data.profiles.filter((p) => !needle || `${p.name} ${p.server} ${kind(p)}`.toLowerCase().includes(needle)),
    sort,
  );
  const cards: { id: string; name: string; group?: Group }[] = data.groups.map((g) => ({ id: g.id, name: g.name, group: g }));
  if (data.profiles.some((p) => p.groupId === null)) cards.push({ id: MANUAL, name: t("servers.manual") });
  const editGroup = data.groups.find((g) => g.id === editing);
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
        // Kept on the group and shown on its card.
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

      </section>

      {list.length === 0 && (needle || cards.length === 0) && (
        <section className="card">
          <p className="empty">{t(data.profiles.length ? "servers.noMatch" : "servers.empty")}</p>
        </section>
      )}
      {cards.map(({ id, name, group }) => {
        const own = list.filter((p) => (p.groupId ?? MANUAL) === id);
        // A search shows what it found, whether or not the card was closed.
        if (needle && own.length === 0) return null;
        const ids = own.map((p) => p.id);
        const open = !!needle || !folded.includes(id);
        return (
          <GroupCard
            key={id}
            id={id}
            name={name}
            meta={
              <>
                {plural("servers.count", data.profiles.filter((p) => (p.groupId ?? MANUAL) === id).length)}
                {group?.hasSubscription && (
                  <>
                    {" · "}
                    <bdi dir="ltr">{group.subscriptionHost}</bdi>
                    {" · "}
                    {group.lastUpdate ? t("servers.lastUpdate", { time: dateTime(group.lastUpdate) }) : t("servers.neverUpdated")}
                    {" · "}
                    {group.updateHours ? t("servers.everyHours", { hours: group.updateHours }) : t("servers.noAuto")}
                  </>
                )}
              </>
            }
            group={group}
            open={open}
            onFold={() => setFolded(id, open)}
            updating={updating === id}
            locked={updating !== null}
            onUpdate={() => group && update(group)}
            testing={ids.some((x) => testing.has(x))}
            canTest={ids.length > 0 && testing.size === 0}
            onTest={() => testDelay(ids)}
            onEdit={() => setEditing(id)}
            onRemove={() => group && setRemoving(group)}
            onFail={vex.fail}
          >
            {own.length === 0 ? (
              <p className="empty">{t("home.emptyGroup")}</p>
            ) : (
              <ul className="server-list">
                {own.map((p) => (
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
          </GroupCard>
        );
      })}

      {(editing === "new" || editGroup) && (
        <GroupDialog group={editGroup ?? null} groups={data.groups} onClose={() => setEditing(null)} onSaved={(id) => setFolded(id, false)} />
      )}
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
