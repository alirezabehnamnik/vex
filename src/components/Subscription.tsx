import type { Group, Usage } from "../api";
import { date, size } from "../format";
import { plural, t } from "../i18n";
import { Banner } from "./Banner";

type Figure = { label: string; value: string; bad?: boolean };

/** The figures the provider sent, and how full the plan is. */
function read(usage: Usage, now: number) {
  const { upload, download, total, expire } = usage;
  const used = upload === null && download === null ? null : (upload ?? 0) + (download ?? 0);
  const usedUp = !!total && used !== null && used >= total;
  const figures: Figure[] = [];
  if (total === 0) figures.push({ label: t("usage.left"), value: t("usage.unlimited") });
  else if (total && used !== null) figures.push({ label: t("usage.left"), value: size(Math.max(total - used, 0)), bad: usedUp });
  if (used !== null) {
    figures.push({ label: total ? t("usage.usedOf", { total: size(total) }) : t("usage.used"), value: size(used) });
  } else if (total) {
    figures.push({ label: t("usage.limit"), value: size(total) });
  }
  if (expire === 0) {
    figures.push({ label: t("usage.time"), value: t("usage.unlimited") });
  } else if (expire !== null) {
    const left = expire - now;
    figures.push(
      left <= 0
        ? { label: t("usage.ended", { date: date(expire) }), value: t("usage.expired"), bad: true }
        : { label: t("usage.ends", { date: date(expire) }), value: left < 86400 ? t("usage.lessThanDay") : plural("usage.days", Math.floor(left / 86400)) },
    );
  }
  const share = total && used !== null ? Math.min(Math.round((used / total) * 100), 100) : null;
  return { figures, share, usedUp };
}

export function Subscription({ group }: { group: Group }) {
  const plan = group.usage && read(group.usage, Math.floor(Date.now() / 1000));
  return (
    <div className="usage">
      {plan ? (
        <div className="plan">
          <dl className="stats">
            {plan.figures.map((f) => (
              <div key={f.label}>
                <dt>{f.label}</dt>
                <dd>
                  <b className={f.bad ? "num bad" : "num"}>{f.value}</b>
                </dd>
              </div>
            ))}
          </dl>
          {plan.share !== null && (
            <div className={plan.usedUp ? "bar bad" : "bar"} aria-hidden="true">
              <i style={{ width: `${plan.share}%` }} />
            </div>
          )}
        </div>
      ) : (
        group.lastUpdate !== null && <p className="hint">{t("usage.none")}</p>
      )}
      {group.updateError && <Banner error={group.updateError} />}
    </div>
  );
}
