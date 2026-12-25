import type { Group, Usage } from "../api";
import { date, size } from "../format";
import { plural, t } from "../i18n";
import { Banner } from "./Banner";

type Figure = { label: string; value: string; limit?: string; bad?: boolean };

/** The figures the provider sent, and how full the plan is. */
function read(usage: Usage, now: number) {
  const { upload, download, total, expire } = usage;
  const used = upload === null && download === null ? null : (upload ?? 0) + (download ?? 0);
  const usedUp = !!total && used !== null && used >= total;
  const limit = total === null ? undefined : total === 0 ? t("usage.unlimited") : size(total);
  const data: Figure | null =
    used !== null
      ? { label: t("usage.used"), value: size(used), limit, bad: usedUp }
      : limit
        ? { label: t("usage.limit"), value: limit }
        : null;
  let time: (Figure & { title?: string }) | null = null;
  if (expire === 0) {
    time = { label: t("usage.time"), value: t("usage.noEnd") };
  } else if (expire !== null) {
    const left = expire - now;
    time =
      left <= 0
        ? { label: t("usage.time"), value: t("usage.expired"), title: t("usage.ended", { date: date(expire) }), bad: true }
        : {
            label: t("usage.time"),
            value: t("usage.timeLeft", { time: left < 86400 ? t("usage.lessThanDay") : plural("usage.days", Math.floor(left / 86400)) }),
            title: t("usage.ends", { date: date(expire) }),
          };
  }
  const share = total && used !== null ? Math.min(Math.round((used / total) * 100), 100) : null;
  return { data, time, share, usedUp };
}

export function Subscription({ group }: { group: Group }) {
  const plan = group.usage && read(group.usage, Math.floor(Date.now() / 1000));
  return (
    <div className="usage">
      {plan ? (
        <div className="plan">
          <p className="figures">
            {plan.data && (
              <span>
                <small>{plan.data.label}</small>{" "}
                <b className={plan.data.bad ? "num bad" : "num"}>
                  <bdi>{plan.data.value}</bdi>
                  {plan.data.limit && (
                    <>
                      {" / "}
                      <bdi>{plan.data.limit}</bdi>
                    </>
                  )}
                </b>
              </span>
            )}
            {plan.time && (
              <b className={plan.time.bad ? "time bad" : "time"} title={plan.time.title}>
                {plan.time.value}
              </b>
            )}
          </p>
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
