import { useState, type MouseEvent } from "react";
import { MB, speed } from "../format";
import { t } from "../i18n";
import { SAMPLES, type Flow } from "../store";

const W = 500;
const H = 96;
const x = (i: number) => (i * W) / (SAMPLES - 1);

function curve(values: number[], top: number) {
  const y = (v: number) => H - 6 - (v / top) * (H - 16);
  let d = `M0 ${y(values[0])}`;
  for (let i = 1; i < values.length; i++) {
    const mid = (x(i - 1) + x(i)) / 2;
    d += `C${mid} ${y(values[i - 1])} ${mid} ${y(values[i])} ${x(i)} ${y(values[i])}`;
  }
  return d;
}

/** Smooth up and down areas, one sample a second. Time runs left to right in every language. */
export function Chart({ flow, live }: { flow: Flow; live: boolean }) {
  const [hover, setHover] = useState<{ i: number; left: number } | null>(null);
  const top = Math.max(MB, ...flow.down, ...flow.up);

  function move(e: MouseEvent<SVGSVGElement>) {
    const box = e.currentTarget.getBoundingClientRect();
    const part = box.width ? (e.clientX - box.left) / box.width : 0;
    const i = Math.max(0, Math.min(SAMPLES - 1, Math.round(part * (SAMPLES - 1))));
    const at = (i / (SAMPLES - 1)) * box.width;
    setHover({ i, left: Math.max(90, Math.min(box.width - 90, at)) });
  }

  return (
    <div className="chart" dir="ltr">
      <svg viewBox={`0 0 ${W} ${H}`} preserveAspectRatio="none" role="img" aria-label={t("home.chartLabel")} onMouseMove={move} onMouseLeave={() => setHover(null)}>
        {live ? (
          (["down", "up"] as const).map((key) => (
            <g key={key} className={key}>
              <path className="area" d={`${curve(flow[key], top)}V${H}H0Z`} />
              <path className="line" d={curve(flow[key], top)} vectorEffect="non-scaling-stroke" />
            </g>
          ))
        ) : (
          <path className="flat" d={`M0 ${H - 6}H${W}`} />
        )}
        {live && hover && <path className="cursor" d={`M${x(hover.i)} 0V${H}`} vectorEffect="non-scaling-stroke" />}
      </svg>
      {live && hover && (
        <div className="tip" dir="auto" style={{ left: hover.left }}>
          {t("home.tip", { ago: SAMPLES - 1 - hover.i, down: speed(flow.down[hover.i]), up: speed(flow.up[hover.i]) })}
        </div>
      )}
    </div>
  );
}
