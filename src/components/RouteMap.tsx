import { language, plural, t } from "../i18n";
import { phone } from "../phone";

/** This PC is drawn where reading starts. `room` reserves the space of the bypass line, so toggling apps moves nothing. */
export function RouteMap({ name, apps, only, room }: { name: string; apps: number; only: boolean; room: boolean }) {
  const short = name.length > 28 ? `${name.slice(0, 27)}…` : name;
  const around = apps > 0 ? plural(only ? "home.aroundOnly" : "home.around", apps) : null;
  const [pc, net] = language() === "fa" ? [690, 110] : [110, 690];
  return (
    <svg className={room ? "route" : "route short"} viewBox={room ? "0 0 800 92" : "0 0 800 64"} preserveAspectRatio="xMidYMid meet" role="img" aria-label={around ? `${t("home.routeLabel")}. ${around}` : t("home.routeLabel")}>
      <path className="base" d={`M${pc} 40H${net}`} />
      <path className="beam" d={`M${pc} 40H${net}`} />
      {around && <path className="around" d={`M${pc} 40C${pc === 110 ? "240 92 560" : "560 92 240"} 92 ${net} 40`} />}
      {[pc, 400, net].map((cx) => (
        <circle key={cx} className="node" cx={cx} cy="40" r="19" />
      ))}
      <path className="ic" transform={`translate(${pc - 12} 28)`} d={phone() ? "M7 3h10v18H7zM11 18h2" : "M3 4h18v12H3zM9 21h6M12 16v5"} />
      <path className="ic" transform="translate(388 28)" d="M4 4h16v7H4zM4 13h16v7H4zM8 7.5h.1M8 16.5h.1" />
      <g className="ic" transform={`translate(${net - 12} 28)`}>
        <circle cx="12" cy="12" r="9" />
        <path d="M3 12h18M12 3c3 3 3 15 0 18M12 3c-3 3-3 15 0 18" />
      </g>
      <text x={pc} y="14">{t("home.thisPc")}</text>
      <text x="400" y="14">{short}</text>
      <text x={net} y="14">{t("home.internet")}</text>
      {around && <text x="400" y="90">{around}</text>}
    </svg>
  );
}
