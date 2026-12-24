import type { ImportSummary } from "../api";
import { plural, t } from "../i18n";
import { Banner } from "./Banner";
import { Icon } from "./Icon";

export function Result({ summary, updated, onClose }: { summary: ImportSummary; updated?: boolean; onClose: () => void }) {
  const { added, existing, failures, error, group } = summary;
  const already = !updated && added === 0 && !!existing;
  const nothing = !updated && !group && added === 0;
  return (
    <section className="card result" role="status">
      <div className="row">
        {error ? <Banner error={error} /> : <p>{already ? t("import.already") : nothing ? t("import.nothing") : plural(updated ? "import.updated" : "import.added", added)}</p>}
        <button className="icon-button push" aria-label={t("common.dismiss")} title={t("common.dismiss")} onClick={onClose}>
          <Icon name="close" />
        </button>
      </div>
      {failures.length > 0 && (
        <>
          <p className="warn">{plural("import.failed", failures.length)}</p>
          <ul className="failures">
            {failures.map((f, i) => (
              <li key={i}>{t("import.line", { line: f.line, reason: f.reason })}</li>
            ))}
          </ul>
        </>
      )}
    </section>
  );
}
