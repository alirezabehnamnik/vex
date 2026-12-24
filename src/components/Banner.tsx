import type { ReactNode } from "react";
import type { AppError } from "../api";
import { errorDetail, errorText, t } from "../i18n";
import { Icon } from "./Icon";

type Props = { error: AppError; text?: string; action?: ReactNode; onDismiss?: () => void };

export function Banner({ error, text, action, onDismiss }: Props) {
  const detail = errorDetail(error);
  return (
    <div className="banner" role="alert">
      <Icon name="alert" />
      <div>
        <p>{text ?? errorText(error)}</p>
        {detail && <p className="detail" dir="ltr">{detail}</p>}
      </div>
      {action}
      {onDismiss && (
        <button className="icon-button" aria-label={t("common.dismiss")} title={t("common.dismiss")} onClick={onDismiss}>
          <Icon name="close" />
        </button>
      )}
    </div>
  );
}
