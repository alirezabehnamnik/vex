import { useEffect, useId, useRef, useState, type ReactNode } from "react";
import { phone } from "../phone";
import { TitleBar } from "./TitleBar";

export function Dialog({ title, onClose, paste, className, children }: { title: string; onClose: () => void; paste?: boolean; className?: string; children: ReactNode }) {
  const ref = useRef<HTMLDialogElement>(null);
  const heading = useId();
  // Read before the dialog takes the focus.
  const [before] = useState(() => document.activeElement as HTMLElement | null);
  useEffect(() => {
    const dialog = ref.current!;
    // The attribute alone is the fallback where `showModal` does not exist.
    if (dialog.showModal) dialog.showModal();
    else dialog.setAttribute("open", "");
    dialog.querySelector<HTMLElement>("[data-first]")?.focus();
    return () => before?.focus?.();
  }, [before]);
  return (
    <dialog
      ref={ref}
      className={className}
      aria-labelledby={heading}
      // Ctrl+V still adds while this one is open.
      data-paste={paste || undefined}
      onCancel={(e) => {
        e.preventDefault();
        onClose();
      }}
      onMouseDown={(e) => e.target === e.currentTarget && onClose()}
    >
      <div className="dialog-body">
        <h2 id={heading}>{title}</h2>
        {children}
      </div>
      {/* A modal dialog makes the rest of the window inert, so it brings its own bar. Last, to take no first focus. */}
      {!phone() && <TitleBar />}
    </dialog>
  );
}
