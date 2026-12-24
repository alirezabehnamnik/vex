type Props = { label: string; checked: boolean; disabled?: boolean; onChange?: (on: boolean) => void };

export function Switch({ label, checked, disabled, onChange }: Props) {
  return (
    <button
      type="button"
      className="sw"
      role="switch"
      aria-checked={checked}
      aria-label={label}
      disabled={disabled}
      onClick={() => onChange?.(!checked)}
    />
  );
}
