import { Icon } from "./Icon";

export function AppIcon({ icon, size = 18 }: { icon?: string | null; size?: number }) {
  return icon ? <img className="app-icon" src={icon} alt="" width={size} height={size} loading="lazy" /> : <Icon name="app" size={size} />;
}
