import { useQuery } from "@tanstack/react-query";
import { GraduationCap, LogOut, Moon, RefreshCw, Settings, Sun, Users } from "lucide-react";
import { api } from "../api/client";
import { type TextScale } from "../lib/textScale";
import { type Theme } from "../lib/theme";
import { useNewBuild } from "../lib/useNewBuild";
import { cn } from "../lib/utils";
import { Brand } from "./BrandMark";
import { Button } from "./ui/button";

type Props = {
  theme: Theme;
  onToggleTheme: () => void;
  textScale: TextScale;
  onTextScale: (scale: TextScale) => void;
  onSignOut: () => void;
  canManageUsers?: boolean;
  usersActive?: boolean;
  onToggleUsers?: () => void;
  lessonsActive?: boolean;
  onToggleLessons?: () => void;
  settingsActive?: boolean;
  onToggleSettings?: () => void;
};

const SIZES: { value: TextScale; label: string; name: string }[] = [
  { value: "s", label: "A", name: "Small text" },
  { value: "m", label: "A", name: "Medium text" },
  { value: "l", label: "A", name: "Large text" },
];

export function StatusRail({
  theme,
  onToggleTheme,
  textScale,
  onTextScale,
  onSignOut,
  canManageUsers = false,
  usersActive = false,
  onToggleUsers,
  lessonsActive = false,
  onToggleLessons,
  settingsActive = false,
  onToggleSettings,
}: Props) {
  const health = useQuery({ queryKey: ["health"], queryFn: api.health, refetchInterval: 30_000 });
  const up = health.data?.status === "ok";
  const newBuild = useNewBuild();
  const label = health.isPending ? "API checking" : up ? "API online" : "API unreachable";

  return (
    <header className="flex h-9 shrink-0 items-center gap-4 border-b border-seam bg-panel px-3">
      <Brand />
      <span className="h-4 w-px bg-seam" aria-hidden />
      <span className="flex items-center gap-1.5 text-xs text-muted" role="status">
        <span
          aria-hidden
          className={cn(
            "size-1.5 rounded-full",
            health.isPending ? "bg-faint" : up ? "bg-ok" : "bg-danger",
          )}
        />
        {label}
      </span>
      {newBuild && (
        <span role="alert" className="flex items-center gap-2 text-xs text-warn">
          A new version of PivotHunter is deployed.
          <Button
            variant="quiet"
            size="sm"
            onClick={() => window.location.reload()}
            title="Reload the page to run the new version (the case stays open)"
          >
            <RefreshCw size={14} aria-hidden />
            Reload
          </Button>
        </span>
      )}
      <span className="ml-auto flex items-center gap-1">
        {canManageUsers && (
          <Button
            variant="quiet"
            size="sm"
            onClick={onToggleLessons}
            aria-pressed={lessonsActive}
            title="Lessons proposed by agent runs (admin)"
          >
            <GraduationCap size={15} aria-hidden />
            Lessons
          </Button>
        )}
        {canManageUsers && (
          <Button
            variant="quiet"
            size="sm"
            onClick={onToggleUsers}
            aria-pressed={usersActive}
            title="User accounts (admin)"
          >
            <Users size={15} aria-hidden />
            Users
          </Button>
        )}
        <Button
          variant="quiet"
          size="sm"
          onClick={onToggleSettings}
          aria-pressed={settingsActive}
          title="Sources, keys, models, budgets and packs"
        >
          <Settings size={15} aria-hidden />
          Settings
        </Button>
        <span role="group" aria-label="Text size" className="mr-1 flex items-end gap-0.5">
          {SIZES.map((s, i) => (
            <button
              key={s.value}
              type="button"
              aria-pressed={textScale === s.value}
              aria-label={s.name}
              title={s.name}
              onClick={() => onTextScale(s.value)}
              className={cn(
                "rounded-[2px] px-1 leading-none font-semibold transition-colors",
                ["text-[0.6875rem]", "text-[0.8125rem]", "text-[0.9375rem]"][i],
                textScale === s.value ? "text-trace" : "text-muted hover:text-ink",
              )}
            >
              {s.label}
            </button>
          ))}
        </span>
        <Button
          variant="quiet"
          size="sm"
          onClick={onToggleTheme}
          aria-label={theme === "dark" ? "Switch to light theme" : "Switch to dark theme"}
          title={theme === "dark" ? "Light theme" : "Dark theme"}
        >
          {theme === "dark" ? <Sun size={15} aria-hidden /> : <Moon size={15} aria-hidden />}
        </Button>
        <Button variant="quiet" size="sm" onClick={onSignOut}>
          <LogOut size={15} aria-hidden />
          Sign out
        </Button>
      </span>
    </header>
  );
}
