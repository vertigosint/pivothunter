import { useQuery, useQueryClient } from "@tanstack/react-query";
import { useEffect, useState } from "react";
import { api, ApiError } from "./api/client";
import { StatusRail } from "./components/StatusRail";
import { LoginScreen } from "./features/auth/LoginScreen";
import { CaseDetail } from "./features/cases/CaseDetail";
import { CaseIndex } from "./features/cases/CaseIndex";
import { LessonsPanel } from "./features/lessons/LessonsPanel";
import { SettingsPage } from "./features/settings/SettingsPage";
import { UsersPanel } from "./features/users/UsersPanel";
import { useSelectedCase } from "./lib/route";
import { useTextScale } from "./lib/textScale";
import { useTheme } from "./lib/theme";

function App() {
  const [theme, toggleTheme] = useTheme();
  const [textScale, setTextScale] = useTextScale();
  const [view, setView] = useState<"cases" | "users" | "lessons" | "settings">("cases");
  const queryClient = useQueryClient();
  // Opening a case (a link, the back button) leaves the admin and settings pages.
  useEffect(() => {
    const toCases = () => setView("cases");
    window.addEventListener("hashchange", toCases);
    return () => window.removeEventListener("hashchange", toCases);
  }, []);
  const session = useQuery({ queryKey: ["session"], queryFn: api.session, retry: false });

  const signedOut = session.error instanceof ApiError && session.error.status === 401;

  if (session.isPending) {
    return <div className="h-full" aria-busy="true" aria-label="Checking session" />;
  }
  if (signedOut) {
    return <LoginScreen onSignedIn={() => void queryClient.resetQueries()} />;
  }
  if (session.isError) {
    return (
      <main className="grid h-full place-items-center p-6">
        <p role="alert" className="max-w-md text-sm text-danger">
          {session.error.message}
        </p>
      </main>
    );
  }

  const signOut = async () => {
    try {
      await api.logout();
    } finally {
      // Drop every cached answer (no case data stays in memory), but keep the session query
      // itself: its mounted observer must see the 401 to show the sign-in screen.
      queryClient.removeQueries({ predicate: (q) => q.queryKey[0] !== "session" });
      await queryClient.invalidateQueries({ queryKey: ["session"] });
    }
  };

  return (
    <div className="flex h-full flex-col">
      <StatusRail
        theme={theme}
        onToggleTheme={toggleTheme}
        textScale={textScale}
        onTextScale={setTextScale}
        onSignOut={() => void signOut()}
        canManageUsers={session.data?.role === "admin"}
        usersActive={view === "users"}
        onToggleUsers={() => setView((v) => (v === "users" ? "cases" : "users"))}
        lessonsActive={view === "lessons"}
        onToggleLessons={() => setView((v) => (v === "lessons" ? "cases" : "lessons"))}
        settingsActive={view === "settings"}
        onToggleSettings={() => setView((v) => (v === "settings" ? "cases" : "settings"))}
      />
      {view === "users" ? (
        <UsersPanel />
      ) : view === "lessons" ? (
        <LessonsPanel />
      ) : view === "settings" ? (
        <SettingsPage isAdmin={session.data?.role === "admin"} />
      ) : (
        <Workspace />
      )}
    </div>
  );
}

function Workspace() {
  const [caseId, selectCase] = useSelectedCase();
  return (
    <div className="grid min-h-0 flex-1 grid-rows-[minmax(0,14rem)_1fr] md:grid-cols-[20rem_1fr] md:grid-rows-1">
      <CaseIndex selectedId={caseId} onSelect={selectCase} />
      <main className="min-h-0 min-w-0 overflow-y-auto md:overflow-hidden">
        {caseId ? (
          <CaseDetail key={caseId} caseId={caseId} />
        ) : (
          <div className="flex h-full items-center justify-center p-8">
            <div className="max-w-md text-sm text-muted">
              <h1 className="text-base font-semibold text-ink">Pick a case or open a new one</h1>
              <p className="mt-2 leading-relaxed">
                A case groups the seed indicators of one investigation. Paste them in, check what
                the parser understood, then import. Pivoting, the graph and the assessment build on
                these seeds.
              </p>
            </div>
          </div>
        )}
      </main>
    </div>
  );
}

export default App;
