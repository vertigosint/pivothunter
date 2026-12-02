import { useMutation, useQuery } from "@tanstack/react-query";
import { KeyRound, UserPlus } from "lucide-react";
import { type FormEvent, useState } from "react";
import { api, ApiError } from "../../api/client";
import { Brand } from "../../components/BrandMark";
import { Button } from "../../components/ui/button";

export function LoginScreen({ onSignedIn }: { onSignedIn: () => void }) {
  const { data: authStatus } = useQuery({ queryKey: ["authStatus"], queryFn: api.authStatus });
  const setupMode = authStatus?.mode === "setup";

  // "setup" shows the first-account form; a toggle reaches the legacy token form.
  const [showTokenForm, setShowTokenForm] = useState(false);
  const formMode: "setup" | "token" | "users" = setupMode
    ? showTokenForm
      ? "token"
      : "setup"
    : "users";

  const [token, setToken] = useState("");
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const [confirm, setConfirm] = useState("");
  const [totp, setTotp] = useState("");
  const login = useMutation({ mutationFn: api.login, onSuccess: onSignedIn });
  const setup = useMutation({ mutationFn: api.setup, onSuccess: onSignedIn });
  // The backend `detail` arrives as ApiError.message; "TOTP code required" reveals the field.
  const totpRequired =
    login.error instanceof ApiError && login.error.message === "TOTP code required";

  const busy = login.isPending || setup.isPending;

  const submit = (event: FormEvent) => {
    event.preventDefault();
    if (formMode === "setup") {
      if (username.trim() && password && password === confirm && token.trim()) {
        setup.mutate({ username: username.trim(), password, token: token.trim() });
      }
    } else if (formMode === "users") {
      if (username.trim() && password) {
        login.mutate({
          username: username.trim(),
          password,
          totp: totpRequired ? totp.trim() : undefined,
        });
      }
    } else if (token.trim()) {
      login.mutate({ token: token.trim() });
    }
  };

  const error = (() => {
    const err = login.error ?? setup.error;
    if (totpRequired) return "This account has TOTP enabled: enter the 6-digit code.";
    if (err instanceof ApiError && err.status === 401 && formMode === "users") {
      // One message for every refusal: the API never tells which (code review F-027).
      return "Sign-in failed: wrong username, password or code, or the account is locked or disabled. After several failed attempts, wait a few minutes.";
    }
    if (err instanceof ApiError && err.status === 404 && formMode === "setup") {
      return "An account already exists: reload the page and sign in.";
    }
    if (err instanceof ApiError && err.status === 401 && formMode === "setup") {
      return "This access token is not valid. Copy it again from the API console or secrets/access_token.";
    }
    if (err instanceof ApiError && err.status === 401) {
      return "This token is not valid. If you rotated it, restart the API to load the new one.";
    }
    if (formMode === "setup" && password !== confirm && confirm) {
      return "Passwords do not match.";
    }
    return err?.message ?? null;
  })();

  const inputClass =
    "h-9 w-full rounded-[3px] border border-seam-strong bg-ground px-2.5 font-mono text-sm outline-none focus:border-trace";

  return (
    <main className="grid min-h-full place-items-center p-6">
      <form
        onSubmit={submit}
        className="w-full max-w-[26rem] border border-seam bg-panel"
        aria-labelledby="login-title"
      >
        <header className="flex items-baseline justify-between border-b border-seam px-5 py-3">
          <h1 id="login-title" aria-label="PivotHunter">
            <Brand size="lg" />
          </h1>
          <span className="text-xs text-muted">
            Infrastructure hunting · {formMode === "setup" ? "first run" : "local"}
          </span>
        </header>
        <div className="space-y-4 px-5 py-5">
          {formMode === "setup" ? (
            <>
              <p className="text-sm leading-relaxed text-muted">
                No account exists yet. Create the first administrator account (12+ characters). The
                access token proves you run this instance.
              </p>
              <label htmlFor="setup-token" className="block text-sm font-medium">
                Access token
              </label>
              <input
                id="setup-token"
                type="password"
                autoComplete="off"
                spellCheck={false}
                value={token}
                onChange={(e) => setToken(e.target.value)}
                className={inputClass}
              />
              <p className="text-[0.8125rem] leading-relaxed text-muted">
                Printed by the API at start:{" "}
                <code className="font-mono text-ink">
                  docker compose logs api | grep &quot;Access token&quot;
                </code>
                . A stored one is in{" "}
                <code className="font-mono text-ink">secrets/access_token</code> (
                <code className="font-mono text-ink">tia auth token</code>).
              </p>
              <label htmlFor="username" className="block text-sm font-medium">
                Username
              </label>
              <input
                id="username"
                type="text"
                autoComplete="username"
                spellCheck={false}
                autoFocus
                value={username}
                onChange={(e) => setUsername(e.target.value)}
                className={inputClass}
              />
              <label htmlFor="password" className="block text-sm font-medium">
                Password
              </label>
              <input
                id="password"
                type="password"
                autoComplete="new-password"
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                className={inputClass}
              />
              <label htmlFor="confirm" className="block text-sm font-medium">
                Confirm password
              </label>
              <input
                id="confirm"
                type="password"
                autoComplete="new-password"
                value={confirm}
                onChange={(e) => setConfirm(e.target.value)}
                className={inputClass}
              />
              <button
                type="button"
                onClick={() => setShowTokenForm(true)}
                className="text-[0.8125rem] text-muted underline-offset-2 hover:text-ink hover:underline"
              >
                I already have the access token
              </button>
            </>
          ) : formMode === "token" ? (
            <>
              <label htmlFor="token" className="block text-sm font-medium">
                Access token
              </label>
              <input
                id="token"
                type="password"
                autoComplete="off"
                spellCheck={false}
                autoFocus
                value={token}
                onChange={(e) => setToken(e.target.value)}
                aria-invalid={Boolean(error)}
                className={inputClass}
              />
              <p className="text-[0.8125rem] leading-relaxed text-muted">
                Print it from the project folder with{" "}
                <code className="font-mono text-ink">uv run tia auth token</code> (in{" "}
                <code className="font-mono text-ink">backend/</code>) or open{" "}
                <code className="font-mono text-ink">secrets/access_token</code>.
              </p>
              <button
                type="button"
                onClick={() => setShowTokenForm(false)}
                className="text-[0.8125rem] text-muted underline-offset-2 hover:text-ink hover:underline"
              >
                Create the first account instead
              </button>
            </>
          ) : (
            <>
              <label htmlFor="username" className="block text-sm font-medium">
                Username
              </label>
              <input
                id="username"
                type="text"
                autoComplete="username"
                spellCheck={false}
                autoFocus
                value={username}
                onChange={(e) => setUsername(e.target.value)}
                className={inputClass}
              />
              <label htmlFor="password" className="block text-sm font-medium">
                Password
              </label>
              <input
                id="password"
                type="password"
                autoComplete="current-password"
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                className={inputClass}
              />
              {totpRequired && (
                <>
                  <label htmlFor="totp" className="block text-sm font-medium">
                    TOTP code (6 digits)
                  </label>
                  <input
                    id="totp"
                    type="text"
                    inputMode="numeric"
                    autoComplete="one-time-code"
                    maxLength={6}
                    value={totp}
                    onChange={(e) => setTotp(e.target.value)}
                    className={inputClass}
                  />
                </>
              )}
            </>
          )}
          {error && (
            <p role="alert" className="text-sm text-danger">
              {error}
            </p>
          )}
        </div>
        <footer className="flex justify-end border-t border-seam px-5 py-3">
          <Button
            variant="primary"
            type="submit"
            disabled={
              busy ||
              (formMode === "setup"
                ? !username.trim() || !password || password !== confirm || !token.trim()
                : formMode === "users"
                  ? !username.trim() || !password
                  : !token.trim())
            }
          >
            {formMode === "setup" ? (
              <UserPlus size={15} aria-hidden />
            ) : (
              <KeyRound size={15} aria-hidden />
            )}
            {busy ? "…" : formMode === "setup" ? "Create admin account" : "Sign in"}
          </Button>
        </footer>
      </form>
    </main>
  );
}
