import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { KeyRound, ShieldCheck, Trash2, UserPlus, X } from "lucide-react";
import { type FormEvent, useState } from "react";
import { api, ApiError, type UserAccount } from "../../api/client";
import { Button } from "../../components/ui/button";

type OneTimeSecret = { username: string; kind: "password" | "totp"; value: string; url?: string };

const inputClass =
  "h-9 w-full rounded-[3px] border border-seam-strong bg-ground px-2.5 font-mono text-sm outline-none focus:border-trace";

export function UsersPanel() {
  const queryClient = useQueryClient();
  const users = useQuery({ queryKey: ["users"], queryFn: api.listUsers });
  const [secret, setSecret] = useState<OneTimeSecret | null>(null);
  const [confirmDelete, setConfirmDelete] = useState<string | null>(null);

  // create form
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const [role, setRole] = useState<"admin" | "analyst">("analyst");

  const invalidate = () => void queryClient.invalidateQueries({ queryKey: ["users"] });
  const create = useMutation({
    mutationFn: api.createUser,
    onSuccess: () => {
      setUsername("");
      setPassword("");
      invalidate();
    },
  });
  const toggleEnabled = useMutation({
    mutationFn: (u: UserAccount) => (u.disabled ? api.enableUser(u.id) : api.disableUser(u.id)),
    onSuccess: invalidate,
  });
  const resetPassword = useMutation({
    mutationFn: api.resetUserPassword,
    onSuccess: (data, id) => {
      const u = users.data?.items.find((x) => x.id === id);
      setSecret({ username: u?.username ?? id, kind: "password", value: data.password });
      invalidate();
    },
  });
  const toggleTotp = useMutation({
    mutationFn: (u: UserAccount): Promise<UserAccount | { otpauth_url: string; secret: string }> =>
      u.totp_enabled ? api.disableUserTotp(u.id) : api.enableUserTotp(u.id),
    onSuccess: (data, u) => {
      if (!u.totp_enabled && "otpauth_url" in data) {
        setSecret({
          username: u.username,
          kind: "totp",
          value: data.secret,
          url: data.otpauth_url,
        });
      }
      invalidate();
    },
  });
  const remove = useMutation({ mutationFn: api.deleteUser, onSuccess: invalidate });

  const submit = (event: FormEvent) => {
    event.preventDefault();
    if (username.trim() && password) {
      create.mutate({ username: username.trim(), password, role });
    }
  };

  const actionError =
    create.error ?? toggleEnabled.error ?? resetPassword.error ?? toggleTotp.error ?? remove.error;

  return (
    <main className="min-h-0 min-w-0 overflow-y-auto p-6">
      <div className="mx-auto max-w-4xl space-y-6">
        <header>
          <h1 className="text-base font-semibold text-ink">User accounts</h1>
          <p className="mt-1 text-sm leading-relaxed text-muted">
            Admin-only (your role is <code className="font-mono text-ink">admin</code>). Passwords
            are stored as Argon2id hashes; a reset password or TOTP secret is shown{" "}
            <strong>once</strong>, here, and nowhere else.
          </p>
        </header>

        {secret && (
          <div
            role="alert"
            className="flex items-start justify-between gap-4 border border-trace/40 bg-panel px-4 py-3"
          >
            <div className="min-w-0">
              <p className="text-sm font-medium text-ink">
                {secret.kind === "password" ? "New password for " : "TOTP secret for "}
                {secret.username} — copy it now, it will not be shown again.
              </p>
              <p className="mt-1 break-all font-mono text-sm text-trace">{secret.value}</p>
              {secret.url && (
                <p className="mt-1 break-all font-mono text-xs text-muted">{secret.url}</p>
              )}
            </div>
            <Button variant="quiet" size="sm" onClick={() => setSecret(null)} aria-label="Dismiss">
              <X size={15} aria-hidden />
            </Button>
          </div>
        )}

        <form
          onSubmit={submit}
          className="grid gap-3 border border-seam bg-panel p-4 sm:grid-cols-[1fr_1fr_8rem_auto]"
          aria-label="Create a user"
        >
          <input
            aria-label="Username"
            placeholder="username"
            autoComplete="off"
            spellCheck={false}
            value={username}
            onChange={(e) => setUsername(e.target.value)}
            className={inputClass}
          />
          <input
            aria-label="Password (12+ characters)"
            type="password"
            placeholder="password (12+ chars)"
            autoComplete="new-password"
            value={password}
            onChange={(e) => setPassword(e.target.value)}
            className={inputClass}
          />
          <select
            aria-label="Role"
            value={role}
            onChange={(e) => setRole(e.target.value as "admin" | "analyst")}
            className="h-9 rounded-[3px] border border-seam-strong bg-ground px-2 text-sm"
          >
            <option value="analyst">analyst</option>
            <option value="admin">admin</option>
          </select>
          <Button
            variant="primary"
            type="submit"
            disabled={!username.trim() || !password || create.isPending}
          >
            <UserPlus size={15} aria-hidden />
            {create.isPending ? "Creating…" : "Create user"}
          </Button>
        </form>

        {actionError && (
          <p role="alert" className="text-sm text-danger">
            {actionError instanceof ApiError ? actionError.message : actionError.message}
          </p>
        )}

        <div className="overflow-x-auto border border-seam bg-panel">
          <table className="w-full text-sm">
            <thead>
              <tr className="border-b border-seam text-left text-xs text-muted">
                <th className="px-3 py-2 font-medium">User</th>
                <th className="px-3 py-2 font-medium">Role</th>
                <th className="px-3 py-2 font-medium">Status</th>
                <th className="px-3 py-2 font-medium">TOTP</th>
                <th className="px-3 py-2 font-medium">Last login</th>
                <th className="px-3 py-2 text-right font-medium">Actions</th>
              </tr>
            </thead>
            <tbody>
              {users.data?.items.map((u) => (
                <tr key={u.id} className="border-b border-seam last:border-0">
                  <td className="px-3 py-2 font-mono">{u.username}</td>
                  <td className="px-3 py-2">{u.role}</td>
                  <td className="px-3 py-2">
                    {u.disabled ? "disabled" : u.locked ? "locked" : "active"}
                  </td>
                  <td className="px-3 py-2">{u.totp_enabled ? "on" : "off"}</td>
                  <td className="px-3 py-2 text-muted">
                    {u.last_login_at ? u.last_login_at.slice(0, 19).replace("T", " ") : "—"}
                  </td>
                  <td className="px-3 py-2">
                    <div className="flex justify-end gap-1">
                      <Button
                        variant="quiet"
                        size="sm"
                        onClick={() => toggleEnabled.mutate(u)}
                        title={u.disabled ? "Enable" : "Disable"}
                      >
                        {u.disabled ? "Enable" : "Disable"}
                      </Button>
                      <Button
                        variant="quiet"
                        size="sm"
                        onClick={() => resetPassword.mutate(u.id)}
                        title="Reset password (shown once)"
                      >
                        <KeyRound size={14} aria-hidden /> Reset
                      </Button>
                      <Button
                        variant="quiet"
                        size="sm"
                        onClick={() => toggleTotp.mutate(u)}
                        title={u.totp_enabled ? "Disable TOTP" : "Enroll TOTP (secret shown once)"}
                      >
                        <ShieldCheck size={14} aria-hidden />{" "}
                        {u.totp_enabled ? "TOTP off" : "TOTP on"}
                      </Button>
                      {confirmDelete === u.id ? (
                        <Button
                          variant="danger"
                          size="sm"
                          onClick={() => {
                            remove.mutate(u.id);
                            setConfirmDelete(null);
                          }}
                        >
                          Confirm delete
                        </Button>
                      ) : (
                        <Button
                          variant="quiet"
                          size="sm"
                          onClick={() => setConfirmDelete(u.id)}
                          title="Delete account"
                        >
                          <Trash2 size={14} aria-hidden />
                        </Button>
                      )}
                    </div>
                  </td>
                </tr>
              ))}
              {users.data?.items.length === 0 && (
                <tr>
                  <td colSpan={6} className="px-3 py-6 text-center text-muted">
                    No other accounts yet.
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
      </div>
    </main>
  );
}
