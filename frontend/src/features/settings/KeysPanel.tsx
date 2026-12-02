import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { KeyRound, ShieldAlert, Trash2 } from "lucide-react";
import { useId, useState, type FormEvent } from "react";
import { keysApi, type KeyList, type KeyRow } from "../../api/client";
import { Button } from "../../components/ui/button";
import { TextInput } from "../cases/fields";

const SECTION_TITLE = "text-[0.6875rem] font-semibold tracking-[0.08em] text-muted uppercase";
const LOCAL_HOSTS = new Set(["localhost", "127.0.0.1", "[::1]", "::1"]);

/** A key typed over plain HTTP to another machine can be read on the network. */
function servedInsecurely(): boolean {
  return window.location.protocol !== "https:" && !LOCAL_HOSTS.has(window.location.hostname);
}

function when(iso: string | null): string {
  if (!iso) return "";
  const date = new Date(iso);
  return Number.isNaN(date.getTime()) ? "" : date.toLocaleString();
}

function provenance(row: KeyRow): string {
  if (row.changed_in === "app") {
    const verb = row.last_action === "key_removed" ? "removed" : "set";
    return `${verb} by ${row.changed_by ?? "a deleted account"}, ${when(row.changed_at)}`;
  }
  if (row.changed_in === "outside") {
    return `set outside the app (CLI or file), ${when(row.changed_at)}`;
  }
  return "";
}

type Mode = { name: string; action: "set" | "remove" } | null;

/**
 * API keys (T1.36, ADR-0011). Write-only: a value is sent once and never read back; the list
 * shows only status, when and by whom. Each change asks for the admin's password (and code when
 * the account uses an authenticator). Typed values live only in this component's state and are
 * cleared after every submit, whatever the outcome.
 */
export function KeysPanel({ isAdmin }: { isAdmin: boolean }) {
  const keys = useQuery({ queryKey: ["settings-keys"], queryFn: keysApi.list, enabled: isAdmin });
  const [mode, setMode] = useState<Mode>(null);
  const [notice, setNotice] = useState<string | null>(null);
  return (
    <section aria-label="API keys" className="space-y-2">
      <h2 className={SECTION_TITLE}>API keys</h2>
      <p className="text-xs leading-relaxed text-muted">
        Set, replace or remove a key here. A key is sent once and never shown again, not even
        masked. The next run uses the change, with no restart. The login token stays a command (
        <code className="font-mono">tia auth token</code>).
      </p>
      {!isAdmin && <p className="text-xs text-muted">Changing a key takes an admin account.</p>}
      {isAdmin && servedInsecurely() && (
        <p
          role="alert"
          className="flex items-start gap-2 rounded-[3px] border border-danger/50 px-3 py-2 text-xs leading-relaxed text-ink"
        >
          <ShieldAlert size={14} aria-hidden className="mt-0.5 shrink-0 text-danger" />
          This page is not served over HTTPS: a key typed here crosses the network in clear. Use the
          app from this machine (localhost) or behind TLS.
        </p>
      )}
      {isAdmin && keys.isPending && (
        <div aria-busy="true" aria-label="Loading keys" className="h-24 animate-pulse bg-raised" />
      )}
      {isAdmin && keys.isError && (
        <p role="alert" className="text-xs text-danger">
          {keys.error.message}
        </p>
      )}
      {isAdmin && keys.data && !keys.data.writable && (
        <p className="text-xs text-warn">
          Key storage is read-only in this deployment: use{" "}
          <code className="font-mono">tia secrets set &lt;name&gt;</code> on the host.
        </p>
      )}
      {notice && (
        <p role="status" className="text-xs text-ok">
          {notice}
        </p>
      )}
      {isAdmin && keys.data && (
        <ul className="divide-y divide-seam border border-seam bg-panel">
          {keys.data.keys.map((row) => (
            <li key={row.name} className="px-3 py-2">
              <div className="grid grid-cols-[11rem_4.5rem_1fr_auto] items-center gap-3">
                <span className="min-w-0">
                  <span className="block font-mono text-xs text-ink">{row.name}</span>
                  <span className="block truncate text-[0.6875rem] text-muted" title={row.label}>
                    {row.label}
                  </span>
                </span>
                <span className={row.status === "set" ? "text-xs text-ok" : "text-xs text-muted"}>
                  {row.status === "set" ? "set" : "not set"}
                </span>
                <span className="min-w-0 text-[0.6875rem] text-muted">{provenance(row)}</span>
                <span className="flex gap-1">
                  <Button
                    size="sm"
                    variant="outline"
                    disabled={!keys.data.writable}
                    aria-expanded={mode?.name === row.name && mode.action === "set"}
                    onClick={() => {
                      setNotice(null);
                      setMode({ name: row.name, action: "set" });
                    }}
                  >
                    <KeyRound size={13} aria-hidden />
                    {row.status === "set" ? "Replace" : "Set"}
                  </Button>
                  {row.status === "set" && (
                    <Button
                      size="sm"
                      variant="quiet"
                      disabled={!keys.data.writable}
                      aria-expanded={mode?.name === row.name && mode.action === "remove"}
                      onClick={() => {
                        setNotice(null);
                        setMode({ name: row.name, action: "remove" });
                      }}
                    >
                      <Trash2 size={13} aria-hidden />
                      Remove
                    </Button>
                  )}
                </span>
              </div>
              {mode?.name === row.name && (
                <KeyForm
                  row={row}
                  action={mode.action}
                  onClose={() => setMode(null)}
                  onDone={(message) => {
                    setMode(null);
                    setNotice(message);
                  }}
                />
              )}
            </li>
          ))}
        </ul>
      )}
    </section>
  );
}

function KeyForm(props: {
  row: KeyRow;
  action: "set" | "remove";
  onClose: () => void;
  onDone: (message: string) => void;
}) {
  const queryClient = useQueryClient();
  const id = useId();
  const [value, setValue] = useState("");
  const [password, setPassword] = useState("");
  const [totp, setTotp] = useState("");
  const replacing = props.row.status === "set";
  const save = useMutation({
    mutationFn: (input: { value: string; password: string; totp: string }) => {
      const auth = { password: input.password, ...(input.totp ? { totp: input.totp } : {}) };
      return props.action === "set"
        ? keysApi.set(props.row.name, input.value, auth)
        : keysApi.remove(props.row.name, auth);
    },
    onSuccess: (list: KeyList) => {
      queryClient.setQueryData(["settings-keys"], list);
      // Key status and the Test buttons in the sections above.
      void queryClient.invalidateQueries({ queryKey: ["settings"] });
      const verb = props.action === "remove" ? "removed" : replacing ? "replaced" : "saved";
      props.onDone(`Key ${props.row.name} ${verb}.`);
    },
  });
  const submit = (event: FormEvent) => {
    event.preventDefault();
    const input = { value, password, totp };
    // Cleared at once, whatever the answer: nothing typed stays in the page.
    setValue("");
    setPassword("");
    setTotp("");
    save.mutate(input);
  };
  const ready = password.length > 0 && (props.action === "remove" || value.trim().length > 0);
  return (
    <form
      onSubmit={submit}
      autoComplete="off"
      className="mt-2 flex flex-wrap items-end gap-3 border-t border-seam pt-2"
    >
      {props.action === "set" ? (
        <label htmlFor={`${id}-value`} className="flex min-w-64 flex-1 flex-col gap-1 text-xs">
          <span className="text-muted">
            {replacing ? "New key" : "Key"} for {props.row.name}
          </span>
          <TextInput
            id={`${id}-value`}
            type="password"
            autoComplete="off"
            spellCheck={false}
            autoCapitalize="off"
            autoCorrect="off"
            maxLength={4096}
            value={value}
            onChange={(e) => setValue(e.target.value)}
            className="font-mono"
            autoFocus
          />
        </label>
      ) : (
        <p className="min-w-64 flex-1 text-xs text-ink">
          Remove the {props.row.name} key? Runs started after this can no longer use it.
        </p>
      )}
      <label htmlFor={`${id}-password`} className="flex flex-col gap-1 text-xs">
        <span className="text-muted">Your password</span>
        <TextInput
          id={`${id}-password`}
          type="password"
          autoComplete="current-password"
          value={password}
          onChange={(e) => setPassword(e.target.value)}
          className="w-44"
          autoFocus={props.action === "remove"}
        />
      </label>
      <label htmlFor={`${id}-totp`} className="flex flex-col gap-1 text-xs">
        <span className="text-muted">Code (if enrolled)</span>
        <TextInput
          id={`${id}-totp`}
          inputMode="numeric"
          autoComplete="one-time-code"
          pattern="[0-9]{6,8}"
          maxLength={8}
          value={totp}
          onChange={(e) => setTotp(e.target.value.replace(/\D/g, ""))}
          className="w-24 font-mono"
        />
      </label>
      <span className="flex gap-1">
        <Button
          type="submit"
          size="sm"
          variant={props.action === "remove" ? "danger" : "primary"}
          disabled={!ready || save.isPending}
        >
          {save.isPending ? "Saving…" : props.action === "remove" ? "Remove key" : "Save key"}
        </Button>
        <Button type="button" size="sm" variant="quiet" onClick={props.onClose}>
          Cancel
        </Button>
      </span>
      {save.isError && (
        <p role="alert" className="basis-full text-xs text-danger">
          {save.error.message}
        </p>
      )}
    </form>
  );
}
