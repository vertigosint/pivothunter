import { useCallback, useEffect, useState } from "react";

// Hash routing keeps nginx config trivial (no SPA fallback needed): #/cases/<uuid>
const CASE_RE = /^#\/cases\/([0-9a-f-]{36})$/i;

function currentCaseId(): string | null {
  return CASE_RE.exec(window.location.hash)?.[1] ?? null;
}

export function useSelectedCase(): [string | null, (id: string | null) => void] {
  const [caseId, setCaseId] = useState<string | null>(currentCaseId);

  useEffect(() => {
    const onHash = () => setCaseId(currentCaseId());
    window.addEventListener("hashchange", onHash);
    return () => window.removeEventListener("hashchange", onHash);
  }, []);

  const select = useCallback((id: string | null) => {
    window.location.hash = id ? `/cases/${id}` : "/";
  }, []);

  return [caseId, select];
}
