import { useEffect, useRef } from "react";
import { type GraphEntity, type TransformInfo } from "../../api/client";
import { TypeCode } from "../../components/ui/badges";
import { abbreviate } from "../../lib/entities";
import { cssVar } from "../../lib/utils";
import { TransformList } from "./TransformList";

export function ContextMenu(props: {
  caseId: string;
  entity: GraphEntity;
  x: number;
  y: number;
  pending: boolean;
  onRun: (t: TransformInfo) => void;
  onClose: () => void;
}) {
  const ref = useRef<HTMLDivElement>(null);
  const { onClose } = props;

  useEffect(() => {
    const onKey = (e: KeyboardEvent) => e.key === "Escape" && onClose();
    const onDown = (e: MouseEvent) => {
      if (ref.current && !ref.current.contains(e.target as Node)) onClose();
    };
    window.addEventListener("keydown", onKey);
    window.addEventListener("mousedown", onDown);
    ref.current?.querySelector<HTMLButtonElement>("button:not(:disabled)")?.focus();
    return () => {
      window.removeEventListener("keydown", onKey);
      window.removeEventListener("mousedown", onDown);
    };
  }, [onClose]);

  // Keep the menu inside the viewport.
  const left = Math.min(props.x, window.innerWidth - 336);
  const top = Math.min(props.y, window.innerHeight - 320);

  return (
    <div
      ref={ref}
      className="fixed z-50 w-80 rounded-[3px] border border-seam-strong bg-raised left-(--x) top-(--y)"
      style={{
        ...cssVar("--x", `${Math.max(8, left)}px`),
        ...cssVar("--y", `${Math.max(8, top)}px`),
      }}
      role="menu"
      aria-label="Pivot menu"
    >
      <div className="flex items-center gap-2 border-b border-seam px-3 py-2">
        <TypeCode type={props.entity.type} />
        <span className="min-w-0 truncate font-mono text-xs" title={props.entity.value}>
          {abbreviate(props.entity.value, 40)}
        </span>
      </div>
      <p className="px-3 pt-2 text-[0.6875rem] font-semibold tracking-[0.08em] text-muted uppercase">
        Pivot from here
      </p>
      <div className="max-h-72 overflow-y-auto">
        <TransformList
          caseId={props.caseId}
          entityId={props.entity.id}
          pending={props.pending}
          onRun={props.onRun}
        />
      </div>
    </div>
  );
}
