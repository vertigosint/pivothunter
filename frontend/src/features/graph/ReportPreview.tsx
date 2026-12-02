import { Check, Copy, Download, Eye, FileCode, X } from "lucide-react";
import { useState } from "react";
import type { ReportExport } from "../../api/client";
import { Button } from "../../components/ui/button";
import { Dialog } from "../../components/ui/dialog";
import { Markdown } from "../../components/ui/markdown";
import { cn } from "../../lib/utils";
import { download } from "./exportSvg";

type View = "preview" | "source";

const VIEW_KEY = "tia.report.view";

function savedView(): View {
  try {
    return localStorage.getItem(VIEW_KEY) === "source" ? "source" : "preview";
  } catch {
    return "preview";
  }
}

/**
 * Report preview: the rendered Markdown, read in the app before it is downloaded or copied.
 * Two views: a formatted preview (`Markdown`: React elements only, never HTML, no link or image
 * followed; the report carries LLM and third-party text, AGENTS.md) and the Markdown source as
 * plain text. Indicators are already defanged by the report templates.
 */
export function ReportPreview({ report, onClose }: { report: ReportExport; onClose: () => void }) {
  const [copied, setCopied] = useState(false);
  const [view, setView] = useState<View>(savedView);

  const choose = (next: View) => {
    setView(next);
    try {
      localStorage.setItem(VIEW_KEY, next);
    } catch {
      // Storage blocked: the choice lasts for this dialog only.
    }
  };

  return (
    <Dialog labelledBy="report-preview-title" onClose={onClose} className="max-w-6xl">
      <div className="flex flex-wrap items-center gap-2 border-b border-seam px-4 py-2">
        <h2 id="report-preview-title" className="min-w-0 truncate font-mono text-xs font-semibold">
          {report.filename}
        </h2>
        <div
          role="radiogroup"
          aria-label="Report view"
          className="flex rounded-[3px] border border-seam-strong p-0.5"
        >
          {(
            [
              ["preview", "Preview", Eye],
              ["source", "Markdown", FileCode],
            ] as const
          ).map(([value, label, Icon]) => (
            <button
              key={value}
              type="button"
              role="radio"
              aria-checked={view === value}
              onClick={() => choose(value)}
              className={cn(
                "inline-flex h-6 items-center gap-1.5 rounded-[2px] px-2 text-xs font-medium transition-colors",
                view === value ? "bg-trace-soft text-ink" : "text-muted hover:text-ink",
              )}
            >
              <Icon size={12} aria-hidden /> {label}
            </button>
          ))}
        </div>
        <span className="ml-auto flex items-center gap-1">
          <Button
            size="sm"
            variant="quiet"
            onClick={() => {
              void navigator.clipboard?.writeText(report.markdown).then(() => {
                setCopied(true);
                setTimeout(() => setCopied(false), 1500);
              });
            }}
          >
            {copied ? <Check size={13} aria-hidden /> : <Copy size={13} aria-hidden />}
            {copied ? "Copied" : "Copy Markdown"}
          </Button>
          <Button
            size="sm"
            variant="outline"
            onClick={() =>
              download(
                report.filename,
                new Blob([report.markdown], { type: "text/markdown;charset=utf-8" }),
              )
            }
          >
            <Download size={13} aria-hidden /> Download
          </Button>
          <Button
            autoFocus
            size="sm"
            variant="quiet"
            aria-label="Close the report preview"
            onClick={onClose}
          >
            <X size={13} aria-hidden />
          </Button>
        </span>
      </div>
      {view === "preview" ? (
        <div className="min-h-0 flex-1 overflow-auto px-6 py-5">
          <Markdown source={report.markdown} className="mx-auto max-w-4xl" />
        </div>
      ) : (
        <pre className="min-h-0 flex-1 overflow-auto px-4 py-3 font-mono text-xs leading-relaxed whitespace-pre-wrap">
          {report.markdown}
        </pre>
      )}
    </Dialog>
  );
}
