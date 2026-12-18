import { useMemo } from "react";
import dashboardHtml from "./assets/dashboard.html?raw";
import layerJson from "./assets/navigator_layer.json";
import logoUrl from "./assets/logo.png";
import metrics from "./assets/metrics.json";
import datasetEval from "./assets/dataset_eval.json";

function download(name: string, data: unknown) {
  const blob = new Blob([JSON.stringify(data, null, 2)], { type: "application/json" });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = name;
  a.click();
  setTimeout(() => URL.revokeObjectURL(url), 2000);
}

function openStandalone(html: string) {
  const url = URL.createObjectURL(new Blob([html], { type: "text/html" }));
  window.open(url, "_blank", "noopener");
}

export default function App() {
  const s = metrics.summary;
  const real = datasetEval.summary;
  const chips = useMemo(
    () => [
      { label: "rules", value: String(s.rules) },
      { label: "ATT&CK techniques", value: String(s.techniques) },
      { label: "mean F1", value: s.mean_f1.toFixed(2) },
      { label: "corpus FPs", value: String(s.corpus_fp) },
      { label: "public-data hits", value: `${real.confirmed}/${real.expectations}` },
    ],
    [s, real],
  );

  const btn =
    "rounded-md border border-slate-600/60 bg-slate-800/70 px-3 py-1.5 text-xs font-medium text-slate-100 transition hover:border-indigo-400 hover:bg-slate-700";

  return (
    <div className="flex h-screen flex-col bg-[#0b0e14] text-slate-100">
      <div className="flex flex-wrap items-center justify-between gap-3 border-b border-slate-700/60 bg-[#0f1424] px-5 py-2.5">
        <div className="flex items-center gap-3">
          <img
            src={logoUrl}
            alt="DetectForge logo"
            className="h-9 w-9 shrink-0 rounded-lg border border-slate-700/70 bg-[#050816] object-cover"
          />
          <div className="leading-tight">
            <div className="text-sm font-semibold">
              DetectForge <span className="font-normal text-slate-400">· detection-as-code report</span>
            </div>
            <div className="text-[11px] text-slate-400">
              commit {metrics.git.short} · Sigma → SPL / EQL / DuckDB · lab &amp; defensive use only
            </div>
          </div>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          {chips.map((c) => (
            <span
              key={c.label}
              className="rounded-full border border-slate-700 bg-slate-900/80 px-2.5 py-0.5 text-[11px] text-slate-300"
            >
              <b className="text-slate-100">{c.value}</b> {c.label}
            </span>
          ))}
        </div>
        <div className="flex items-center gap-2">
          <button className={btn} onClick={() => download("detectforge_navigator_layer.json", layerJson)}>
            Navigator layer ⬇
          </button>
          <button className={btn} onClick={() => download("detectforge_metrics.json", metrics)}>
            metrics.json ⬇
          </button>
          <button className={btn} onClick={() => openStandalone(dashboardHtml)}>
            Open standalone ↗
          </button>
        </div>
      </div>
      <iframe
        title="DetectForge dashboard"
        className="w-full flex-1 border-0"
        sandbox="allow-scripts"
        srcDoc={dashboardHtml}
      />
    </div>
  );
}
