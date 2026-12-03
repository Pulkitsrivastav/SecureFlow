import type { AnalysisMode } from "../api/client";

// Retained for type compatibility with legacy wizard source files; the packaged
// application no longer exposes those routes or permits cloud analysis.
export interface AnalysisModeValue {
  analysis_mode: AnalysisMode;
  analysis_provider?: string;
  analysis_model?: string;
  analysis_api_key?: string;
}

interface Props {
  value: AnalysisModeValue;
  onChange: (value: AnalysisModeValue) => void;
  compact?: boolean;
}

export function AnalysisModePicker({ compact }: Props) {
  return (
    <div className={compact ? "space-y-2" : "space-y-3"}>
      <h3 className="text-sm font-medium text-ink-primary">Offline security analysis</h3>
      <p className="text-sm text-ink-muted">
        SecureFlow evaluates scan results locally. No separate analysis-provider key is
        required, and target API credentials are used only to access the model you choose.
      </p>
    </div>
  );
}
