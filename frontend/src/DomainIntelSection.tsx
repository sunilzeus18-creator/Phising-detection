import { useState } from 'react';
import { Database, RefreshCw } from 'lucide-react';

export type DomainIntelEvidence = {
  origin: 'database' | 'heuristic' | string;
  reason: string;
};

export type HomographChar = {
  character: string;
  codepoint: string;
  name: string;
  script?: string;
  maps_to?: string;
  label?: string;
  position?: number;
  reason?: string;
};

export type DomainIntelligenceResult = {
  submitted_domain: string;
  normalized_domain: string;
  registrable_domain?: string;
  unicode_domain?: string;
  classification: string;
  prediction_source: 'database_match' | 'hybrid_database_and_heuristic' | 'heuristic_prediction' | string;
  database_matched: boolean;
  database_match_scope?: string | null;
  impersonated_brand?: string | null;
  original_legitimate_domain?: string | null;
  attack_technique?: string | null;
  dataset_source?: string;
  source_reference?: string | null;
  verification_status: string;
  risk_score: number;
  risk_level: 'Low' | 'Medium' | 'High' | 'Critical' | string;
  evidence: DomainIntelEvidence[];
  idn_analysis?: {
    unicode_domain?: string;
    nfkc_domain?: string;
    ascii_punycode_domain?: string;
    idna_valid?: boolean;
    has_punycode?: boolean;
    nfkc_changed?: boolean;
    scripts?: string[];
    mixed_scripts?: boolean;
    latin_cyrillic_lookalike?: boolean;
    latin_greek_lookalike?: boolean;
    confusable_characters?: HomographChar[];
    bidi_control_characters?: HomographChar[];
    zero_width_characters?: HomographChar[];
    confusable_skeleton?: string;
    is_homograph_suspicious?: boolean;
    reasons?: string[];
  };
};

type ImportRun = {
  id: number;
  source: string;
  status: string;
  total_rows: number;
  imported_count: number;
  updated_count: number;
  skipped_count: number;
  error_message?: string | null;
};

type ApiFetch = (path: string, init?: RequestInit) => Promise<Response>;

function formatLabel(value?: string | null): string {
  if (!value) return '—';
  return value.replace(/_/g, ' ').replace(/\b\w/g, (ch) => ch.toUpperCase());
}

function predictionBadgeText(predictionSource: string): string {
  if (predictionSource === 'database_match') return 'Database Match';
  if (predictionSource === 'hybrid_database_and_heuristic') return 'Database + Heuristic';
  return 'Heuristic Prediction';
}

export function DomainIntelligenceCard({ intel }: { intel: DomainIntelligenceResult }) {
  const confusables = intel.idn_analysis?.confusable_characters || [];
  return (
    <div className="panel intel-card">
      <div className="intel-card-head">
        <div>
          <div className="eyebrow">DOMAIN INTELLIGENCE</div>
          <h3><Database size={18} /> Threat &amp; Authenticity Classification</h3>
        </div>
        <div className="intel-badges">
          <span className={`intel-origin-badge ${intel.database_matched ? 'db' : 'heuristic'}`}>
            {predictionBadgeText(intel.prediction_source)}
          </span>
          <span className={`intel-risk-badge risk-${intel.risk_level.toLowerCase()}`}>
            {intel.risk_level} · {intel.risk_score}/100
          </span>
        </div>
      </div>

      <div className="intel-grid">
        <div className="intel-field">
          <span>Submitted domain</span>
          <strong className="mono">{intel.submitted_domain}</strong>
        </div>
        <div className="intel-field">
          <span>Normalized domain</span>
          <strong className="mono">
            {intel.normalized_domain}
            {intel.unicode_domain && intel.unicode_domain !== intel.normalized_domain
              ? ` (${intel.unicode_domain})`
              : ''}
          </strong>
        </div>
        <div className="intel-field">
          <span>Classification</span>
          <strong>{formatLabel(intel.classification)}</strong>
        </div>
        <div className="intel-field">
          <span>Impersonated brand</span>
          <strong>{intel.impersonated_brand || 'None detected'}</strong>
        </div>
        <div className="intel-field">
          <span>Original legitimate domain</span>
          <strong className="mono">{intel.original_legitimate_domain || '—'}</strong>
        </div>
        <div className="intel-field">
          <span>Attack technique</span>
          <strong>{formatLabel(intel.attack_technique)}</strong>
        </div>
        <div className="intel-field">
          <span>Dataset source</span>
          <strong>{intel.dataset_source || 'Local heuristic engine'}</strong>
        </div>
        <div className="intel-field">
          <span>Verification status</span>
          <strong>{formatLabel(intel.verification_status)}</strong>
        </div>
      </div>

      {intel.source_reference && (
        <p className="hint intel-source-ref">
          <b>Source reference:</b> <span className="mono">{intel.source_reference}</span>
        </p>
      )}

      <div className="intel-evidence">
        <h4>Evidence &amp; detection reasons</h4>
        {intel.evidence.map((item, idx) => (
          <div className="signal" key={`${item.origin}-${idx}`}>
            <span>
              <b className={`intel-pill ${item.origin === 'database' ? 'db' : 'heuristic'}`}>
                {item.origin === 'database' ? 'DATABASE' : 'HEURISTIC'}
              </b>{' '}
              {item.reason}
            </span>
          </div>
        ))}
      </div>

      {confusables.length > 0 && (
        <div className="intel-homograph-chars">
          <h4>Homograph character analysis</h4>
          <p className="hint">
            Confusable skeleton: <span className="mono">{intel.idn_analysis?.confusable_skeleton}</span>
            {intel.idn_analysis?.latin_cyrillic_lookalike ? ' · Latin/Cyrillic mix detected' : ''}
            {intel.idn_analysis?.latin_greek_lookalike ? ' · Latin/Greek mix detected' : ''}
          </p>
          {confusables.map((ch, idx) => (
            <div className="signal" key={`${ch.codepoint}-${idx}`}>
              <span>{ch.reason || `${ch.name} (${ch.codepoint})`}</span>
              <b className="mono">{ch.character} ({ch.codepoint}) → {ch.maps_to || '?'}</b>
            </div>
          ))}
        </div>
      )}
    </div>
  );
}

export function AdminDomainRefreshPanel({ apiFetch }: { apiFetch: ApiFetch }) {
  const [selectedSources, setSelectedSources] = useState<string[]>([
    'tranco',
    'typosquatting',
    'phishtank',
    'openphish',
  ]);
  const [downloadFresh, setDownloadFresh] = useState(false);
  const [busy, setBusy] = useState(false);
  const [message, setMessage] = useState('');
  const [error, setError] = useState('');
  const [lastRuns, setLastRuns] = useState<ImportRun[]>([]);

  function toggleSource(src: string) {
    setSelectedSources((prev) =>
      prev.includes(src) ? prev.filter((item) => item !== src) : [...prev, src],
    );
  }

  async function runRefresh() {
    if (!selectedSources.length) {
      setError('Select at least one dataset source.');
      return;
    }
    setBusy(true);
    setError('');
    setMessage('');
    try {
      const response = await apiFetch('/api/v1/admin/domain-intel/refresh', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ sources: selectedSources, download: downloadFresh }),
      });
      const data = await response.json();
      if (!response.ok) {
        throw new Error(data.detail || 'Dataset refresh failed.');
      }
      setLastRuns(data.runs || []);
      setMessage(
        `Refresh completed: ${data.total_imported ?? 0} imported, ${data.total_updated ?? 0} updated, ${data.total_skipped ?? 0} skipped/deduplicated.`,
      );
    } catch (exc) {
      setError(exc instanceof Error ? exc.message : 'Dataset refresh failed.');
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="panel intel-refresh-panel">
      <div className="sectionhead">
        <div>
          <div className="eyebrow">ADMIN DATASET PIPELINE</div>
          <h3><RefreshCw size={18} /> Refresh domain intelligence datasets</h3>
        </div>
      </div>
      <p className="hint">
        Downloads and imports published dataset files only (Tranco, cybers3clab Typosquatting, PhishTank, OpenPhish). Malicious URLs are never visited.
      </p>
      <div className="intel-source-checks">
        {(['tranco', 'typosquatting', 'phishtank', 'openphish'] as const).map((src) => (
          <label className="intel-checkbox" key={src}>
            <input
              type="checkbox"
              checked={selectedSources.includes(src)}
              onChange={() => toggleSource(src)}
            />
            <span>{formatLabel(src)}</span>
          </label>
        ))}
        <label className="intel-checkbox">
          <input
            type="checkbox"
            checked={downloadFresh}
            onChange={(event) => setDownloadFresh(event.target.checked)}
          />
          <span>Download fresh upstream files first</span>
        </label>
      </div>
      <div className="lab-actions">
        <button type="button" disabled={busy} onClick={() => void runRefresh()}>
          <RefreshCw size={15} /> {busy ? 'Refreshing datasets…' : 'Refresh datasets'}
        </button>
      </div>
      {error && <div className="error" role="alert">{error}</div>}
      {message && <div className="success" role="status">{message}</div>}
      {lastRuns.length > 0 && (
        <div className="intel-run-summary">
          {lastRuns.map((run) => (
            <div className="signal" key={`${run.source}-${run.id}`}>
              <span>
                <b>{run.source}</b> · {run.status}
                {run.error_message ? ` (${run.error_message})` : ''}
              </span>
              <b>+{run.imported_count} new / {run.updated_count} updated / {run.skipped_count} skipped</b>
            </div>
          ))}
        </div>
      )}
    </div>
  );
}
