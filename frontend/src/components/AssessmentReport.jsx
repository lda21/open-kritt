// Presentational pieces of the read-only security-assessment pages. Everything
// the API returns is rendered as plain React text: finding text is untrusted.
import { useState } from 'react';
import { Link } from 'react-router-dom';
import { SectionLabel, StatusBadge } from './ui.jsx';
import Pagination from './Pagination.jsx';
import { usePagination } from '../lib/usePagination.js';
import { sevColor } from '../lib/format.js';
import {
  IMPACT_LEVELS,
  NOT_TESTED_LABELS,
  REQUIREMENT_STATUSES,
  chapterOptions,
  completenessMeta,
  conflictLabel,
  countBy,
  coverageNeedsWarning,
  displayText,
  evidencePath,
  exploitabilityText,
  levelWithBasis,
  modelVerdictDiffers,
  technicalSeverityText,
  verdictSections,
  verificationMethodText,
  filterFindings,
  filterRequirements,
  formatDateTime,
  formatDuration,
  humanize,
  jobProgress,
  requirementStatusMeta,
  stageLabel,
  surfaceCategoryRows,
  unitStatusMeta,
  verdictMeta,
} from '../lib/assessments.js';

const TABLE_PAGE_SIZE = 25;

const cardStyle = {
  border: '1px solid var(--border)',
  borderRadius: 12,
  background: 'var(--surface)',
  boxShadow: 'var(--shadow)',
  padding: '16px 18px',
};
const thStyle = {
  textAlign: 'left',
  fontWeight: 500,
  fontSize: 11.5,
  color: 'var(--text-3)',
  padding: '8px 10px',
  borderBottom: '1px solid var(--border)',
  whiteSpace: 'nowrap',
};
const tdStyle = { padding: '9px 10px', borderBottom: '1px solid var(--border-2)', verticalAlign: 'top', fontSize: 13 };
const inputStyle = {
  height: 32,
  padding: '0 10px',
  border: '1px solid var(--border)',
  borderRadius: 7,
  background: 'var(--surface)',
  color: 'var(--text)',
  fontFamily: 'inherit',
  fontSize: 12.5,
};

export function Pill({ meta, children }) {
  return (
    <span
      style={{
        display: 'inline-block',
        fontSize: 11.5,
        padding: '3px 9px',
        borderRadius: 20,
        whiteSpace: 'nowrap',
        color: meta.color,
        background: meta.bg,
      }}
    >
      {children ?? meta.label}
    </span>
  );
}

function Card({ title, children, style }) {
  return (
    <section style={{ ...cardStyle, overflowX: 'auto', ...style }}>
      {title && <SectionLabel style={{ marginBottom: 10 }}>{title}</SectionLabel>}
      {children}
    </section>
  );
}

function Tile({ label, value, color }) {
  return (
    <div style={{ ...cardStyle, padding: '12px 14px', minWidth: 120, flex: '1 1 120px' }}>
      <div style={{ fontSize: 24, fontWeight: 600, color: color || 'var(--text)' }}>{value}</div>
      <div style={{ fontSize: 12, color: 'var(--text-2)', marginTop: 2 }}>{label}</div>
    </div>
  );
}

function KeyValue({ rows }) {
  return (
    <dl style={{ margin: 0, display: 'grid', gridTemplateColumns: 'max-content 1fr', gap: '6px 16px', fontSize: 13 }}>
      {rows
        .filter(([, value]) => value !== null && value !== undefined && value !== '')
        .map(([label, value]) => (
          <div key={label} style={{ display: 'contents' }}>
            <dt style={{ color: 'var(--text-3)' }}>{label}</dt>
            <dd style={{ margin: 0, wordBreak: 'break-word' }}>{value}</dd>
          </div>
        ))}
    </dl>
  );
}

function Field({ label, children }) {
  if (children === null || children === undefined || children === '') return null;
  return (
    <div style={{ marginTop: 10 }}>
      <SectionLabel style={{ marginBottom: 3 }}>{label}</SectionLabel>
      <div style={{ fontSize: 13, lineHeight: 1.55, whiteSpace: 'pre-wrap', wordBreak: 'break-word' }}>{children}</div>
    </div>
  );
}

function Filters({ children }) {
  return <div style={{ display: 'flex', flexWrap: 'wrap', gap: 8, marginBottom: 12 }}>{children}</div>;
}

function Select({ label, value, onChange, options }) {
  return (
    <select aria-label={label} value={value} onChange={(event) => onChange(event.target.value)} style={inputStyle}>
      <option value="">{label}: all</option>
      {options.map(([optionValue, optionLabel]) => (
        <option key={optionValue} value={optionValue}>
          {optionLabel}
        </option>
      ))}
    </select>
  );
}

function SearchBox({ label, value, onChange }) {
  return (
    <input
      type="search"
      aria-label={label}
      placeholder={label}
      value={value}
      onChange={(event) => onChange(event.target.value)}
      style={{ ...inputStyle, minWidth: 220 }}
    />
  );
}

function ExpandToggle({ open, onClick, label }) {
  return (
    <button
      type="button"
      aria-expanded={open}
      aria-label={`${open ? 'Collapse' : 'Expand'} ${label}`}
      onClick={onClick}
      style={{
        border: 'none',
        background: 'none',
        color: 'var(--text-2)',
        cursor: 'pointer',
        font: 'inherit',
        padding: 0,
      }}
    >
      {open ? '▾' : '▸'}
    </button>
  );
}

function useExpanded(initial = []) {
  const [expanded, setExpanded] = useState(() => new Set(initial));
  const toggle = (id) =>
    setExpanded((current) => {
      const next = new Set(current);
      if (next.has(id)) next.delete(id);
      else next.add(id);
      return next;
    });
  return [expanded, toggle];
}

function TextList({ items }) {
  return (
    <ul style={{ margin: '4px 0 0', paddingLeft: 18 }}>
      {items.map((item, index) => (
        <li key={index}>{displayText(item)}</li>
      ))}
    </ul>
  );
}

// ---------------------------------------------------------------------------
// Summary
// ---------------------------------------------------------------------------

export function AssuranceCard({ assurance }) {
  if (!assurance) return null;
  const established = assurance.established === true;
  const color = established ? (assurance.meets_level ? 'var(--ok)' : 'var(--pend)') : 'var(--fail)';
  const bg = established ? (assurance.meets_level ? 'var(--ok-bg)' : 'var(--pend-bg)') : 'var(--fail-bg)';
  return (
    <section
      aria-label="Assurance statement"
      style={{ border: `1px solid ${color}`, background: bg, borderRadius: 12, padding: '18px 20px' }}
    >
      <div className="mono" style={{ fontSize: 11, letterSpacing: '0.07em', color }}>
        {established ? 'ASSURANCE ESTABLISHED' : 'ASSURANCE NOT ESTABLISHED'}
      </div>
      <div style={{ fontSize: 17, fontWeight: 600, marginTop: 6, lineHeight: 1.45, overflowWrap: 'anywhere' }}>
        {assurance.statement}
      </div>
      {assurance.outcome && (
        <div style={{ fontSize: 14, marginTop: 10, lineHeight: 1.5 }}>
          <strong>Outcome: </strong>
          {assurance.outcome}
        </div>
      )}
      {(assurance.reasons || []).length > 0 && (
        <div style={{ fontSize: 13, marginTop: 10 }}>
          <strong>Why not established</strong>
          <TextList items={assurance.reasons} />
        </div>
      )}
    </section>
  );
}

export function RequirementTiles({ counts }) {
  const total = counts?.total ?? 0;
  return (
    <div style={{ display: 'flex', flexWrap: 'wrap', gap: 10 }}>
      <Tile label="Requirements" value={total} />
      {REQUIREMENT_STATUSES.map((status) => (
        <Tile
          key={status}
          label={requirementStatusMeta(status).label}
          value={counts?.[status] ?? 0}
          color={requirementStatusMeta(status).color}
        />
      ))}
    </div>
  );
}

export function VerdictCounts({ byVerdict }) {
  const entries = Object.entries(byVerdict || {});
  if (!entries.length) return <div style={{ fontSize: 13, color: 'var(--text-2)' }}>No findings.</div>;
  return (
    <div style={{ display: 'flex', flexWrap: 'wrap', gap: 8 }}>
      {entries.map(([verdict, count]) => (
        <Pill key={verdict} meta={verdictMeta(verdict)}>
          {verdictMeta(verdict).label}: {count}
        </Pill>
      ))}
    </div>
  );
}

export function ChapterTable({ chapters }) {
  if (!chapters?.length) return <div style={{ fontSize: 13, color: 'var(--text-2)' }}>No chapters.</div>;
  return (
    <div style={{ overflowX: 'auto' }}>
      <table style={{ width: '100%', borderCollapse: 'collapse' }}>
        <thead>
          <tr>
            <th style={thStyle}>Chapter</th>
            <th style={thStyle}>Total</th>
            {REQUIREMENT_STATUSES.map((status) => (
              <th key={status} style={thStyle}>
                {requirementStatusMeta(status).label}
              </th>
            ))}
          </tr>
        </thead>
        <tbody>
          {chapters.map((chapter) => (
            <tr key={chapter.chapter_id}>
              <td style={tdStyle}>
                <span className="mono" style={{ color: 'var(--text-3)' }}>
                  {chapter.chapter_id}
                </span>{' '}
                {chapter.chapter_name}
              </td>
              <td style={tdStyle}>{chapter.total ?? 0}</td>
              {REQUIREMENT_STATUSES.map((status) => (
                <td key={status} style={{ ...tdStyle, color: chapter[status] ? undefined : 'var(--text-3)' }}>
                  {chapter[status] ?? 0}
                </td>
              ))}
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

export function MemberScans({ scans }) {
  if (!scans?.length) return <div style={{ fontSize: 13, color: 'var(--text-2)' }}>No member scans.</div>;
  return (
    <table style={{ width: '100%', borderCollapse: 'collapse' }}>
      <thead>
        <tr>
          <th style={thStyle}>Scan</th>
          <th style={thStyle}>Status</th>
          <th style={thStyle}>Workflows</th>
          <th style={thStyle}>Findings</th>
        </tr>
      </thead>
      <tbody>
        {scans.map((scan) => (
          <tr key={scan.id}>
            <td style={tdStyle}>
              <Link to={`/scans/${encodeURIComponent(scan.id)}`} style={{ color: 'var(--accent)' }}>
                Scan #{scan.id}
              </Link>
            </td>
            <td style={tdStyle}>{scan.status ? <StatusBadge status={scan.status} size="sm" /> : '—'}</td>
            <td style={tdStyle}>{(scan.workflow_names || []).join(', ') || '—'}</td>
            <td style={tdStyle}>{scan.finding_count ?? 0}</td>
          </tr>
        ))}
      </tbody>
    </table>
  );
}

export function ToolRuns({ runs }) {
  if (!runs?.length) return <div style={{ fontSize: 13, color: 'var(--text-2)' }}>No imported tool results.</div>;
  return (
    <table style={{ width: '100%', borderCollapse: 'collapse' }}>
      <thead>
        <tr>
          <th style={thStyle}>Tool</th>
          <th style={thStyle}>Category</th>
          <th style={thStyle}>Status</th>
          <th style={thStyle}>Findings</th>
        </tr>
      </thead>
      <tbody>
        {runs.map((run) => (
          <tr key={run.id}>
            <td style={tdStyle}>
              {[run.tool_name, run.tool_version].filter(Boolean).join(' ') || 'tool'}
              {run.target_description && (
                <div style={{ color: 'var(--text-3)', fontSize: 12 }}>{run.target_description}</div>
              )}
              {run.error && <div style={{ color: 'var(--fail)', fontSize: 12 }}>{run.error}</div>}
            </td>
            <td style={tdStyle}>{humanize(run.category)}</td>
            <td style={tdStyle}>{humanize(run.status)}</td>
            <td style={tdStyle}>{run.finding_count ?? 0}</td>
          </tr>
        ))}
      </tbody>
    </table>
  );
}

// ---------------------------------------------------------------------------
// Analysis completeness
// ---------------------------------------------------------------------------

const MISSING_COMPLETENESS =
  'This report does not record whether the member scans analysed every unit, so analysis coverage could not be ' +
  'established.';

export function CompletenessBanner({ completeness }) {
  if (!coverageNeedsWarning(completeness)) return null;
  const meta = completenessMeta(completeness?.status);
  return (
    <section
      role="alert"
      aria-label="Analysis completeness warning"
      style={{ border: `1px solid ${meta.color}`, background: meta.bg, borderRadius: 12, padding: '14px 18px' }}
    >
      <div className="mono" style={{ fontSize: 11, letterSpacing: '0.07em', color: meta.color }}>
        {completeness?.status === 'incomplete' ? 'ANALYSIS COVERAGE INCOMPLETE' : 'ANALYSIS COVERAGE UNKNOWN'}
      </div>
      <div style={{ fontSize: 14, marginTop: 6, lineHeight: 1.5 }}>
        {displayText(completeness?.statement) || MISSING_COMPLETENESS}
      </div>
    </section>
  );
}

export function RequirementCaveat({ completeness }) {
  if (!coverageNeedsWarning(completeness)) return null;
  const text =
    completeness?.requirement_caveat ||
    'Analysis coverage could not be established; pass and not applicable decisions may depend on scopes that ' +
      'were not analysed.';
  return (
    <div
      role="note"
      aria-label="Requirement caveat"
      style={{ fontSize: 12.5, color: 'var(--fail)', borderLeft: '3px solid var(--fail)', paddingLeft: 10 }}
    >
      <strong>Caveat: </strong>
      {displayText(text)}
    </div>
  );
}

export function AnalysisCompleteness({ completeness }) {
  const units = completeness?.units || [];
  const pages = usePagination(units, { pageSize: TABLE_PAGE_SIZE });
  if (!completeness) return <div style={{ fontSize: 13, color: 'var(--text-2)' }}>{MISSING_COMPLETENESS}</div>;
  return (
    <div>
      <div style={{ fontSize: 13, marginBottom: 10, lineHeight: 1.5 }}>{displayText(completeness.statement)}</div>
      <div style={{ overflowX: 'auto' }}>
        <table style={{ width: '100%', borderCollapse: 'collapse' }}>
          <thead>
            <tr>
              <th style={thStyle}>Scan</th>
              <th style={thStyle}>Workflow</th>
              <th style={thStyle}>Coverage</th>
              <th style={thStyle}>Failed</th>
              <th style={thStyle}>Refused</th>
              <th style={thStyle}>Not started</th>
              <th style={thStyle}>Notes</th>
            </tr>
          </thead>
          <tbody>
            {(completeness.scans || []).map((scan) => (
              <tr key={scan.scan_id}>
                <td style={tdStyle}>
                  <Link to={`/scans/${encodeURIComponent(scan.scan_id)}`} style={{ color: 'var(--accent)' }}>
                    Scan #{scan.scan_id}
                  </Link>
                </td>
                <td style={tdStyle}>{displayText(scan.workflow) || '—'}</td>
                <td style={tdStyle}>
                  <Pill meta={completenessMeta(scan.status)} />
                </td>
                <td style={tdStyle}>{scan.unit_counts?.failed ?? 0}</td>
                <td style={tdStyle}>{scan.unit_counts?.refused ?? 0}</td>
                <td style={tdStyle}>{scan.unit_counts?.not_started ?? 0}</td>
                <td style={{ ...tdStyle, color: 'var(--text-2)' }}>
                  {(scan.signals || []).map(displayText).join('; ') || '—'}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
      {units.length > 0 && (
        <div style={{ marginTop: 16 }}>
          <SectionLabel style={{ marginBottom: 6 }}>
            UNITS NOT ANALYSED ({completeness.unit_count ?? units.length})
          </SectionLabel>
          <div style={{ overflowX: 'auto' }}>
            <table style={{ width: '100%', borderCollapse: 'collapse' }}>
              <thead>
                <tr>
                  <th style={thStyle}>Scan</th>
                  <th style={thStyle}>Workflow</th>
                  <th style={thStyle}>Scope</th>
                  <th style={thStyle}>Status</th>
                  <th style={thStyle}>Attempts</th>
                  <th style={thStyle}>Reason</th>
                </tr>
              </thead>
              <tbody>
                {pages.pageItems.map((unit, index) => (
                  <tr key={`${unit.scan_id}-${unit.unit_id}-${index}`}>
                    <td style={tdStyle}>#{unit.scan_id}</td>
                    <td style={tdStyle}>{displayText(unit.workflow) || '—'}</td>
                    <td style={{ ...tdStyle, wordBreak: 'break-word' }}>{displayText(unit.scope)}</td>
                    <td style={tdStyle}>
                      <Pill meta={unitStatusMeta(unit.status)} />
                    </td>
                    <td style={tdStyle}>{unit.attempts ?? 0}</td>
                    <td style={{ ...tdStyle, wordBreak: 'break-word' }}>{displayText(unit.reason)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
          <Pagination {...pages} itemLabel="units" />
          {completeness.units_truncated && (
            <div style={{ fontSize: 12, color: 'var(--text-3)', marginTop: 6 }}>
              The list is truncated; see the member scans for every unit.
            </div>
          )}
        </div>
      )}
    </div>
  );
}

export function SummaryTab({ report, assessment }) {
  const standard = report.standard || {};
  const target = report.target || {};
  const selection = report.model_selection || {};
  const counts = report.requirement_counts || {};
  const notTested = Object.entries(counts.not_tested_by_reason || {}).filter(([, count]) => count > 0);
  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 16 }}>
      <AssuranceCard assurance={report.assurance} />
      <CompletenessBanner completeness={report.analysis_completeness} />
      {(report.limitations || []).length > 0 && (
        <Card title="LIMITATIONS">
          <TextList items={report.limitations} />
        </Card>
      )}
      <RequirementCaveat completeness={report.analysis_completeness} />
      <RequirementTiles counts={counts} />
      {notTested.length > 0 && (
        <div style={{ fontSize: 12.5, color: 'var(--text-2)' }}>
          Not tested:{' '}
          {notTested
            .map(([reason, count]) => `${count} ${(NOT_TESTED_LABELS[reason] || humanize(reason)).toLowerCase()}`)
            .join(', ')}
          {counts.mapping_conflicts > 0 && ` · ${counts.mapping_conflicts} with mapping conflicts`}
        </div>
      )}
      <Card title="FINDINGS BY VERDICT">
        <div style={{ fontSize: 13, color: 'var(--text-2)', marginBottom: 10 }}>
          {report.findings?.canonical_count ?? 0} canonical findings from {report.findings?.total_count ?? 0} reported
        </div>
        <VerdictCounts byVerdict={report.findings?.by_verdict} />
      </Card>
      <Card title="REQUIREMENTS BY CHAPTER">
        <ChapterTable chapters={report.chapters} />
      </Card>
      <Card title="ANALYSIS COMPLETENESS">
        <AnalysisCompleteness completeness={report.analysis_completeness} />
      </Card>
      <Card title="MEMBER SCANS">
        <MemberScans scans={report.member_scans} />
      </Card>
      <Card title="TOOL RUNS">
        <ToolRuns runs={report.tool_runs} />
      </Card>
      <Card title="TARGET AND CONFIGURATION">
        <KeyValue
          rows={[
            ['Repository', target.repo_full],
            ['Revision', target.revision],
            ['Standard', [standard.name, standard.version].filter(Boolean).join(' ')],
            ['ASVS level', standard.level],
            ['Model provider', selection.model_provider],
            ['Model', selection.model],
            ['Harness', selection.harness],
            ['Thinking effort', selection.thinking_effort],
            ['Generated', formatDateTime(report.generated_at)],
            ['Started', formatDateTime(assessment?.startedAt || report.assessment?.started_at)],
            ['Completed', formatDateTime(assessment?.completedAt)],
          ]}
        />
      </Card>
    </div>
  );
}

// ---------------------------------------------------------------------------
// Findings
// ---------------------------------------------------------------------------

function SeverityDimensions({ severity }) {
  if (!severity || typeof severity !== 'object') return null;
  const technical = severity.technical || {};
  const cvss = technical.cvss && typeof technical.cvss === 'object' ? technical.cvss : null;
  const change = technical.level_change && typeof technical.level_change === 'object' ? technical.level_change : null;
  return (
    <Field label="SEVERITY DIMENSIONS">
      <KeyValue
        rows={[
          ['Technical severity', technicalSeverityText(technical)],
          ['CVSS vector', cvss?.vector ? <span className="mono">{displayText(cvss.vector)}</span> : null],
          [
            'Level change',
            change
              ? `${change.accepted ? 'Accepted' : 'Rejected'}: ${[humanize(change.category), displayText(change.reason)]
                  .filter(Boolean)
                  .join(' — ')}`
              : null,
          ],
          ['Exploitability', exploitabilityText(severity.exploitability)],
          ['Confidence', levelWithBasis(severity.confidence)],
          ['Business risk', levelWithBasis(severity.business_risk)],
          ['Review', (severity.review || []).length ? (severity.review || []).map(humanize).join(', ') : null],
        ]}
      />
    </Field>
  );
}

function DedupeDetails({ dedupe }) {
  if (!dedupe || typeof dedupe !== 'object') return null;
  const locations = dedupe.affected_locations || [];
  const related = dedupe.related || [];
  const gap =
    dedupe.control_gap_group && typeof dedupe.control_gap_group === 'object' ? dedupe.control_gap_group : null;
  return (
    <>
      {dedupe.review && (
        <div style={{ marginTop: 10 }}>
          <Pill meta={{ color: 'var(--pend)', bg: 'var(--pend-bg)' }}>De-duplication needs review</Pill>
          {(dedupe.split_reasons || []).length > 0 && (
            <span style={{ fontSize: 12.5, color: 'var(--text-2)', marginLeft: 8 }}>
              {(dedupe.split_reasons || []).map(displayText).join('; ')}
            </span>
          )}
        </div>
      )}
      {locations.length > 0 && (
        <Field label={`AFFECTED LOCATIONS (${locations.length})`}>
          <ul style={{ margin: 0, paddingLeft: 18 }}>
            {locations.map((entry, index) => (
              <li key={index}>
                <span className="mono">{displayText(entry?.location) || '—'}</span>
                <span style={{ color: 'var(--text-3)' }}>
                  {' '}
                  —{' '}
                  {[entry?.finding_id !== undefined ? `#${entry.finding_id}` : '', displayText(entry?.source)]
                    .filter(Boolean)
                    .join(' · ')}
                </span>
              </li>
            ))}
          </ul>
        </Field>
      )}
      {gap && (
        <Field label="CONTROL-GAP GROUP">
          {[displayText(gap.control) || 'Missing control', (gap.finding_ids || []).map((id) => `#${id}`).join(', ')]
            .filter(Boolean)
            .join(' — ')}
        </Field>
      )}
      {related.length > 0 && (
        <Field label={`RELATED FINDINGS (${related.length})`}>
          <ul style={{ margin: 0, paddingLeft: 18 }}>
            {related.map((link, index) => (
              <li key={index}>
                #{displayText(link?.finding_id)} {humanize(link?.relation)}
                {link?.reason && <span style={{ color: 'var(--text-3)' }}> — {displayText(link.reason)}</span>}
              </li>
            ))}
          </ul>
        </Field>
      )}
    </>
  );
}

function FindingDetails({ finding }) {
  const provenance = finding.provenance || {};
  const merged = finding.merged_findings || [];
  const modelVerdict = modelVerdictDiffers(finding);
  return (
    <div>
      <Field label="SUMMARY">{displayText(finding.summary)}</Field>
      <Field label="VALIDATION">
        {[
          finding.nature ? `Nature: ${humanize(finding.nature)}` : '',
          finding.verdict_reason ? `Reason: ${humanize(finding.verdict_reason)}` : '',
        ]
          .filter(Boolean)
          .join(' · ')}
      </Field>
      {modelVerdict && (
        <Field label="ENGINE CORRECTION">
          {`The validator answered ${verdictMeta(modelVerdict.verdict).label.toLowerCase()}${
            modelVerdict.reason ? ` (${humanize(modelVerdict.reason).toLowerCase()})` : ''
          }; the engine recorded ${verdictMeta(finding.verdict).label.toLowerCase()}${
            finding.verdict_reason ? ` (${humanize(finding.verdict_reason).toLowerCase()})` : ''
          }${finding.downgrade_reason ? `: ${displayText(finding.downgrade_reason)}` : '.'}`}
        </Field>
      )}
      <Field label="QUESTION FOR A REVIEWER">{displayText(finding.intent_question)}</Field>
      <Field label="NOT VALIDATED BECAUSE">{displayText(finding.not_validated_reason)}</Field>
      <Field label="VERDICT REASONING">{displayText(finding.verdict_reasoning)}</Field>
      <SeverityDimensions severity={finding.severity} />
      <Field label="SEVERITY REASONING">{displayText(finding.severity_reasoning)}</Field>
      <Field label="RECOMMENDATION">{displayText(finding.recommendation)}</Field>
      <Field label="LOCATION">
        <span className="mono">{displayText(finding.location)}</span>
      </Field>
      <Field label="CWE">{displayText(finding.cwe)}</Field>
      <Field label="ASVS REQUIREMENTS">
        {(finding.asvs_requirements || []).length ? (finding.asvs_requirements || []).join(', ') : ''}
      </Field>
      <Field label="REPORTED BY">
        {[
          (provenance.workflows || []).length ? `Workflows: ${provenance.workflows.join(', ')}` : '',
          (provenance.tools || []).length ? `Tools: ${provenance.tools.join(', ')}` : '',
          (provenance.scan_ids || []).length ? `Scans: ${provenance.scan_ids.map((id) => `#${id}`).join(', ')}` : '',
        ]
          .filter(Boolean)
          .join(' · ')}
      </Field>
      <DedupeDetails dedupe={finding.dedupe} />
      {merged.length > 0 && (
        <Field label={`MERGED FINDINGS (${merged.length})`}>
          <ul style={{ margin: 0, paddingLeft: 18 }}>
            {merged.map((member) => (
              <li key={member.id}>
                #{member.id} {displayText(member.title)}
                <span style={{ color: 'var(--text-3)' }}>
                  {' '}
                  — {[member.source, member.cwe, member.location].filter(Boolean).map(displayText).join(' · ')}
                </span>
              </li>
            ))}
          </ul>
        </Field>
      )}
    </div>
  );
}

/** Findings that are not confirmed, each with the reason, grouped like the Markdown report. */
export function VerdictSections({ items }) {
  const groups = verdictSections(items);
  if (!groups.length) return null;
  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 6, marginBottom: 14 }}>
      {groups.map((group) => (
        <details key={group.key} style={{ fontSize: 13 }}>
          <summary style={{ cursor: 'pointer', color: 'var(--text-2)' }}>
            {group.title} ({group.items.length})
          </summary>
          {group.note && <div style={{ fontSize: 12.5, color: 'var(--text-3)', margin: '4px 0' }}>{group.note}</div>}
          <ul style={{ margin: '4px 0 0', paddingLeft: 18 }}>
            {group.items.map((item) => (
              <li key={item.id}>
                #{item.id} {displayText(item.title)}
                {group.detail(item) && <span style={{ color: 'var(--text-3)' }}> — {group.detail(item)}</span>}
              </li>
            ))}
          </ul>
        </details>
      ))}
    </div>
  );
}

export function FindingsTab({ findings, initialExpanded = [] }) {
  const items = findings?.items || [];
  const [verdict, setVerdict] = useState('');
  const [impact, setImpact] = useState('');
  const [query, setQuery] = useState('');
  const [expanded, toggle] = useExpanded(initialExpanded);
  const filtered = filterFindings(items, { verdict, impact, query });
  const pages = usePagination(filtered, { pageSize: TABLE_PAGE_SIZE, resetKey: `${verdict}|${impact}|${query}` });
  const verdictOptions = Object.keys(countBy(items, 'verdict')).map((key) => [key, verdictMeta(key).label]);
  return (
    <div>
      <VerdictSections items={items} />
      <Filters>
        <Select label="Verdict" value={verdict} onChange={setVerdict} options={verdictOptions} />
        <Select
          label="Impact"
          value={impact}
          onChange={setImpact}
          options={IMPACT_LEVELS.map((v) => [v, humanize(v)])}
        />
        <SearchBox label="Search findings" value={query} onChange={setQuery} />
      </Filters>
      {items.length === 0 ? (
        <div style={{ fontSize: 13, color: 'var(--text-2)' }}>This assessment has no findings.</div>
      ) : filtered.length === 0 ? (
        <div style={{ fontSize: 13, color: 'var(--text-2)' }}>No findings match the filters.</div>
      ) : (
        <div style={{ overflowX: 'auto' }}>
          <table style={{ width: '100%', minWidth: 760, borderCollapse: 'collapse' }}>
            <thead>
              <tr>
                <th style={{ ...thStyle, width: 24 }} />
                <th style={thStyle}>Rank</th>
                <th style={thStyle}>Impact</th>
                <th style={thStyle}>Title</th>
                <th style={thStyle}>Verdict</th>
                <th style={thStyle}>CWE</th>
                <th style={thStyle}>Location</th>
              </tr>
            </thead>
            <tbody>
              {pages.pageItems.map((finding) => {
                const open = expanded.has(finding.id);
                return [
                  <tr key={finding.id}>
                    <td style={tdStyle}>
                      <ExpandToggle open={open} onClick={() => toggle(finding.id)} label={`finding ${finding.id}`} />
                    </td>
                    <td style={tdStyle}>{finding.rank ?? '—'}</td>
                    <td style={{ ...tdStyle, color: sevColor(finding.impact_level), fontWeight: 500 }}>
                      {humanize(finding.impact_level) || '—'}
                    </td>
                    <td style={{ ...tdStyle, wordBreak: 'break-word', minWidth: 200 }}>
                      {displayText(finding.title) || `Finding #${finding.id}`}
                    </td>
                    <td style={tdStyle}>
                      <Pill meta={verdictMeta(finding.verdict)} />
                    </td>
                    <td style={{ ...tdStyle, whiteSpace: 'nowrap' }}>{displayText(finding.cwe) || '—'}</td>
                    <td className="mono" style={{ ...tdStyle, fontSize: 12, overflowWrap: 'anywhere', minWidth: 180 }}>
                      {displayText(finding.location) || '—'}
                    </td>
                  </tr>,
                  open && (
                    <tr key={`${finding.id}-details`}>
                      <td />
                      <td colSpan={6} style={{ ...tdStyle, background: 'var(--surface-2)' }}>
                        <FindingDetails finding={finding} />
                      </td>
                    </tr>
                  ),
                ];
              })}
            </tbody>
          </table>
        </div>
      )}
      <Pagination {...pages} itemLabel="findings" />
    </div>
  );
}

// ---------------------------------------------------------------------------
// Requirements
// ---------------------------------------------------------------------------

function RequirementDetails({ row }) {
  const evidence = row.evidence || [];
  const conflicts = row.mapping_conflicts || [];
  return (
    <div>
      <Field label="REQUIREMENT">{displayText(row.text)}</Field>
      <Field label="RATIONALE">{displayText(row.rationale)}</Field>
      {row.reason && <Field label="REASON">{NOT_TESTED_LABELS[row.reason] || humanize(row.reason)}</Field>}
      <Field label="DECIDED BY">{displayText(row.decided_by)}</Field>
      <Field label="VERIFICATION METHOD">{verificationMethodText(row)}</Field>
      <Field label="CWE LINK POLICY">{displayText(row.link_policy)}</Field>
      {evidence.length > 0 && (
        <Field label={`EVIDENCE (${evidence.length})`}>
          <ul style={{ margin: 0, paddingLeft: 18 }}>
            {evidence.map((item, index) => (
              <li key={index}>
                <span className="mono">{evidencePath(item) || displayText(item.kind)}</span>
                {item.verified === true ? ' (verified)' : item.verified === false ? ' (not verified)' : ''}
                {item.description && <span style={{ color: 'var(--text-2)' }}> — {displayText(item.description)}</span>}
                {item.snippet && (
                  <pre
                    className="mono"
                    style={{ margin: '4px 0', fontSize: 11.5, whiteSpace: 'pre-wrap', overflowX: 'auto' }}
                  >
                    {displayText(item.snippet)}
                  </pre>
                )}
              </li>
            ))}
          </ul>
        </Field>
      )}
      <Field label="LINKED FINDINGS">{(row.finding_ids || []).map((id) => `#${id}`).join(', ')}</Field>
      {conflicts.length > 0 && (
        <Field label="MAPPING CONFLICTS">
          <TextList items={conflicts.map(conflictLabel)} />
        </Field>
      )}
    </div>
  );
}

export function RequirementsTab({ requirements, initialExpanded = [] }) {
  const rows = requirements || [];
  const [status, setStatus] = useState('');
  const [chapter, setChapter] = useState('');
  const [followUp, setFollowUp] = useState('');
  const [query, setQuery] = useState('');
  const [expanded, toggle] = useExpanded(initialExpanded);
  const filtered = filterRequirements(rows, { status, chapter, followUp, query });
  const pages = usePagination(filtered, {
    pageSize: TABLE_PAGE_SIZE,
    resetKey: `${status}|${chapter}|${followUp}|${query}`,
  });
  return (
    <div>
      <Filters>
        <Select
          label="Status"
          value={status}
          onChange={setStatus}
          options={REQUIREMENT_STATUSES.map((s) => [s, requirementStatusMeta(s).label])}
        />
        <Select
          label="Chapter"
          value={chapter}
          onChange={setChapter}
          options={chapterOptions(rows).map(({ id, name }) => [id, `${id} ${name}`.trim()])}
        />
        <Select
          label="Follow-up"
          value={followUp}
          onChange={setFollowUp}
          options={[
            ['runtime', 'Needs runtime'],
            ['human', 'Needs human'],
            ['conflict', 'Mapping conflict'],
            ['review', 'Requires review'],
          ]}
        />
        <SearchBox label="Search requirements" value={query} onChange={setQuery} />
      </Filters>
      {rows.length === 0 ? (
        <div style={{ fontSize: 13, color: 'var(--text-2)' }}>This assessment has no requirement rows.</div>
      ) : filtered.length === 0 ? (
        <div style={{ fontSize: 13, color: 'var(--text-2)' }}>No requirements match the filters.</div>
      ) : (
        <div style={{ overflowX: 'auto' }}>
          <table style={{ width: '100%', minWidth: 640, borderCollapse: 'collapse' }}>
            <thead>
              <tr>
                <th style={{ ...thStyle, width: 24 }} />
                <th style={thStyle}>ID</th>
                <th style={thStyle}>Status</th>
                <th style={thStyle}>Requirement</th>
                <th style={thStyle}>Follow-up</th>
              </tr>
            </thead>
            <tbody>
              {pages.pageItems.map((row) => {
                const open = expanded.has(row.requirement_id);
                const followUps = [
                  row.needs_runtime ? 'runtime' : '',
                  row.needs_human ? 'human' : '',
                  (row.mapping_conflicts || []).length ? 'conflict' : '',
                  row.reason === 'requires_review' ? 'review' : '',
                ].filter(Boolean);
                return [
                  <tr key={row.requirement_id}>
                    <td style={tdStyle}>
                      <ExpandToggle
                        open={open}
                        onClick={() => toggle(row.requirement_id)}
                        label={`requirement ${row.requirement_id}`}
                      />
                    </td>
                    <td className="mono" style={{ ...tdStyle, whiteSpace: 'nowrap' }}>
                      {row.requirement_id}
                    </td>
                    <td style={tdStyle}>
                      <Pill meta={requirementStatusMeta(row.status)} />
                    </td>
                    <td style={{ ...tdStyle, wordBreak: 'break-word', minWidth: 220 }}>
                      {displayText(row.text) || displayText(row.section_name)}
                    </td>
                    <td style={{ ...tdStyle, color: 'var(--text-2)' }}>{followUps.join(', ') || '—'}</td>
                  </tr>,
                  open && (
                    <tr key={`${row.requirement_id}-details`}>
                      <td />
                      <td colSpan={4} style={{ ...tdStyle, background: 'var(--surface-2)' }}>
                        <RequirementDetails row={row} />
                      </td>
                    </tr>
                  ),
                ];
              })}
            </tbody>
          </table>
        </div>
      )}
      <Pagination {...pages} itemLabel="requirements" />
    </div>
  );
}

// ---------------------------------------------------------------------------
// Coverage and run
// ---------------------------------------------------------------------------

export function JobStatsTable({ jobs, camel = false }) {
  const rows = (jobs || []).map((job) => ({
    stage: job.stage,
    jobs: job.jobs,
    modelJobs: camel ? job.modelJobs : job.model_jobs,
    attempts: job.attempts,
    runTimeMs: camel ? job.runTimeMs : job.run_time_ms,
    byStatus: (camel ? job.byStatus : job.by_status) || {},
  }));
  if (!rows.length) return <div style={{ fontSize: 13, color: 'var(--text-2)' }}>No job statistics.</div>;
  return (
    <table style={{ width: '100%', borderCollapse: 'collapse' }}>
      <thead>
        <tr>
          <th style={thStyle}>Stage</th>
          <th style={thStyle}>Jobs</th>
          <th style={thStyle}>Model jobs</th>
          <th style={thStyle}>Attempts</th>
          <th style={thStyle}>Run time</th>
          <th style={thStyle}>Statuses</th>
        </tr>
      </thead>
      <tbody>
        {rows.map((row) => (
          <tr key={row.stage}>
            <td style={tdStyle}>{stageLabel(row.stage)}</td>
            <td style={tdStyle}>{row.jobs ?? 0}</td>
            <td style={tdStyle}>{row.modelJobs ?? 0}</td>
            <td style={tdStyle}>{row.attempts ?? 0}</td>
            <td style={tdStyle}>{formatDuration(row.runTimeMs)}</td>
            <td style={{ ...tdStyle, color: 'var(--text-2)' }}>
              {Object.entries(row.byStatus)
                .map(([status, count]) => `${count} ${status}`)
                .join(', ') || '—'}
            </td>
          </tr>
        ))}
      </tbody>
    </table>
  );
}

export function CoverageTab({ report }) {
  const surface = report.surface;
  const categories = surfaceCategoryRows(surface);
  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 16 }}>
      <Card title="SURFACE COVERAGE">
        {!surface?.available ? (
          <div style={{ fontSize: 13, color: 'var(--text-2)' }}>
            Surface coverage is not available{surface?.reason ? `: ${displayText(surface.reason)}` : '.'}
          </div>
        ) : (
          <>
            <div style={{ fontSize: 13, marginBottom: 10 }}>
              {surface.files_covered} of {surface.files_total} files were looked at by at least one scan or tool.
            </div>
            <table style={{ width: '100%', borderCollapse: 'collapse' }}>
              <thead>
                <tr>
                  <th style={thStyle}>Category</th>
                  <th style={thStyle}>Covered</th>
                  <th style={thStyle}>Total</th>
                  <th style={thStyle}>Coverage</th>
                </tr>
              </thead>
              <tbody>
                {categories.map((row) => (
                  <tr key={row.category}>
                    <td style={tdStyle}>{humanize(row.category)}</td>
                    <td style={tdStyle}>{row.covered}</td>
                    <td style={tdStyle}>{row.total}</td>
                    <td style={tdStyle}>{row.percent === null ? '—' : `${row.percent}%`}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </>
        )}
      </Card>
      {surface?.available &&
        categories
          .filter((row) => row.uncovered.length > 0)
          .map((row) => (
            <Card key={row.category} title={`UNCOVERED ${row.category.toUpperCase()} FILES (${row.uncoveredCount})`}>
              <ul className="mono" style={{ margin: 0, paddingLeft: 18, fontSize: 12, wordBreak: 'break-all' }}>
                {row.uncovered.map((path) => (
                  <li key={path}>{path}</li>
                ))}
              </ul>
              {row.uncoveredCount > row.uncovered.length && (
                <div style={{ fontSize: 12, color: 'var(--text-3)', marginTop: 6 }}>
                  Showing {row.uncovered.length} of {row.uncoveredCount}.
                </div>
              )}
            </Card>
          ))}
      <Card title="JOB STATISTICS">
        <JobStatsTable jobs={report.jobs} />
      </Card>
    </div>
  );
}

// ---------------------------------------------------------------------------
// No report yet
// ---------------------------------------------------------------------------

export function RunProgress({ assessment }) {
  const jobs = assessment.counts?.jobs || [];
  const progress = jobProgress(jobs);
  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 16 }}>
      <Card title="PROGRESS">
        <div style={{ display: 'flex', alignItems: 'center', gap: 10, flexWrap: 'wrap' }}>
          <StatusBadge status={assessment.status} />
          <span style={{ fontSize: 13 }}>
            Stage: <strong>{stageLabel(assessment.stage)}</strong>
          </span>
        </div>
        <div style={{ marginTop: 12, fontSize: 13, color: 'var(--text-2)' }}>
          {progress.total
            ? `${progress.done} of ${progress.total} jobs completed (${progress.percent}%)`
            : 'No jobs have been planned yet.'}
        </div>
        <div
          role="progressbar"
          aria-valuemin={0}
          aria-valuemax={100}
          aria-valuenow={progress.percent}
          style={{ height: 6, borderRadius: 4, background: 'var(--border)', marginTop: 8, overflow: 'hidden' }}
        >
          <div style={{ width: `${progress.percent}%`, height: '100%', background: 'var(--accent)' }} />
        </div>
        {assessment.error && (
          <div
            role="alert"
            style={{
              marginTop: 14,
              padding: '10px 12px',
              borderRadius: 8,
              background: 'var(--fail-bg)',
              color: 'var(--fail)',
              fontSize: 13,
              whiteSpace: 'pre-wrap',
              wordBreak: 'break-word',
            }}
          >
            {assessment.error}
          </div>
        )}
        {assessment.status === 'stopped' && (
          <div style={{ marginTop: 12, fontSize: 13, color: 'var(--text-2)' }}>
            This assessment was stopped before it produced a report.
          </div>
        )}
      </Card>
      <Card title="JOB STATISTICS">
        <JobStatsTable jobs={jobs} camel />
      </Card>
    </div>
  );
}
