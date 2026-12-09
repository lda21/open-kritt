import { useEffect, useState } from 'react';
import { Link, useParams } from 'react-router-dom';
import { api } from '../api/client.js';
import { useFetch } from '../lib/useFetch.js';
import { usePageChrome } from '../context/ui.jsx';
import { Spinner, ErrorState, StatusBadge, Button } from '../components/ui.jsx';
import { saveBrowserDownload } from '../lib/download.js';
import { isAssessmentActive, isReportNotReady, stageLabel } from '../lib/assessments.js';
import { CoverageTab, FindingsTab, RequirementsTab, RunProgress, SummaryTab } from '../components/AssessmentReport.jsx';
import { LaunchPanel, RelaunchButton, ToolImport } from '../components/AssessmentControls.jsx';
import AssessmentProgress from '../components/AssessmentProgress.jsx';
import { RefreshAssessmentButton } from '../components/JobLimitControls.jsx';
import { VerificationsTab, VerifyFindingsButton } from '../components/AssessmentVerifications.jsx';

const TABS = [
  ['summary', 'Summary'],
  ['findings', 'Findings'],
  ['requirements', 'Requirements'],
  ['coverage', 'Coverage & run'],
  ['verifications', 'Second opinions'],
];

export function TabBar({ tab, onChange }) {
  return (
    <div
      role="tablist"
      aria-label="Assessment report sections"
      style={{ display: 'flex', gap: 4, borderBottom: '1px solid var(--border)', marginBottom: 20, overflowX: 'auto' }}
    >
      {TABS.map(([key, label]) => (
        <button
          key={key}
          type="button"
          role="tab"
          aria-selected={tab === key}
          onClick={() => onChange(key)}
          style={{
            padding: '9px 14px',
            border: 'none',
            borderBottom: `2px solid ${tab === key ? 'var(--accent)' : 'transparent'}`,
            background: 'none',
            color: tab === key ? 'var(--text)' : 'var(--text-2)',
            fontWeight: tab === key ? 600 : 400,
            fontFamily: 'inherit',
            fontSize: 13.5,
            cursor: 'pointer',
            whiteSpace: 'nowrap',
          }}
        >
          {label}
        </button>
      ))}
    </div>
  );
}

export function ReportTabs({ report, assessment, tab }) {
  if (tab === 'findings') return <FindingsTab findings={report.findings} />;
  if (tab === 'requirements') return <RequirementsTab requirements={report.requirements} />;
  if (tab === 'verifications') return <VerificationsTab assessment={assessment} />;
  if (tab === 'coverage') {
    return (
      <>
        <CoverageTab report={report} />
        <div style={{ marginTop: 16 }}>
          <AssessmentProgress assessment={assessment} />
        </div>
      </>
    );
  }
  return <SummaryTab report={report} assessment={assessment} />;
}

// Poll while the report does not exist yet: quickly while the scans or the engine work, slowly once
// stopped, failed or waiting for a decision.
export function pollIntervalFor(assessment) {
  if (!assessment || assessment.hasReport) return 0;
  return isAssessmentActive(assessment.status) || assessment.status === 'waiting_for_scans' ? 3000 : 10000;
}

export default function AssessmentDetail() {
  const { id } = useParams();
  const [tab, setTab] = useState('summary');
  const [pollMs, setPollMs] = useState(3000);
  const [downloading, setDownloading] = useState(false);
  const [downloadError, setDownloadError] = useState(null);

  const { data: assessment, loading, error, reload } = useFetch(() => api.assessment(id), [id], { pollMs });
  const nextPollMs = assessment ? pollIntervalFor(assessment) : 3000;
  useEffect(() => {
    setPollMs(nextPollMs);
  }, [nextPollMs]);

  const hasReport = assessment?.hasReport === true;
  // A refresh runs with the earlier report still stored: show its run controls and progress
  // above that report until it completes (a failed refresh is resumed from those controls).
  const refreshing = hasReport && assessment?.status !== 'completed';
  const {
    data: report,
    loading: reportLoading,
    error: reportError,
    reload: reloadReport,
  } = useFetch(
    // Refetched when the status changes, so a refreshed report replaces the earlier one.
    () => (hasReport ? api.assessmentReport(id) : Promise.resolve(null)),
    [id, hasReport, assessment?.status]
  );

  usePageChrome(
    [
      { label: 'Assessments', to: '/assessments' },
      { label: assessment?.name || `#${id}`, active: true },
    ],
    null,
    [assessment?.name, id]
  );

  const downloadMarkdown = async () => {
    if (downloading) return;
    setDownloading(true);
    setDownloadError(null);
    try {
      saveBrowserDownload(await api.downloadAssessmentReportMarkdown(id));
    } catch (failure) {
      setDownloadError(failure);
    } finally {
      setDownloading(false);
    }
  };

  if (loading && !assessment)
    return (
      <div style={{ padding: '30px 32px' }}>
        <Spinner />
      </div>
    );
  if (error && !assessment) {
    return (
      <div style={{ padding: '30px 32px', maxWidth: 1180 }}>
        <ErrorState error={error} onRetry={reload} />
      </div>
    );
  }
  if (!assessment) return null;

  return (
    <div className="assessments-page" style={{ padding: '30px 32px', maxWidth: 1180 }}>
      <Link to="/assessments" style={{ fontSize: 12.5, color: 'var(--text-2)', textDecoration: 'none' }}>
        ← All assessments
      </Link>
      <div
        className="assessment-heading"
        style={{
          display: 'flex',
          alignItems: 'flex-end',
          justifyContent: 'space-between',
          gap: 16,
          margin: '8px 0 20px',
        }}
      >
        <div style={{ minWidth: 0 }}>
          <div style={{ fontSize: 27, fontWeight: 600, letterSpacing: '-0.02em', wordBreak: 'break-word' }}>
            {assessment.name || `Assessment #${assessment.id}`}
          </div>
          <div
            style={{
              display: 'flex',
              alignItems: 'center',
              flexWrap: 'wrap',
              gap: 10,
              marginTop: 6,
              fontSize: 13,
              color: 'var(--text-2)',
            }}
          >
            <StatusBadge status={assessment.status} />
            <span className="mono">{assessment.repoFull}</span>
            <span>ASVS level {assessment.asvsLevel}</span>
            <span>{stageLabel(assessment.stage)}</span>
          </div>
        </div>
        <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap' }}>
          <RefreshAssessmentButton assessment={assessment} onRefreshed={reload} />
          <VerifyFindingsButton assessment={assessment} onStarted={() => setTab('verifications')} />
          <RelaunchButton assessment={assessment} />
          {hasReport && (
            <Button variant="ghost" disabled={downloading} onClick={downloadMarkdown}>
              {downloading ? 'Downloading…' : 'Download Markdown'}
            </Button>
          )}
        </div>
      </div>
      {downloadError && (
        <div style={{ marginBottom: 16 }}>
          <ErrorState error={downloadError} />
        </div>
      )}

      {(!hasReport || refreshing) && <LaunchPanel assessment={assessment} onChanged={reload} />}
      {(!hasReport || refreshing) && <AssessmentProgress assessment={assessment} />}
      {!hasReport && <ToolImport assessment={assessment} onImported={reload} />}
      {(!hasReport || refreshing) && <RunProgress assessment={assessment} />}
      {hasReport && reportLoading && !report && <Spinner label="Loading report…" />}
      {hasReport && reportError && !report && (
        <div style={{ fontSize: 13, color: 'var(--text-2)' }}>
          {isReportNotReady(reportError) ? (
            <>
              The report is not available yet.{' '}
              <button
                type="button"
                onClick={reloadReport}
                style={{
                  border: 'none',
                  background: 'none',
                  padding: 0,
                  color: 'var(--accent)',
                  cursor: 'pointer',
                  font: 'inherit',
                }}
              >
                Check again →
              </button>
            </>
          ) : (
            <ErrorState error={reportError} onRetry={reloadReport} />
          )}
        </div>
      )}
      {hasReport && report && (
        <>
          <TabBar tab={tab} onChange={setTab} />
          <div role="tabpanel">
            <ReportTabs report={report} assessment={assessment} tab={tab} />
          </div>
        </>
      )}
    </div>
  );
}
