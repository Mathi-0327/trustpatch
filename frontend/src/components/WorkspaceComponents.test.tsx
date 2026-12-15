import { fireEvent, render, screen } from '@testing-library/react';
import { describe, expect, it, vi } from 'vitest';
import type { Finding, ScanSummary } from '../types/api';
import { DiffViewer } from './DiffViewer';
import { FindingsPanel } from './FindingsPanel';
import { FixPanel } from './FixPanel';
import { StatusTimeline } from './StatusTimeline';
import { VerifyPanel } from './VerifyPanel';

const sampleFinding: Finding = {
  id: 'f-1',
  scan_id: 's-1',
  rule_id: 'B608',
  source_tool: 'bandit+ast',
  cwe: 'CWE-89',
  owasp: 'A03:2021-Injection',
  severity: 'high',
  confidence: 'medium',
  file: 'app.py',
  line: 28,
  end_line: 28,
  snippet: 'query = f"SELECT * FROM users WHERE name = \'{q}\'"',
  language: 'python',
  status: 'fix_proposed',
  title: 'SQL injection via string-built query',
  needs_review: false,
  explanation: {
    what: 'Builds SQL by string interpolation.',
    why_it_matters: 'User input can alter SQL syntax.',
    how_exploited: 'Crafted text modifies the query.',
    how_to_fix: 'Use parameterised queries.',
    source: 'template',
  },
  impact: {
    who_is_affected: ['users', 'accounts'],
    level: 'high',
    story: 'Anyone who types into the search box could read user rows.',
  },
  fix: {
    id: 'fix-1',
    diff: '--- a/app.py\n+++ b/app.py\n@@ -28,1 +28,1 @@\n-query = f"SELECT *"\n+cursor.execute("SELECT ?", (q,))\n',
    reasoning: ['Uses parameter binding.'],
    source: 'template',
    status: 'proposed',
  },
  verification: null,
};

describe('TrustPatch UI components', () => {
  it('renders findings summary and triggers selection', () => {
    const onSelect = vi.fn();
    const summary: ScanSummary = {
      total: 1,
      by_severity: { critical: 0, high: 1, medium: 0, low: 0, info: 0 },
      resolved: 0,
      open: 1,
    };

    render(
      <FindingsPanel
        summary={summary}
        findings={[sampleFinding]}
        selectedFindingId={null}
        severityFilter=""
        statusFilter=""
        onSeverityFilterChange={vi.fn()}
        onStatusFilterChange={vi.fn()}
        onSelectFinding={onSelect}
        onApproveAll={vi.fn()}
        approvingAll={false}
      />
    );

    expect(screen.getByText('SQL injection via string-built query')).toBeInTheDocument();
    fireEvent.click(screen.getByText('SQL injection via string-built query'));
    expect(onSelect).toHaveBeenCalledWith(sampleFinding);
  });

  it('renders diff viewer and keeps XSS payloads inert', () => {
    const xssDiff =
      '--- a/app.py\n+++ b/app.py\n@@ -1,1 +1,1 @@\n-x = "<script>alert(1)</script>"\n+x = "safe"\n';
    const { container } = render(<DiffViewer diff={xssDiff} />);
    expect(container.querySelector('script')).toBeNull();
    expect(screen.getByText(/<script>alert\(1\)<\/script>/)).toBeInTheDocument();
  });

  it('renders status timeline loop-back message on failed verification', () => {
    render(<StatusTimeline status="explained" verdict="new_issue_introduced" />);
    expect(screen.getByText(/Not resolved: back to explanation/i)).toBeInTheDocument();
  });

  it('renders verification proof cards', () => {
    const resolvedFinding: Finding = {
      ...sampleFinding,
      status: 'verified',
      verification: {
        finding_id: 'f-1',
        verdict: 'resolved',
        resolved: [{ finding_id: 'f-1' }],
        still_open: [],
        new_findings: [],
        patch_checks: { applies_cleanly: true, parses: true, changed_line_ratio: 0.05 },
        code_sha256_before: 'aaaa',
        code_sha256_after: 'bbbb',
        analyzers: [{ name: 'bandit', version: '1.9.4', ok: true, findings: 0, ms: 200 }],
      },
    };
    render(
      <VerifyPanel
        finding={resolvedFinding}
        onExplainAgain={vi.fn()}
        onGoToReport={vi.fn()}
      />
    );
    expect(screen.getByText(/Resolved & Verified/i)).toBeInTheDocument();
    expect(screen.getByText(/re-scan found 0 occurrences/i)).toBeInTheDocument();
  });

  it('renders all error diffs side-by-side when multiple findings exist in FixPanel', () => {
    const secondFinding: Finding = {
      ...sampleFinding,
      id: 'f-2',
      line: 42,
      end_line: 42,
      title: 'Weak MD5 hash usage',
      rule_id: 'B324',
      cwe: 'CWE-327',
      fix: {
        id: 'fix-2',
        diff: '--- a/app.py\n+++ b/app.py\n@@ -42,1 +42,1 @@\n-h = hashlib.md5(pw)\n+h = hashlib.sha256(pw)\n',
        reasoning: ['Uses SHA-256 instead of MD5.'],
        source: 'template',
        status: 'proposed',
      },
    };

    render(
      <FixPanel
        finding={sampleFinding}
        findings={[sampleFinding, secondFinding]}
        sourceCode={'query = f"SELECT *"\nh = hashlib.md5(pw)\n'}
        onApprove={vi.fn()}
        onReject={vi.fn()}
        onRegenerate={vi.fn()}
        busy={false}
      />
    );

    expect(screen.getByText(/All Errors & Fixes \(2\)/i)).toBeInTheDocument();
    expect(screen.getByText(/SQL injection via string-built query/i)).toBeInTheDocument();
    expect(screen.getByText(/Weak MD5 hash usage/i)).toBeInTheDocument();
    expect(screen.getByText(/hashlib\.md5\(pw\)/)).toBeInTheDocument();
    expect(screen.getByText(/hashlib\.sha256\(pw\)/)).toBeInTheDocument();
  });
});
