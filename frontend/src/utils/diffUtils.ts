import type { Finding } from '../types/api';

export interface DiffRow {
  leftNum: number | null;
  leftText: string;
  leftKind: 'ctx' | 'del' | 'empty';
  rightNum: number | null;
  rightText: string;
  rightKind: 'ctx' | 'add' | 'empty';
}

export function parseUnifiedDiffRows(diffText: string): DiffRow[] {
  const rows: DiffRow[] = [];
  const lines = diffText.split('\n');
  let leftLine = 0;
  let rightLine = 0;

  const delQueue: { num: number; text: string }[] = [];
  const addQueue: { num: number; text: string }[] = [];

  const flushQueues = () => {
    const count = Math.max(delQueue.length, addQueue.length);
    for (let i = 0; i < count; i += 1) {
      const d = delQueue[i];
      const a = addQueue[i];
      rows.push({
        leftNum: d ? d.num : null,
        leftText: d ? d.text : '',
        leftKind: d ? 'del' : 'empty',
        rightNum: a ? a.num : null,
        rightText: a ? a.text : '',
        rightKind: a ? 'add' : 'empty',
      });
    }
    delQueue.length = 0;
    addQueue.length = 0;
  };

  for (const raw of lines) {
    if (raw.startsWith('---') || raw.startsWith('+++') || raw.startsWith('\\')) {
      continue;
    }
    if (raw.startsWith('@@')) {
      flushQueues();
      const match = /^@@ -(\d+)(?:,\d+)? \+(\d+)(?:,\d+)? @@/.exec(raw);
      if (match) {
        leftLine = Number(match[1]);
        rightLine = Number(match[2]);
      }
      continue;
    }
    if (raw.startsWith('-')) {
      delQueue.push({ num: leftLine, text: raw.slice(1) });
      leftLine += 1;
    } else if (raw.startsWith('+')) {
      addQueue.push({ num: rightLine, text: raw.slice(1) });
      rightLine += 1;
    } else if (raw.startsWith(' ')) {
      flushQueues();
      const txt = raw.slice(1);
      rows.push({
        leftNum: leftLine,
        leftText: txt,
        leftKind: 'ctx',
        rightNum: rightLine,
        rightText: txt,
        rightKind: 'ctx',
      });
      leftLine += 1;
      rightLine += 1;
    }
  }
  flushQueues();
  return rows;
}

interface ParsedHunk {
  oldStart: number;
  oldLines: string[];
  newLines: string[];
}

function parseHunks(diffText: string): ParsedHunk[] {
  const hunks: ParsedHunk[] = [];
  const lines = diffText.split('\n');
  let current: ParsedHunk | null = null;

  for (const raw of lines) {
    if (raw.startsWith('---') || raw.startsWith('+++') || raw.startsWith('\\')) {
      continue;
    }
    if (raw.startsWith('@@')) {
      if (current) hunks.push(current);
      const m = /^@@ -(\d+)(?:,\d+)? \+\d+(?:,\d+)? @@/.exec(raw);
      current = {
        oldStart: m ? Number(m[1]) : 1,
        oldLines: [],
        newLines: [],
      };
      continue;
    }
    if (!current) continue;
    if (raw.startsWith('-')) {
      current.oldLines.push(raw.slice(1));
    } else if (raw.startsWith('+')) {
      current.newLines.push(raw.slice(1));
    } else if (raw.startsWith(' ')) {
      const txt = raw.slice(1);
      current.oldLines.push(txt);
      current.newLines.push(txt);
    }
  }
  if (current) hunks.push(current);
  return hunks;
}

/**
 * Apply all proposed/verified finding patches to a copy of originalCode in memory
 * so the Fix tab can preview the complete file Before vs After side-by-side.
 */
export function buildPreviewPatchedCode(
  originalCode: string,
  findings: Finding[],
  existingPatchedCode: string | null
): string {
  const base = originalCode;
  if (!base) return existingPatchedCode ?? '';

  const allHunks: ParsedHunk[] = [];
  for (const f of findings) {
    if (!f.fix?.diff) continue;
    if (f.status === 'false_positive' || f.fix.status === 'rejected') continue;
    allHunks.push(...parseHunks(f.fix.diff));
  }

  if (allHunks.length === 0) {
    return existingPatchedCode ?? originalCode;
  }

  const lines = base.split('\n');
  // Sort bottom-to-top so earlier indices stay valid when replacing later lines
  allHunks.sort((a, b) => b.oldStart - a.oldStart);

  for (const hunk of allHunks) {
    if (hunk.oldLines.length === 0) continue;
    const expectedIdx = Math.max(0, Math.min(lines.length - hunk.oldLines.length, hunk.oldStart - 1));
    let matchIdx = -1;

    const matchesAt = (idx: number): boolean => {
      if (idx < 0 || idx + hunk.oldLines.length > lines.length) return false;
      for (let j = 0; j < hunk.oldLines.length; j += 1) {
        if (lines[idx + j] !== hunk.oldLines[j]) return false;
      }
      return true;
    };

    if (matchesAt(expectedIdx)) {
      matchIdx = expectedIdx;
    } else {
      for (let offset = 1; offset <= 25; offset += 1) {
        if (matchesAt(expectedIdx - offset)) {
          matchIdx = expectedIdx - offset;
          break;
        }
        if (matchesAt(expectedIdx + offset)) {
          matchIdx = expectedIdx + offset;
          break;
        }
      }
    }

    if (matchIdx >= 0) {
      lines.splice(matchIdx, hunk.oldLines.length, ...hunk.newLines);
    }
  }

  return lines.join('\n');
}

/**
 * Compute full-file side-by-side diff rows between original and patched text via LCS.
 */
export function computeFullFileSideBySide(beforeText: string, afterText: string): DiffRow[] {
  const a = beforeText.split('\n');
  const b = afterText.split('\n');
  const n = a.length;
  const m = b.length;

  // Guard huge files with simple line-by-line fallback
  if (n * m > 1_200_000) {
    const maxLen = Math.max(n, m);
    const out: DiffRow[] = [];
    for (let i = 0; i < maxLen; i += 1) {
      const l = i < n ? a[i] : undefined;
      const r = i < m ? b[i] : undefined;
      if (l === r && l !== undefined) {
        out.push({
          leftNum: i + 1,
          leftText: l,
          leftKind: 'ctx',
          rightNum: i + 1,
          rightText: r!,
          rightKind: 'ctx',
        });
      } else {
        out.push({
          leftNum: l !== undefined ? i + 1 : null,
          leftText: l ?? '',
          leftKind: l !== undefined ? 'del' : 'empty',
          rightNum: r !== undefined ? i + 1 : null,
          rightText: r ?? '',
          rightKind: r !== undefined ? 'add' : 'empty',
        });
      }
    }
    return out;
  }

  const dp = new Int32Array((n + 1) * (m + 1));
  const cols = m + 1;
  for (let i = n - 1; i >= 0; i -= 1) {
    for (let j = m - 1; j >= 0; j -= 1) {
      if (a[i] === b[j]) {
        dp[i * cols + j] = dp[(i + 1) * cols + (j + 1)] + 1;
      } else {
        const down = dp[(i + 1) * cols + j];
        const right = dp[i * cols + (j + 1)];
        dp[i * cols + j] = down >= right ? down : right;
      }
    }
  }

  const rows: DiffRow[] = [];
  const delQueue: { num: number; text: string }[] = [];
  const addQueue: { num: number; text: string }[] = [];

  const flush = () => {
    const cnt = Math.max(delQueue.length, addQueue.length);
    for (let k = 0; k < cnt; k += 1) {
      const d = delQueue[k];
      const ad = addQueue[k];
      rows.push({
        leftNum: d ? d.num : null,
        leftText: d ? d.text : '',
        leftKind: d ? 'del' : 'empty',
        rightNum: ad ? ad.num : null,
        rightText: ad ? ad.text : '',
        rightKind: ad ? 'add' : 'empty',
      });
    }
    delQueue.length = 0;
    addQueue.length = 0;
  };

  let i = 0;
  let j = 0;
  while (i < n || j < m) {
    if (i < n && j < m && a[i] === b[j]) {
      flush();
      rows.push({
        leftNum: i + 1,
        leftText: a[i],
        leftKind: 'ctx',
        rightNum: j + 1,
        rightText: b[j],
        rightKind: 'ctx',
      });
      i += 1;
      j += 1;
    } else if (
      i < n &&
      (j === m || dp[(i + 1) * cols + j] >= dp[i * cols + (j + 1)])
    ) {
      delQueue.push({ num: i + 1, text: a[i] });
      i += 1;
    } else {
      addQueue.push({ num: j + 1, text: b[j] });
      j += 1;
    }
  }
  flush();
  return rows;
}
