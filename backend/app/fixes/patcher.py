"""Safe unified diff generation, application, and 6-point patch checks (docs/08 §6)."""

import ast
import difflib
import io
import re
from dataclasses import dataclass

from unidiff.patch import PatchSet

ALLOWED_IMPORT_MODULES: frozenset[str] = frozenset(
    {
        "secrets",
        "hashlib",
        "os",
        "ast",
        "json",
        "pathlib",
        "subprocess",
        "html",
        "shlex",
        "re",
        "hmac",
        "urllib",
    }
)

_BANNED_CONSTRUCTS: tuple[str, ...] = (
    "eval(",
    "exec(",
    "os.system(",
    "pickle",
    "shell=True",
    "verify=False",
    "yaml.load(",
)


@dataclass(slots=True)
class PatchCheckResult:
    """Result of safety checks on a candidate patch."""

    applies_cleanly: bool
    parses: bool
    changed_line_ratio: float
    within_target_range: bool
    imports_allowed: bool
    no_banned_constructs: bool
    error: str | None = None

    @property
    def all_passed(self) -> bool:
        """Return True if every AI-fix safety check passed."""
        return (
            self.applies_cleanly
            and self.parses
            and self.changed_line_ratio <= 0.40
            and self.within_target_range
            and self.imports_allowed
            and self.no_banned_constructs
        )

    @property
    def verification_applicable(self) -> bool:
        """Return True if patch applies cleanly, parses, and is reasonably sized."""
        return self.applies_cleanly and self.parses and self.changed_line_ratio <= 0.60

    def partial_syntax_applicable(self) -> bool:
        """Return True for syntax-error fixes when unrelated lines may still have errors."""
        return self.applies_cleanly and self.changed_line_ratio <= 0.60


def build_unified_diff(original_code: str, modified_code: str, filename: str) -> str:
    """Generate a unified diff between original_code and modified_code."""
    orig_lines = original_code.splitlines(keepends=True)
    mod_lines = modified_code.splitlines(keepends=True)
    # Ensure trailing newline consistency for clean unidiff parsing
    if orig_lines and not orig_lines[-1].endswith("\n"):
        orig_lines[-1] += "\n"
    if mod_lines and not mod_lines[-1].endswith("\n"):
        mod_lines[-1] += "\n"
    diff_lines = list(
        difflib.unified_diff(
            orig_lines,
            mod_lines,
            fromfile=f"a/{filename}",
            tofile=f"b/{filename}",
        )
    )
    return "".join(diff_lines)


def insert_imports_safely(source_code: str, extra_imports: list[str]) -> str:
    """Insert missing import statements after existing top-level imports."""
    if not extra_imports:
        return source_code
    lines = source_code.splitlines()
    existing = {line.strip() for line in lines}
    to_add = [imp.strip() for imp in extra_imports if imp.strip() and imp.strip() not in existing]
    if not to_add:
        return source_code

    insert_idx = 0
    try:
        tree = ast.parse(source_code)
        for node in tree.body:
            if isinstance(node, (ast.Import, ast.ImportFrom)):
                insert_idx = max(insert_idx, int(getattr(node, "end_lineno", node.lineno) or 0))
            elif (
                isinstance(node, ast.Expr)
                and isinstance(node.value, ast.Constant)
                and isinstance(node.value.value, str)
                and insert_idx == 0
            ):
                # Module docstring
                insert_idx = int(getattr(node, "end_lineno", node.lineno) or 0)
            else:
                break
    except SyntaxError:
        insert_idx = 0

    new_lines = lines[:insert_idx] + to_add + lines[insert_idx:]
    trailing_nl = "\n" if source_code.endswith("\n") or not source_code else ""
    return "\n".join(new_lines) + trailing_nl


def apply_unified_diff(source_code: str, diff_text: str) -> str:
    """Apply a unified diff strictly to source_code; raise ValueError on mismatch."""
    if not diff_text.strip():
        raise ValueError("Empty diff")
    patch = PatchSet(io.StringIO(diff_text))
    if len(patch) != 1:
        raise ValueError("Diff must modify exactly one file")

    patched_file = patch[0]
    orig_lines = source_code.splitlines()
    result_lines: list[str] = []
    orig_cursor = 0

    for hunk in patched_file:
        hunk_start_idx = max(0, hunk.source_start - 1)
        if hunk_start_idx < orig_cursor or hunk_start_idx > len(orig_lines):
            raise ValueError("Hunk line offset out of bounds")
        result_lines.extend(orig_lines[orig_cursor:hunk_start_idx])
        idx = hunk_start_idx

        for line in hunk:
            text = line.value.rstrip("\r\n")
            if line.is_context:
                if idx >= len(orig_lines) or orig_lines[idx] != text:
                    raise ValueError(f"Context mismatch at line {idx + 1}")
                result_lines.append(orig_lines[idx])
                idx += 1
            elif line.is_removed:
                if idx >= len(orig_lines) or orig_lines[idx] != text:
                    raise ValueError(f"Removal mismatch at line {idx + 1}")
                idx += 1
            elif line.is_added:
                result_lines.append(text)

        orig_cursor = idx

    result_lines.extend(orig_lines[orig_cursor:])
    trailing_nl = "\n" if source_code.endswith("\n") else ""
    return "\n".join(result_lines) + trailing_nl


def _extract_imports(code: str) -> set[str]:
    modules: set[str] = set()
    try:
        tree = ast.parse(code)
    except SyntaxError:
        return modules
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                modules.add(alias.name.split(".")[0])
        elif isinstance(node, ast.ImportFrom) and node.module:
            modules.add(node.module.split(".")[0])
    return modules


def _added_lines_from_diff(diff_text: str) -> list[tuple[int, str]]:
    added: list[tuple[int, str]] = []
    try:
        patch = PatchSet(io.StringIO(diff_text))
    except Exception:
        return added
    for pf in patch:
        for hunk in pf:
            for line in hunk:
                if line.is_added:
                    added.append((int(line.target_line_no or 0), line.value.rstrip("\r\n")))
    return added


def _changed_line_numbers_in_orig(diff_text: str) -> list[int]:
    lines: list[int] = []
    try:
        patch = PatchSet(io.StringIO(diff_text))
    except Exception:
        return lines
    for pf in patch:
        for hunk in pf:
            for line in hunk:
                if line.is_removed and line.source_line_no is not None:
                    lines.append(int(line.source_line_no))
                elif line.is_added and line.target_line_no is not None:
                    # Only count non-import additions against target range
                    stripped = line.value.strip()
                    if not (stripped.startswith("import ") or stripped.startswith("from ")):
                        lines.append(int(line.target_line_no))
    return lines


def check_patch_safety(
    original_code: str,
    diff_text: str,
    target_line: int,
    target_end_line: int,
    strict_ai_checks: bool = True,
    language: str = "python",
    allow_partial_syntax: bool = False,
) -> tuple[PatchCheckResult, str | None]:
    """Run patch applicability, AST parse, diff-size, range, import, and construct checks."""
    try:
        patched_code = apply_unified_diff(original_code, diff_text)
    except Exception as exc:
        return (
            PatchCheckResult(
                applies_cleanly=False,
                parses=False,
                changed_line_ratio=1.0,
                within_target_range=False,
                imports_allowed=False,
                no_banned_constructs=False,
                error=str(exc),
            ),
            None,
        )

    parses = True
    parse_err: str | None = None
    if language == "python":
        try:
            ast.parse(patched_code)
        except SyntaxError as exc:
            if not allow_partial_syntax:
                parses = False
                parse_err = f"Patched code has syntax error on line {exc.lineno or 1}"
            else:
                parses = True
    else:
        if not patched_code.strip():
            parses = False
            parse_err = "Patched code cannot be empty"

    orig_count = max(1, len(original_code.splitlines()))
    added_lines = _added_lines_from_diff(diff_text)
    removed_count = sum(
        1 for line in diff_text.splitlines() if line.startswith("-") and not line.startswith("---")
    )
    changed_count = max(len(added_lines), removed_count)
    ratio = round(changed_count / orig_count, 4)

    # Check target range (±3 lines, allowing top-level imports)
    changed_locs = _changed_line_numbers_in_orig(diff_text)
    min_allowed = max(1, target_line - 3)
    max_allowed = target_end_line + 5
    within_range = (
        all(min_allowed <= ln <= max_allowed for ln in changed_locs) if changed_locs else True
    )

    # Check newly added imports (Python AST import allow-list)
    if language == "python":
        orig_imports = _extract_imports(original_code)
        new_imports = _extract_imports(patched_code) - orig_imports
        imports_ok = new_imports.issubset(ALLOWED_IMPORT_MODULES)
    else:
        imports_ok = True

    # Check banned constructs in newly added lines
    no_banned = True
    if strict_ai_checks:
        for _, txt in added_lines:
            no_ws = re.sub(r"\s+", "", txt)
            for banned in _BANNED_CONSTRUCTS:
                if banned in txt or banned in no_ws:
                    no_banned = False
                    break

    return (
        PatchCheckResult(
            applies_cleanly=True,
            parses=parses,
            changed_line_ratio=ratio,
            within_target_range=within_range,
            imports_allowed=imports_ok,
            no_banned_constructs=no_banned,
            error=parse_err,
        ),
        patched_code,
    )
