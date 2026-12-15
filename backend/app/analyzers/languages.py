"""Supported language registry and extension auto-detection."""

from dataclasses import dataclass
from pathlib import Path


@dataclass(frozen=True, slots=True)
class LanguageSpec:
    """Configuration metadata for a supported programming language."""

    id: str
    label: str
    default_ext: str
    extensions: tuple[str, ...]
    monaco_id: str


SUPPORTED_LANGUAGES: dict[str, LanguageSpec] = {
    "python": LanguageSpec("python", "Python", ".py", (".py", ".pyw"), "python"),
    "javascript": LanguageSpec(
        "javascript", "JavaScript", ".js", (".js", ".jsx", ".mjs", ".cjs"), "javascript"
    ),
    "typescript": LanguageSpec(
        "typescript", "TypeScript", ".ts", (".ts", ".tsx", ".mts", ".cts"), "typescript"
    ),
    "java": LanguageSpec("java", "Java", ".java", (".java",), "java"),
    "go": LanguageSpec("go", "Go", ".go", (".go",), "go"),
    "c": LanguageSpec("c", "C", ".c", (".c", ".h"), "c"),
    "cpp": LanguageSpec("cpp", "C++", ".cpp", (".cpp", ".cc", ".cxx", ".hpp", ".hh"), "cpp"),
    "csharp": LanguageSpec("csharp", "C#", ".cs", (".cs",), "csharp"),
    "php": LanguageSpec("php", "PHP", ".php", (".php",), "php"),
    "ruby": LanguageSpec("ruby", "Ruby", ".rb", (".rb",), "ruby"),
    "rust": LanguageSpec("rust", "Rust", ".rs", (".rs",), "rust"),
    "sql": LanguageSpec("sql", "SQL", ".sql", (".sql",), "sql"),
    "shell": LanguageSpec("shell", "Shell / Bash", ".sh", (".sh", ".bash", ".zsh"), "shell"),
    "yaml": LanguageSpec("yaml", "YAML / Config", ".yml", (".yml", ".yaml", ".env"), "yaml"),
    "other": LanguageSpec(
        "other", "Generic / Other", ".txt", (".txt", ".conf", ".ini", ".cfg"), "plaintext"
    ),
}

_EXT_TO_LANG: dict[str, str] = {
    ext: spec.id for spec in SUPPORTED_LANGUAGES.values() for ext in spec.extensions
}


def resolve_language(
    language: str, filename: str = "", source_code: str = ""
) -> LanguageSpec | None:
    """Resolve an explicit or 'auto' language to a LanguageSpec, or None if unsupported."""
    lang = language.lower().strip()
    if lang == "auto":
        ext = Path(filename.strip()).suffix.lower() if filename else ""
        if ext in _EXT_TO_LANG:
            return SUPPORTED_LANGUAGES[_EXT_TO_LANG[ext]]
        return SUPPORTED_LANGUAGES[_sniff_language(source_code)]
    return SUPPORTED_LANGUAGES.get(lang)


def _sniff_language(code: str) -> str:
    """Lightweight deterministic heuristic when language='auto' and no extension is given."""
    sample = code[:4000]
    if "def " in sample and ("import " in sample or "from " in sample):
        return "python"
    if "package main" in sample or "func main(" in sample or ":= " in sample:
        return "go"
    if "public class " in sample or "System.out." in sample:
        return "java"
    if "#include <" in sample or "printf(" in sample or "std::" in sample:
        return "cpp" if "std::" in sample or "iostream" in sample else "c"
    if "<?php" in sample or "$_GET" in sample or "$_POST" in sample:
        return "php"
    if "fn main(" in sample or "let mut " in sample:
        return "rust"
    if "using System;" in sample or "namespace " in sample:
        return "csharp"
    if "const " in sample or "let " in sample or "require(" in sample or "=>" in sample:
        return "typescript" if ": string" in sample or "interface " in sample else "javascript"
    if sample.lstrip().startswith("#!/bin/"):
        return "shell"
    if "SELECT " in sample.upper() and " FROM " in sample.upper():
        return "sql"
    return "other"
