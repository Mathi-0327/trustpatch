"""Deterministic offline explanations and human-impact templates (docs/08 §8 & docs/09)."""

from dataclasses import dataclass

from app.domain.enums import Source
from app.domain.models import ExplanationData, ImpactData, NormalisedFinding


@dataclass(frozen=True, slots=True)
class TemplateEntry:
    """Plain-language explanation and human-impact narrative for a rule family."""

    what: str
    why_it_matters: str
    how_exploited: str
    how_to_fix: str
    who_is_affected: list[str]
    impact_level: str
    impact_story: str


_TEMPLATES_BY_KEY: dict[str, TemplateEntry] = {
    "CWE-89": TemplateEntry(
        what="This line builds a database query by gluing user text directly into the SQL string.",
        why_it_matters=(
            "The database cannot tell your query structure apart from user input, "
            "so typed text can alter the database command itself."
        ),
        how_exploited=(
            "An attacker enters crafted characters into the search or form field to make the "
            "query return hidden rows or modify records."
        ),
        how_to_fix=(
            "Use a parameterised query: keep the SQL string fixed with placeholders like '?' "
            "and pass user values as a separate tuple."
        ),
        who_is_affected=["users", "accounts", "reputation"],
        impact_level="high",
        impact_story=(
            "Anyone who can type into this input could read or alter every user's stored data."
        ),
    ),
    "CWE-78": TemplateEntry(
        what="This line passes dynamic input into a system shell command.",
        why_it_matters=(
            "When shell=True or os.system is used, special characters in user input are "
            "interpreted as extra operating-system commands."
        ),
        how_exploited=(
            "An attacker supplies command separators inside the input field to run arbitrary "
            "programs on your server."
        ),
        how_to_fix=(
            "Pass the command and its arguments as a Python list with shell=False, and validate "
            "any user-supplied values against an allow-list."
        ),
        who_is_affected=["infrastructure", "users", "accounts"],
        impact_level="critical",
        impact_story=(
            "An attacker could take full control of the server hosting this application."
        ),
    ),
    "B307": TemplateEntry(
        what="This line calls eval() on data that may come from a user or external source.",
        why_it_matters=(
            "eval() executes any valid Python expression, not just simple math or data, "
            "turning input directly into running code."
        ),
        how_exploited=(
            "An attacker sends a Python expression that calls system or file functions instead "
            "of a harmless number or formula."
        ),
        how_to_fix=(
            "Replace eval() with ast.literal_eval() for safe data literals, or use a dedicated "
            "math parser if arithmetic is needed."
        ),
        who_is_affected=["infrastructure", "accounts"],
        impact_level="high",
        impact_story=(
            "Anyone who sends input to this endpoint could run arbitrary Python code on the server."
        ),
    ),
    "B102": TemplateEntry(
        what="This line calls exec() to run dynamically constructed Python code.",
        why_it_matters=(
            "exec() runs full Python statements with the same permissions as your application, "
            "bypassing normal input boundaries."
        ),
        how_exploited=(
            "An attacker supplies Python statements in the input to read secrets, modify files, "
            "or open remote connections."
        ),
        how_to_fix=(
            "Remove exec() completely and use explicit functions, lookup tables, or safe data "
            "parsers like ast.literal_eval() or json.loads()."
        ),
        who_is_affected=["infrastructure", "accounts"],
        impact_level="high",
        impact_story=(
            "An attacker could execute arbitrary Python statements inside your running application."
        ),
    ),
    "B301": TemplateEntry(
        what="This code deserializes untrusted bytes using Python's pickle module.",
        why_it_matters=(
            "The pickle format can instruct Python to import modules and call functions during "
            "loading, before your code even inspects the object."
        ),
        how_exploited=(
            "An attacker posts a crafted pickle payload that triggers code execution as soon as "
            "pickle.loads() reads it."
        ),
        how_to_fix=(
            "Use a data-only format such as JSON (json.loads) for untrusted data, which never "
            "constructs arbitrary Python objects."
        ),
        who_is_affected=["infrastructure", "users"],
        impact_level="high",
        impact_story=(
            "Anyone who can send data to this endpoint could execute code on your server."
        ),
    ),
    "B403": TemplateEntry(
        what="This file imports Python's pickle module, which is unsafe for untrusted data.",
        why_it_matters=(
            "Keeping pickle available makes it easy for code paths to load attacker-controlled "
            "bytes that execute arbitrary code."
        ),
        how_exploited=(
            "An attacker sends a crafted binary payload to any endpoint calling pickle.load or "
            "pickle.loads to trigger code execution."
        ),
        how_to_fix=(
            "Remove the pickle import and switch data serialization to json or another safe format."
        ),
        who_is_affected=["infrastructure", "users"],
        impact_level="high",
        impact_story=(
            "An attacker could gain code execution if untrusted input reaches a pickle loader."
        ),
    ),
    "B506": TemplateEntry(
        what="This line parses YAML using yaml.load() without specifying a safe loader.",
        why_it_matters=(
            "Default or full YAML loaders support special tags that instantiate arbitrary Python "
            "objects during parsing."
        ),
        how_exploited=(
            "An attacker uploads a YAML document containing Python object tags that execute "
            "commands when parsed."
        ),
        how_to_fix=(
            "Replace yaml.load(...) with yaml.safe_load(...) so only standard YAML types like "
            "lists, dicts, strings, and numbers are allowed."
        ),
        who_is_affected=["infrastructure", "accounts"],
        impact_level="high",
        impact_story=(
            "Anyone who can submit configuration data could run arbitrary code during YAML parsing."
        ),
    ),
    "CWE-327": TemplateEntry(
        what="This line hashes sensitive data using a weak algorithm (MD5 or SHA-1).",
        why_it_matters=(
            "MD5 and SHA-1 are outdated and extremely fast to compute, allowing modern hardware "
            "to guess billions of passwords per second."
        ),
        how_exploited=(
            "If password hashes leak, an attacker cracks weak and common passwords offline in "
            "seconds using precomputed tables or GPUs."
        ),
        how_to_fix=(
            "Use a slow, salted password hashing function such as Argon2id, bcrypt, or "
            "hashlib.pbkdf2_hmac with SHA-256 and a random salt."
        ),
        who_is_affected=["users", "accounts", "reputation"],
        impact_level="high",
        impact_story=("An attacker who obtains the database could quickly recover user passwords."),
    ),
    "CWE-330": TemplateEntry(
        what="This line uses Python's standard random module, which is predictable.",
        why_it_matters=(
            "The random module is designed for simulations and games; observing a few outputs "
            "allows an attacker to predict future values."
        ),
        how_exploited=(
            "An attacker guesses password-reset codes or session tokens by reconstructing the "
            "internal random sequence or brute-forcing small ranges."
        ),
        how_to_fix=(
            "Use Python's secrets module (such as secrets.token_urlsafe(32)) which draws from "
            "the operating system's cryptographic random source."
        ),
        who_is_affected=["users", "accounts"],
        impact_level="medium",
        impact_story=(
            "An attacker could predict reset codes or tokens and break into other user accounts."
        ),
    ),
    "CWE-798": TemplateEntry(
        what="A secret, API key, or password is written directly inside the source code.",
        why_it_matters=(
            "Anyone who reads the repository, build logs, or packaged app gains immediate access "
            "to the credential, and rotating it requires changing code."
        ),
        how_exploited=(
            "An attacker scans public commits, backups, or error dumps to steal the key and "
            "impersonate your service or incur billing charges."
        ),
        how_to_fix=(
            "Move the credential to an environment variable (os.environ.get(...)) or a secrets "
            "manager, and rotate the exposed key immediately."
        ),
        who_is_affected=["accounts", "money", "infrastructure", "reputation"],
        impact_level="critical",
        impact_story=(
            "Anyone who sees this source file could steal the credential and access your systems."
        ),
    ),
    "CWE-295": TemplateEntry(
        what="This network request disables TLS certificate verification (verify=False).",
        why_it_matters=(
            "Without certificate checks, your app cannot verify it is talking to the real "
            "server instead of an imposter on the network."
        ),
        how_exploited=(
            "An attacker on the same Wi-Fi or network path intercepts and alters the encrypted "
            "traffic silently (man-in-the-middle)."
        ),
        how_to_fix=(
            "Remove verify=False (or set verify=True) and ensure a valid timeout is configured."
        ),
        who_is_affected=["users", "accounts", "money"],
        impact_level="high",
        impact_story=(
            "An attacker on the network could read or tamper with sensitive data in this request."
        ),
    ),
    "CWE-400": TemplateEntry(
        what="This HTTP request has no timeout configured.",
        why_it_matters=(
            "If the remote server hangs or responds slowly, your application worker stays stuck "
            "indefinitely waiting for a reply."
        ),
        how_exploited=(
            "An attacker triggers repeated slow external requests to exhaust all server workers "
            "and take the site offline."
        ),
        how_to_fix="Always pass an explicit timeout argument, such as timeout=10.",
        who_is_affected=["infrastructure", "users"],
        impact_level="low",
        impact_story=(
            "An attacker could slow down or freeze the service by tying up all server workers."
        ),
    ),
    "CWE-489": TemplateEntry(
        what="The Flask server is configured to run with debug=True.",
        why_it_matters=(
            "Flask's debug mode exposes stack traces and an interactive web debugger that allows "
            "executing Python code on errors."
        ),
        how_exploited=(
            "An attacker triggers an error in the app and uses the exposed debugger console to "
            "run commands on the server."
        ),
        how_to_fix=(
            "Set debug=False in application entry points and control dev flags via environment."
        ),
        who_is_affected=["infrastructure", "accounts"],
        impact_level="high",
        impact_story=(
            "Anyone who triggers a server error could inspect internal secrets or run code."
        ),
    ),
    "CWE-605": TemplateEntry(
        what="The server binds to 0.0.0.0, listening on every available network interface.",
        why_it_matters=(
            "Binding to all interfaces can accidentally expose an internal or development server "
            "to untrusted networks."
        ),
        how_exploited=(
            "An attacker on a shared or public network connects directly to a service meant only "
            "for local testing."
        ),
        how_to_fix=(
            "Bind to 127.0.0.1 for local development, or enforce reverse-proxy and firewall rules "
            "in production."
        ),
        who_is_affected=["infrastructure"],
        impact_level="medium",
        impact_story=(
            "Anyone on the local network could reach this service without passing through a proxy."
        ),
    ),
    "CWE-22": TemplateEntry(
        what="User input is joined directly into a file path passed to open().",
        why_it_matters=(
            "Without stripping directory segments, path sequences like '../' let users escape the "
            "intended folder and read other files."
        ),
        how_exploited=(
            "An attacker requests a filename containing parent-directory markers to download "
            "configuration files or application source code."
        ),
        how_to_fix=(
            "Strip directory names with os.path.basename(name) or resolve the path and verify it "
            "stays inside the intended base directory."
        ),
        who_is_affected=["infrastructure", "accounts", "users"],
        impact_level="high",
        impact_story=(
            "Anyone using this download route could read sensitive files outside the target folder."
        ),
    ),
    "CWE-79": TemplateEntry(
        what="User input is concatenated directly into a dynamically rendered HTML template.",
        why_it_matters=(
            "Text joined before template rendering is treated as raw template syntax and HTML, "
            "allowing both server template injection and cross-site scripting."
        ),
        how_exploited=(
            "An attacker sends HTML script tags or template expressions that run in victims' "
            "browsers or leak server data."
        ),
        how_to_fix=(
            "Use a static template string with Jinja placeholders like {{ name }} and pass user "
            "values as keyword arguments so auto-escaping protects them."
        ),
        who_is_affected=["users", "accounts", "infrastructure"],
        impact_level="high",
        impact_story=(
            "An attacker could run scripts in other users' browsers or probe server templates."
        ),
    ),
    "B404": TemplateEntry(
        what="This line imports Python's subprocess module for running external commands.",
        why_it_matters=(
            "While subprocess can be used safely with list arguments and shell=False, it needs "
            "careful review so user input never reaches a shell."
        ),
        how_exploited=(
            "If future edits pass untrusted strings or shell=True to subprocess, attackers could "
            "inject operating-system commands."
        ),
        how_to_fix=(
            "Keep shell=False, pass arguments as a list, and validate inputs with allow-lists."
        ),
        who_is_affected=["infrastructure"],
        impact_level="low",
        impact_story=(
            "An attacker could abuse subprocess calls if untrusted strings or shell=True appear."
        ),
    ),
    "CWE-390": TemplateEntry(
        what="A bare 'except:' clause catches and silently ignores all errors.",
        why_it_matters=(
            "Swallowing unexpected failures hides security checks that fail, masks bugs, and even "
            "catches system interrupts."
        ),
        how_exploited=(
            "An attacker forces an error in a validation step that is silently ignored, letting "
            "execution continue past the check."
        ),
        how_to_fix="Catch specific exception types and log or handle failures explicitly.",
        who_is_affected=["infrastructure"],
        impact_level="low",
        impact_story=(
            "An attacker could trigger hidden errors that bypass validation checks silently."
        ),
    ),
    "CWE-120": TemplateEntry(
        what=("This line uses an unbounded C/C++ buffer function (gets, strcpy, or sprintf)."),
        why_it_matters=(
            "Functions that do not check destination buffer size can write past the end of "
            "allocated memory (buffer overflow)."
        ),
        how_exploited=(
            "An attacker supplies input longer than the buffer to corrupt adjacent memory, crash "
            "the program, or redirect execution."
        ),
        how_to_fix=(
            "Use bounded alternatives such as fgets(), snprintf(), or strncpy() with explicit "
            "buffer size limits."
        ),
        who_is_affected=["infrastructure", "users"],
        impact_level="high",
        impact_story=("Anyone sending oversized input could crash the process or corrupt memory."),
    ),
    "CWE-119": TemplateEntry(
        what="This block uses 'unsafe', disabling Rust's compile-time memory safety guarantees.",
        why_it_matters=(
            "Inside unsafe blocks, raw pointer dereferences and out-of-bounds access are not "
            "checked by the borrow checker."
        ),
        how_exploited=(
            "If untrusted indices or pointers reach unsafe code, an attacker could trigger memory "
            "corruption or undefined behaviour."
        ),
        how_to_fix=(
            "Replace unsafe blocks with safe Rust abstractions, or document and verify every "
            "bounds/pointer invariant."
        ),
        who_is_affected=["infrastructure"],
        impact_level="medium",
        impact_story=(
            "An attacker could trigger memory corruption if untrusted data hits unsafe code."
        ),
    ),
    "GEN-XSS-001": TemplateEntry(
        what="Untrusted content is written directly to an HTML/DOM sink (such as innerHTML).",
        why_it_matters=(
            "Browsers parse strings written to innerHTML or document.write as live HTML and "
            "executable JavaScript."
        ),
        how_exploited=(
            "An attacker injects script markup that executes inside other users' browser sessions "
            "and steals tokens or actions."
        ),
        how_to_fix="Use textContent / innerText for plain text, or sanitize HTML strictly.",
        who_is_affected=["users", "accounts"],
        impact_level="high",
        impact_story=(
            "Anyone viewing the rendered page could have scripts run in their browser session."
        ),
    ),
    "ERR-BRACKET-001": TemplateEntry(
        what="A parenthesis, square bracket, or curly brace is missing or mismatched here.",
        why_it_matters=(
            "Unbalanced brackets prevent the compiler or interpreter from parsing the code and "
            "can accidentally merge or break surrounding blocks."
        ),
        how_exploited=(
            "Syntax failures crash the program at startup or cause misparsed code blocks that "
            "bypass intended logic."
        ),
        how_to_fix="Add the missing closing bracket or remove the extra unmatched closing bracket.",
        who_is_affected=["infrastructure", "users"],
        impact_level="high",
        impact_story=(
            "Anyone deploying this file will hit a parse failure or broken execution path."
        ),
    ),
    "ERR-STRING-001": TemplateEntry(
        what="A string literal is missing its closing quote character.",
        why_it_matters=(
            "An unterminated string causes syntax failure and can swallow subsequent code lines "
            "into text."
        ),
        how_exploited=(
            "Broken quoting causes immediate runtime/compile failure or unexpected code parsing."
        ),
        how_to_fix="Add the matching closing quote at the end of the string literal.",
        who_is_affected=["infrastructure"],
        impact_level="high",
        impact_story=(
            "Anyone running this file will encounter a syntax error because the string is unclosed."
        ),
    ),
    "ERR-KEYWORD-001": TemplateEntry(
        what="A language keyword or core built-in function name appears to be misspelled.",
        why_it_matters=(
            "Misspelled keywords trigger syntax or name errors and prevent the program from "
            "compiling or running."
        ),
        how_exploited=(
            "Broken control flow or typos can disable error handling or crash the application."
        ),
        how_to_fix="Correct the misspelled keyword to the exact language spelling.",
        who_is_affected=["infrastructure", "users"],
        impact_level="high",
        impact_story=(
            "Anyone running this code will hit a syntax or runtime failure from the typo."
        ),
    ),
    "ERR-SYNTAX-001": TemplateEntry(
        what="This line contains a syntax error that prevents clean parsing.",
        why_it_matters=(
            "Invalid syntax stops compilation/interpretation and blocks reliable security analysis "
            "on surrounding code."
        ),
        how_exploited="Broken syntax causes service downtime or unintended fallback behaviour.",
        how_to_fix=(
            "Fix the syntax error (such as a missing colon or malformed header) on this line."
        ),
        who_is_affected=["infrastructure"],
        impact_level="high",
        impact_story="Anyone running this file will fail at parse time until the syntax is fixed.",
    ),
    "ERR-INDENT-001": TemplateEntry(
        what="Python indentation on this line does not match the surrounding code block.",
        why_it_matters=(
            "In Python, indentation defines block boundaries; wrong indentation raises an error "
            "or shifts statements into the wrong branch."
        ),
        how_exploited=(
            "Statements placed outside an 'if' or authorization block could run unconditionally."
        ),
        how_to_fix="Align indentation consistently using 4 spaces per block level.",
        who_is_affected=["infrastructure", "accounts"],
        impact_level="high",
        impact_story="Anyone running this file will hit an IndentationError or mis-scoped logic.",
    ),
    "ERR-NAME-001": TemplateEntry(
        what="This identifier is used without being imported or defined in scope.",
        why_it_matters=(
            "Calling or referencing an undefined name raises a NameError at runtime (often from "
            "a typo or missing import)."
        ),
        how_exploited=(
            "An attacker triggering this code path can crash the handler with an unhandled error."
        ),
        how_to_fix="Fix the spelling of the identifier or add the missing import/definition.",
        who_is_affected=["infrastructure", "users"],
        impact_level="high",
        impact_story="Anyone triggering this function will cause a runtime crash (NameError).",
    ),
    "ERR-LOGIC-001": TemplateEntry(
        what="Code placed after return, raise, break, or continue can never execute.",
        why_it_matters=(
            "Unreachable code often indicates a misplaced return statement or dead security check."
        ),
        how_exploited=(
            "If validation or cleanup code was placed after an early return, it will be skipped."
        ),
        how_to_fix="Move necessary logic before the return/raise statement or remove dead code.",
        who_is_affected=["infrastructure"],
        impact_level="medium",
        impact_story="An attacker could bypass checks placed accidentally after an early return.",
    ),
}


def explain_with_template(finding: NormalisedFinding) -> tuple[ExplanationData, ImpactData]:
    """Return deterministic, plain-language explanation and human impact for any finding."""
    entry = _TEMPLATES_BY_KEY.get(finding.rule_id) or _TEMPLATES_BY_KEY.get(finding.cwe)
    if entry is None:
        entry = TemplateEntry(
            what=(
                f"Static analysis flagged '{finding.title}' at line {finding.line} ({finding.cwe})."
            ),
            why_it_matters=(
                "This pattern is associated with security weaknesses that can weaken application "
                "safety if untrusted data reaches it."
            ),
            how_exploited=(
                "An attacker could supply unexpected input or exploit the misconfiguration to "
                "affect data confidentiality, integrity, or availability."
            ),
            how_to_fix=(
                "Review the flagged line, validate untrusted inputs, and apply the secure coding "
                f"guidance for {finding.cwe}."
            ),
            who_is_affected=["users", "infrastructure"],
            impact_level=finding.severity.value if finding.severity.value != "info" else "low",
            impact_story=(
                f"An attacker could exploit this {finding.severity.value}-severity weakness if "
                "exposed to untrusted input."
            ),
        )

    explanation = ExplanationData(
        what=entry.what,
        why_it_matters=entry.why_it_matters,
        how_exploited=entry.how_exploited,
        how_to_fix=entry.how_to_fix,
        source=Source.TEMPLATE,
    )
    impact = ImpactData(
        who_is_affected=list(entry.who_is_affected),
        level=entry.impact_level,
        story=entry.impact_story,
    )
    return explanation, impact
