# Demo: "New issue introduced" catch

Use this as a deliberately BAD fix to prove verification is real.
For the finding at `/calc` (eval), apply a "fix" that swaps `eval(expr)` for `exec(expr)`:

```diff
-    return str(eval(expr))
+    exec(expr)
+    return "ok"
```
Expected verdict from TrustPatch: the original `eval` finding is gone, but an `exec` finding
(Bandit B102, CWE-78/95) appears => `new_issue_introduced`.
Also try adding `os.system(expr)` for a second variant (B605/B607).
