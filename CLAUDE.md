# Púca

Round Tower's open-source, OWASP-mapped white-hat security testing kit.
Named after the Irish folklore shapeshifter. MIT. Public: github.com/Round-Tower/puca.

## The one rule
Every dynamic test is gated on `scope.yaml` and fails closed — `puca.scope`
raises unless the exact target is authorized. Production systems are never in
scope; staging is the only ground. No engagement data (scope.yaml, reports/,
.env, secrets) is ever committed — the self-contained `.gitignore` enforces it.
Secrets/tokens are never printed.
The gate needs the exact host, a date `window` (start/end) and
`authorization: true`, or it raises (`puca/scope.py`).
Engagement memory (targets, findings) goes in `.claude/project-memory.private.md`
(gitignored), never in `project-memory.md`.

## Shape
- `puca/` — package. `scope.py` (the gate), `http.py` (the ONLY network egress:
  scope-gated + rate-limited `Sender`), `cli.py`.
- Modules: `webhook/`, `ssrf/`, `timing/`, `mcp/`, `access/` (IDOR), `sca/`, `llm/`,
  `massassign/`.
- `mcp/probe.py` scans capabilities by whole word (`CAPABILITIES` + `_has_word`):
  extend the taxonomy, never add substring markers (they false-positive).
- `report/owasp.py` (Finding + OWASP catalogues) + `report/html.py`
  (accessible, MurphySig-signed report; built with the frontend-design skill).
  Dyslexia-first: severity shows three ways (word + colour + rule), never colour
  alone, and no redundant ordinal numbering.
- `docker/` — disposable Kali box. It runs in Docker's Linux VM on macOS, where
  host networking and raw sockets are limited.
- Skill lives at `~/.claude/skills/puca/`.

## Workflow
TDD (tests-first, in `tests/`). MurphySig Review-on-Touch on signed
files. Findings from real engagements go to tickets, never into this repo.
- Confirm a finding by reading the code first, then an adversarial pass that
  tries to refute it, before it goes in a report.
- Editable install depends on `[tool.setuptools.packages.find] include = ["puca*"]`
  in `pyproject.toml`; without it setuptools trips on `docker/`.
- A `Review:` must anchor to its signed block exactly; a leading-space mismatch
  fails silently. Fix the anchor rather than reaching for `SIG_SKIP`.
- Keep scripted edits to the smallest unique span: an anchor-to-end-of-function
  replace once swallowed neighbouring defs.
