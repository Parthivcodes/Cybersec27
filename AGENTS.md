# Working on SentinelFlow

Read [PROJECT_CONTEXT.md](PROJECT_CONTEXT.md) for the P15 brief, audit baseline, design references and proposed roadmap. Check README.md and WALKTHROUGH.md against current code. The team approved the UI phase. Backend and model training are deferred to a later request.

## Collaboration

- Start with `git status --short --branch`, `git remote -v` and `git log -5 --oneline`. Work in the Cybersec27 clone. Preserve teammates' edits, including uncommitted work. Prefer a focused feature branch for substantial approved changes.
- Keep changes scoped. Explain migration costs before replacing the Python server, SSE, SQLite or browser frontend. Preserve existing routes, replay controls, blind reveal, evidence, history, uploads, performance reporting and printing.
- Review the diff and report tests, measurements and limitations. Update PROJECT_CONTEXT.md when decisions, contracts or verified results change. Keep generated datasets, models, SQLite history, secrets and private conversation exports out of Git. Commit or push only when authorized.

## P15 boundaries

- Use read-only simulated or authorized passive metadata. Never contact observed endpoints, initiate probes or handshakes, decrypt payloads or send actions back into the monitored environment. Dataset acquisition is a separate setup step.
- Keep incremental replay and offline file inference clearly identified. Preserve timestamp, flow ID, class, entity, severity, score and evidence. Distinguish replay seconds from wall time and fitted scores from calibrated probabilities. An outlier alone does not establish an attack.
- Report benchmarks with workload, hardware/runtime, sample size and timing boundaries. Check benign false positives and per-class recall alongside speed. Keep independent validation separate from same-capture holdouts.

## Local verification

Use Python 3.12 for the full workflow. On Windows, if python resolves to the Store alias, use `uv venv --python 3.12` in a fresh copy and invoke `.\.venv\Scripts\python.exe` in place of python below. Run commands from the repository root. The standard replay needs no third-party packages.

```text
python -m unittest discover -s tests -v
python benchmark.py
python app.py
```

The HTTP tests save replay history and may evict older entries. Use an isolated copy when preserving a database. Open http://127.0.0.1:8787/ and check normal, all six positives, blind reveal, stop/restart, evidence and history. Test desktop and narrow layouts, keyboard access and reduced motion for UI changes.

For file analysis, use a disposable environment for retraining. The downloader retrieves about 212 MB. Training replaces data/model.joblib and writes evaluation.json to the working directory. Load only locally trained, trusted artifacts.

```text
python -m pip install -r requirements.txt
python download.py
python analysis_engine.py
```

Verify CSV and JSON, invalid rows, missing models, /history and /performance. Compare metrics to the relevant split and flag any regression. A healthy HTTP endpoint alone cannot confirm inference readiness.
For frontend edits, update web/src or the HTML files and rebuild from web with npm run build. Use npm ci first on a fresh checkout. Keep the offline bundles and license notices current. Check both WebGL and reduced-motion or fallback views.
