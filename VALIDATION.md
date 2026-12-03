# Validation records

The current requirement-by-requirement checklist, runtime diagnoses, scan IDs, Docker isolation observations, regression results, and remaining limitations are maintained in [VALIDATION_REPORT.md](VALIDATION_REPORT.md).

Reproducible local checks:

```powershell
python -m pytest -q
cd gui
npm test
npm run build
npm audit
cd ..
python validation/docker_runtime_e2e.py
python validation/docker_agent_scan_e2e.py
```

`validation/evidence/` contains retained test logs and result summaries. Browser screenshots are in `validation/screenshots/`. Some environment-specific checks require Ollama/models, Docker Desktop in Linux-container mode, or external registry/API credentials; their actual status is listed in the detailed report.
