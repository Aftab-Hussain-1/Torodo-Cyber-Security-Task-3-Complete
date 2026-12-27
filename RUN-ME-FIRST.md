# Start here — completed Task 3 solution

## Open in VS Code

1. Extract `torodo-cyber-security-task-3-SOLVED.zip`.
2. Open the extracted `torodo-cyber-security-task-3` folder in VS Code.
3. Open **Terminal → New Terminal**. Make sure the terminal is in the folder containing `logs/`, `network/`, `starter/` and `tools/`.
4. Check Python: `python --version` (Python 3.9+).

## Run the completed project

```powershell
python starter/test_dnshunt.py -v
python analysis/run_hunt.py
python tools/check_hunt.py findings.csv blocklist.txt
```

Expected results:

- Starter tests: **8 passed, 0 failed**.
- Hunt script: generates/refreshes `findings.csv`, `blocklist.txt`, `detections.md` and `analysis/metrics.json`.
- Submission checker: **18 PASS, 0 FAIL**.

## Important

- The project is designed for offline analysis. Do not browse, resolve, ping, scan or upload any domain/IP from the logs.
- `analysis/run_hunt.py` decodes the DNS transfer in memory only. It does not save the recovered passenger booking CSV.
- `HUNT-REPORT.md` contains the written findings and recommendations. Read it before submitting.
- This is a completed training analysis of synthetic data. Review the evidence and understand the results before claiming the work as your own.
