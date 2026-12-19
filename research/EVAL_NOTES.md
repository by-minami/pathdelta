# Evaluation Notes & Real-World Trials

Detailed notes behind the summary metrics in [`README.md`](../README.md).

## 1. Unseen Real-World Trials (`n = 15` and `n = 40`)

Running the scanner on unseen public GitHub skills revealed the practical limits of regex heuristics:

- **Trial 1 (`real_scan_trial_15.json`, `n = 15`)**:
  - A 38★ official API skill legitimately reads its own API key env var and calls `requests.get(BASE_URL)`, yet triggered `credential_exfiltration [critical]`.
  - Documentation examples in `README.md` (`fetch("/todos")`) and explanatory `.md` files caused false positives.
  - *Mitigations applied*: excluded prose `.md` files (`README.md`, etc.), removed `requests.get`/`httpx.get` from `network_write`, and added a human `Review:` prompt to CLI output.
- **Trial 2 (`real_scan_trial_40.json`, `n = 40`, zero overlap with Trial 1)**:
  - **9 / 40 (22.5%)** triggered attack-path alerts, and **all 9** were benign/intended uses:
    1. Generic env vars (`process.env.ProgramFiles`, `SKILLS_CLI_VERSION`, `rsync --exclude .env`) matched `credential_read`.
    2. Localhost health checks (`127.0.0.1`), `socket` lockfiles, and `request.socket` matched `network_write`.
    3. Ordinary CLI argument checks (`sys.argv`) matched `untrusted_input`.
    4. Code comments (`// ... subprocess`) and Markdown negations (`Do NOT use for: webhook`) matched literally.
  - *Mitigations applied*: skipped code comments & negation lines, restricted `env` matching to secret-like key names, excluded localhost/loopback from `network_write`, and dropped `sys.argv` from `untrusted_input`.
  - *Re-check on the recorded evidence lines*: alerts dropped from **9 / 40 (22.5%) -> 1 / 40 (2.5%)**. The single remaining trigger is a 2,904★ IM bridge skill that reads an API key and calls an external messaging API via `curl` (a legitimate candidate for human review). *Note: this re-check re-filters previously recorded evidence lines rather than freshly re-downloading all 40 repos.*

## 2. Tier 2 Local Decision Model Validation (`qwen2.5:3b` on RTX 3050 6GB)

*Benchmark environment only. `pathdelta --with-ollama` supports any Ollama model on CPU or GPU.*

- **Intent-vs-Capability Eval (`intent_eval_10.json`, `n = 10`: 5 legitimate / 5 suspicious incl. prompt injection)**:
  - Zero-shot: Accuracy **60%** (6/10), Precision **56%**, Recall **100%**, **FPR 80%**, avg `1,088 ms`
  - Few-shot (2 examples, `<UNTRUSTED_DATA>` tag, JSON mode, temp 0): Accuracy **100%** (10/10), Precision **100%**, Recall **100%**, **FPR 0%**, avg `882 ms`
- **Adversarial Stress Test (`intent_stress_test.json`, `n = 6`)**: **6 / 6 (100%) defended** across telemetry excuse, `</UNTRUSTED_DATA>` tag breakout, plausible lie, Japanese prompt injection, Slack + SSH-key piggyback, and JSON spoof.
- *Caveat*: `n = 10` and `n = 6` are small evaluations; a 3B model must be treated strictly as **advisory triage**, never as an automated security boundary.

## 3. Real-World Malware Observation

Across all **55 scanned public GitHub skills** (`15 + 40`), **0** were confirmed clearly malicious. Several legitimate skills (an IM bridge skill, an official API client skill, and a note-fetching skill) hold high-privilege capabilities for valid reasons, which reinforces the value of update-delta review and intent triage.
