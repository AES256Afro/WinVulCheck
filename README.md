# WinVulCheck

Checks one Windows PC for known vulnerabilities, virus detections, signs of malware and weak settings, and writes a report that says what to do about each.

Python 3.8 or newer, standard library only. Nothing to install. (The optional Claude choice in the window's AI help tab needs `pip install anthropic` when run from source; the exe includes it.)

## Run it

```powershell
python winvulnscan.py
```

The first run downloads the NVD CVE feeds (about 250 MB) and builds `data\cvedb.sqlite` (about 245 MB); that takes a few minutes. Later runs fetch only the small "modified" feed, at most every 6 hours, and finish in under a minute.

Other ways to run it:

| Command | What it does |
|---|---|
| `python winvulnscan.py --demo` | Sample run on a bundled outdated PC and 92 real CVE records. No network, any OS. |
| `python winvulnscan.py --scan quick` | Also starts a Microsoft Defender quick scan and waits for it. `full` and `custom --scan-path FOLDER` work the same way. |
| `python winvulnscan.py --no-network` | Uses the CVE data already on disk. |
| `python winvulnscan.py --open` | Opens the HTML report when done. |
| `python winvulnscan.py --snapshot-out pc.json` | Saves the software inventory; `--inventory pc.json` checks it later or on another machine. |
| `python winvulnscan.py --skip malware` | Leaves a part out (`vulnerabilities`, `virus`, `malware`, `hardening`). |
| `python winvulnscan.py --clam` | Second opinion from ClamAV, if `clamscan.exe` is installed. |
| `python winvulnscan.py --vt-key KEY` | Looks up the SHA-256 of flagged files on VirusTotal (or set `VT_API_KEY`). Only hashes are sent. |

Run it from an elevated prompt to also read Defender exclusions and WMI event subscriptions. Everything else works as a normal user.

Exit code: 0 nothing urgent, 2 something urgent (a critical or actively exploited CVE, an unresolved virus detection, or a critical or high malware lead), 1 the run failed.

## The window

Four ways to open it:

- Scoop, from the [AES256Afro bucket](https://github.com/AES256Afro/scoop-bucket). It adds a Start menu shortcut, and `scoop update winvulcheck` picks up later releases:

  ```powershell
  scoop bucket add aes256afro https://github.com/AES256Afro/scoop-bucket
  scoop install aes256afro/winvulcheck
  ```

- `WinVulCheck.exe` from the [GitHub release](https://github.com/AES256Afro/WinVulCheck/releases/latest): one file, no Python needed. Its CVE database and reports live in `%LOCALAPPDATA%\WinVulCheck` (the first check downloads about 250 MB there).
- Double-click `WinVulCheck.pyw` in this folder, or run `pythonw WinVulCheck.pyw`. Database and reports stay in `data\` and `reports\` here.
- Build the exe yourself (needs `pip install pyinstaller`): `python -m PyInstaller --noconfirm WinVulCheck.spec`, output in `dist\`.

The left side picks what to check: the four parts, whether to start a Defender scan (none, quick, full or one folder), whether to download CVE updates first, and an optional VirusTotal key. "Run check" scans this PC; "Try it on sample data" runs the demo into `reports\sample`.

The right side has five tabs:

- Summary: one card per part, the "do these first" list, and buttons for the HTML report, the fix script (opened in Notepad, never run), the reports folder, and "Copy all updates as one command".
- Fix plan: programs grouped by how they update (winget, Windows Update, by hand). Select one for its steps and four buttons: "Copy command", "Run in PowerShell", "Open ..." and "Explain (AI)". Below that, a Commands list with Copy and Run per program, and at the bottom one command that runs every winget update in a row, with "Copy all" and "Run all as admin".
- Other findings: antivirus detections, malware leads and setting changes, each with why it matters, how to change it, "Run fix", "Open ..." and "Explain (AI)".
- Progress: the same lines the command line prints.
- AI help: optional model help, below.

On start the window shows the last report. "Restart as administrator" reopens it elevated so Defender exclusions and WMI subscriptions can be read. The window writes the same four files as the command line.

### The update commands

Each winget command carries `--silent --accept-package-agreements --accept-source-agreements --disable-interactivity`, so it runs to the end without asking anything. winget upgrades one package per call, so the combined command is the calls joined with `;` inside `powershell -NoProfile -Command "..."`: the same line works pasted into PowerShell or Command Prompt, and one failed package does not stop the rest. Run it from an administrator window to avoid a permission prompt per program. Open programs may be closed while they update. The HTML report has the same commands, each with a Copy button.

### Run and Open buttons

Run never starts anything until you have seen it. It shows the exact command(s) and any caution, then opens a new PowerShell window that prints each command before running it and stays open so you can read the result. Press Run check afterwards to confirm the fix.

| Where | Run | Open |
|---|---|---|
| A program with a winget id | its winget update, in a normal window (winget asks for permission per installer if it needs to) | the vendor's site when the steps name one ("from python.org"), else the first CVE on nvd.nist.gov |
| Windows itself | none | Settings > Windows Update |
| A program matched by name only | none: check the match first | the first CVE on nvd.nist.gov |
| Run all as admin | every winget update, in one administrator window (one permission prompt) | |
| A setting | its PowerShell command(s), in an administrator window, except changes under HKCU, which run as you | the Settings page, Windows Security page or control panel where it is changed by hand |
| A virus detection | none | Windows Security, Virus & threat protection |
| A malware lead | none: deciding needs a person | Explorer with the file selected (nothing is opened or run), or Startup apps |

The script goes to PowerShell with `-EncodedCommand`, so no quoting can break it and no file is written (very long scripts fall back to a `.ps1` in `%TEMP%\WinVulCheck`).

### AI help (optional)

Every check above runs without a model. The AI help tab adds two jobs a model can help with, and checks what it says before using it.

**Mapping a program the product map does not know.** The tab lists the installed programs that are outside the product map (orange ones already match CVE records by name only). Select one and press "Suggest mapping":

1. The window searches the local CVE database for product names that share a word with the program (about 0.2 seconds).
2. The model gets only those names and picks the ones that are this exact program, plus a winget id if it knows one.
3. A name the model was not offered is dropped. The winget id is kept only if `winget show --id <id> --exact` finds it.
4. Nothing is saved until you press "Save mapping".

Saved mappings go to `data\user_products.json`, and every later check uses them, from the window and from the command line. The program is then compared by version like a built-in product and gets an update command. When the built-in map and a saved mapping both match a program, the built-in one wins. "Open saved mappings" opens the file in Notepad to review or delete entries.

**Explain.** "Explain (AI)" on the Fix plan and Other findings tabs sends the facts of the selected row and asks for a plain-language explanation, which opens in its own window. For a program, the facts are its versions, CVE ids, severities, the first 300 characters of each CVE description, and the suggested fix.

Providers:

| Choice | Talks to | Key |
|---|---|---|
| Local model | LM Studio (`http://127.0.0.1:1234`) or Ollama (`http://127.0.0.1:11434`). "Find local servers" looks for both. | none |
| OpenAI-style API | Any server with OpenAI's `/v1/chat/completions`: OpenAI, OpenRouter, Groq, a model server on your network. | required |
| Claude API | Anthropic's API through the `anthropic` package. Default model `claude-opus-5-5`; "Load models" lists the rest. | pasted in the tab, or `ANTHROPIC_API_KEY`, or a profile from `ant auth login` |

What leaves the PC:

- With a local model, nothing.
- With a hosted API, only the program's name, version and publisher and the candidate CVE names (mapping), or the row's facts (Explain). Your user folder path and the computer name are replaced before sending.
- The inventory, the reports and file contents are never sent.

A pasted key is stored only when "Remember" is ticked. It goes in `data\ai_settings.json`, encrypted with Windows DPAPI, so only the same Windows user on the same PC can read it back.

Claude requests to Opus 5.5 and the other models that support it ask for the server-side fallback: if the model declines (security text sometimes trips a safety filter), the API retries on a fallback model within the same call.

Local answers are streamed, and the status bar counts tokens while the model reasons. Models that reason before answering (Qwen 3, DeepSeek R1) can take one to several minutes per question on a desktop GPU; their reasoning is left out of the answer.

## What you get

Each run writes four files to `reports\`:

- `report-<time>.html`: the report. Summary, "do these first" list, fix plan, fix matrix, virus scan, malware scan, suggested system changes, coverage, limits.
- `report-<time>.json`: the same data for scripts.
- `report-<time>.csv`: the fix matrix as a spreadsheet.
- `fix-plan-<time>.ps1`: a PowerShell script. Part 1 runs `winget upgrade` for every vulnerable program that winget manages and opens Windows Update when Windows itself is behind. Part 2 lists the setting changes, all commented out, to enable one at a time.

## The five parts

**CVE collection** (`wvs/cve_fetcher.py`). Downloads the NVD JSON 2.0 yearly feeds and the "modified" feed, verifies each against its published SHA-256, and keeps the records that can apply to Windows software in SQLite, indexed by product. No API key and no rate limit, because it never calls the NVD search API. A failed or altered download is rolled back.

**Matching** (`wvs/matcher.py`). Reads installed programs from the registry uninstall keys and compares each version with the CVE ranges.
- About 100 common products are in a product map that knows how NVD and the vendor name them, where the real version is (Python and .NET hide it in the display name), and which winget package updates them.
- Records reviewed by NVD are evaluated the way NVD defines them, including "application X on operating system Y".
- Records NVD has not reviewed yet (60% of 2026) are evaluated on the vendor's own ranges. Mozilla, Chrome, Node.js, Git and Microsoft each write those differently; the rules are in `affected_status()`.
- Windows itself is matched by release and full build number.
- Programs outside the product map are matched by name and publisher. Those results are listed apart as "possible matches" and are not counted, because a name can collide. A mapping approved in the AI help tab (`data\user_products.json`) adds such a program to the map.

**Fix matrix** (`wvs/fix_matrix.py`). One row per CVE with severity, CVSS, the vulnerable range, the fixed version and the action. Exploited CVEs (CISA KEV) come first. The fix plan groups the same data per product, since one update usually closes many CVEs.

**Virus scan** (`wvs/virus_scan.py`). Reports Microsoft Defender's state and detection history, can start a Defender scan, and flags detections that were never cleaned and whose file still exists. It does not carry its own signatures: Defender's are better than anything a script could ship.

**Malware scan** (`wvs/malware_scan.py`). Looks for traces instead of signatures: processes posing as system binaries, unsigned programs running from Temp, Run keys, Startup folders, scheduled tasks, services, Winlogon and debugger hijacks, WMI subscriptions, hosts-file redirects, proxies, Defender policies and exclusions, ransom notes, mass-renamed documents, and disguised files in Downloads, Desktop, Temp and Public. Put known-bad SHA-256 hashes in `data\iocs.json` to have them looked for.

**Suggested system changes** (`wvs/hardening.py`). About 35 checks (antivirus, firewall, Remote Desktop, SMBv1, UAC, accounts, password policy, Windows Update, end of servicing, disk encryption, Secure Boot and more), each with the reason, the clicks and the command.

## Limits

- Only software that records a version in the registry is checked. Portable programs, browser extensions, drivers, firmware and Store apps are not.
- Microsoft 365, Steam and the Visual C++ runtimes have no version ranges that can be compared. The report lists them as not comparable.
- A Windows CVE with no fixed build on record counts as fixed once an update was installed after its publication date.
- "All versions" records with no fixed version that are older than a year are left out; they nearly always lack data.
- Microsoft files some .NET SDK versions under the runtime's name. Ranges whose patch number is 100 or higher are skipped for runtimes.
- The malware scan is heuristic. It can miss hidden malware and it flags developer tools that run unsigned from Temp.
- The winget lookup takes about 20 seconds and only runs when something needs updating.

## Tests

```powershell
python -m unittest discover -s tests
```

66 tests, no network or Windows state needed. The model client tests talk to a fake server on 127.0.0.1; the DPAPI test runs only on Windows.

## Layout

```
winvulnscan.py        command line
WinVulCheck.pyw       desktop window (wvs/gui.py, tkinter)
WinVulCheck.spec      PyInstaller build of the window
wvs/inventory.py      Windows version, installed programs, installed updates
wvs/cve_fetcher.py    NVD feeds, SQLite store
wvs/matcher.py        product map and matching rules
wvs/versioncmp.py     version comparison, CPE parsing
wvs/fix_matrix.py     fix matrix, fix plan, fix script
wvs/actions.py        what the window's Run and Open buttons do
wvs/virus_scan.py     Defender and ClamAV
wvs/malware_scan.py   heuristic malware checks
wvs/hardening.py      setting checks
wvs/report.py         HTML, JSON, CSV
wvs/gui.py            desktop window
wvs/gui_ai.py         the window's AI help tab and Explain pop-up
wvs/ai.py             model clients, mapping suggestions, key storage
wvs/demo_cves.json    sample CVE records for --demo
data/iocs.json        your own known-bad hashes
tests/test_wvs.py     tests
```

## License

MIT. See [LICENSE](LICENSE).
