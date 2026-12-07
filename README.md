# WinVulCheck

Checks one Windows PC for known vulnerabilities, virus detections, signs of malware and weak settings, and writes a report that says what to do about each.

Python 3.8 or newer, standard library only. Nothing to install.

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

Three ways to open it:

- `WinVulCheck.exe` from the GitHub release: one file, no Python needed. Its CVE database and reports live in `%LOCALAPPDATA%\WinVulCheck` (the first check downloads about 250 MB there).
- Double-click `WinVulCheck.pyw` in this folder, or run `pythonw WinVulCheck.pyw`. Database and reports stay in `data\` and `reports\` here.
- Build the exe yourself (needs `pip install pyinstaller`): `python -m PyInstaller --noconfirm WinVulCheck.spec`, output in `dist\`.

The left side picks what to check: the four parts, whether to start a Defender scan (none, quick, full or one folder), whether to download CVE updates first, and an optional VirusTotal key. "Run check" scans this PC; "Try it on sample data" runs the demo into `reports\sample`.

The right side has four tabs:

- Summary: one card per part, the "do these first" list, and buttons for the HTML report, the fix script (opened in Notepad, never run), the reports folder, and "Copy all updates as one command".
- Fix plan: programs grouped by how they update (winget, Windows Update, by hand). Select one for its steps and a "Copy command" button. Below that, a Commands list with a Copy button per program, and at the bottom one command that runs every winget update in a row.
- Other findings: antivirus detections, malware leads and setting changes, each with why it matters and how to change it.
- Progress: the same lines the command line prints.

On start the window shows the last report. "Restart as administrator" reopens it elevated so Defender exclusions and WMI subscriptions can be read. The window writes the same four files as the command line.

### The update commands

Each winget command carries `--silent --accept-package-agreements --accept-source-agreements --disable-interactivity`, so it runs to the end without asking anything. winget upgrades one package per call, so the combined command is the calls joined with `;` inside `powershell -NoProfile -Command "..."`: the same line works pasted into PowerShell or Command Prompt, and one failed package does not stop the rest. Run it from an administrator window to avoid a permission prompt per program. Open programs may be closed while they update. The HTML report has the same commands, each with a Copy button.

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
- Programs outside the product map are matched by name and publisher. Those results are listed apart as "possible matches" and are not counted, because a name can collide.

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

46 tests, no network or Windows state needed.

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
wvs/virus_scan.py     Defender and ClamAV
wvs/malware_scan.py   heuristic malware checks
wvs/hardening.py      setting checks
wvs/report.py         HTML, JSON, CSV
wvs/gui.py            desktop window
wvs/demo_cves.json    sample CVE records for --demo
data/iocs.json        your own known-bad hashes
tests/test_wvs.py     tests
```
