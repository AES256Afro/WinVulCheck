"""Virus scanner: drives the antivirus engine that is already on the machine.

Writing a second signature engine in a script would only be worse than
Microsoft Defender, so this module reports the state of the installed
engine, lists what it has detected, and can start a Defender scan (quick,
full, or one folder) and wait for the result. ClamAV is used as a second
opinion when it is installed and asked for.
"""
import os
import re
import shutil
import subprocess
import time
from datetime import datetime

from . import winutil

_STATUS_FIELDS = ('AMServiceEnabled,AntivirusEnabled,AntispywareEnabled,RealTimeProtectionEnabled,'
                  'BehaviorMonitorEnabled,IoavProtectionEnabled,OnAccessProtectionEnabled,'
                  'NISEnabled,IsTamperProtected,AntivirusSignatureLastUpdated,'
                  'AntivirusSignatureAge,AntivirusSignatureVersion,AMProductVersion,'
                  'AMEngineVersion,QuickScanEndTime,QuickScanAge,FullScanEndTime,FullScanAge,'
                  'AMRunningMode')
_PREF_FIELDS = ('DisableRealtimeMonitoring,DisableBehaviorMonitoring,DisableIOAVProtection,'
                'DisableScriptScanning,MAPSReporting,SubmitSamplesConsent,PUAProtection,'
                'EnableControlledFolderAccess,EnableNetworkProtection,CloudBlockLevel,'
                'ExclusionPath,ExclusionExtension,ExclusionProcess')

_COLLECT = (
    "$r=@{};"
    "try{$r.status=Get-MpComputerStatus -ErrorAction Stop|Select-Object " + _STATUS_FIELDS + "}"
    "catch{$r.status_error=\"$($_.Exception.Message)\"};"
    "try{$r.pref=Get-MpPreference -ErrorAction Stop|Select-Object " + _PREF_FIELDS + "}catch{};"
    "try{$r.products=@(Get-CimInstance -Namespace root/SecurityCenter2 -ClassName AntiVirusProduct"
    " -ErrorAction Stop|Select-Object displayName,productState)}catch{};"
    "try{$r.detections=@(Get-MpThreatDetection -ErrorAction Stop|Select-Object ThreatID,"
    "InitialDetectionTime,Resources,ActionSuccess,ThreatStatusID,ProcessName)}catch{};"
    "try{$r.threats=@(Get-MpThreat -ErrorAction Stop|Select-Object ThreatID,ThreatName,"
    "SeverityID,IsActive)}catch{};"
    "$r|ConvertTo-Json -Depth 5 -Compress")

_THREAT_STATUS = {1: 'detected', 2: 'cleaned', 3: 'quarantined', 4: 'removed', 5: 'allowed',
                  6: 'blocked', 102: 'quarantine failed', 103: 'remove failed',
                  104: 'allow failed', 105: 'abandoned', 107: 'block failed'}
_HANDLED = {'cleaned', 'quarantined', 'removed', 'blocked'}
_THREAT_SEVERITY = {1: 'Low', 2: 'Medium', 4: 'High', 5: 'Critical'}
_URL_QUERY = re.compile(r'(https?://[^\s|?#]+)[?#][^\s|]*', re.I)


def clean_resource(text):
    """A detection resource without URL query strings: download links in
    them often carry signed tokens that do not belong in a report."""
    text = _URL_QUERY.sub(r'\1?[removed]', str(text))
    return re.sub(r'^[a-z]+:_', '', text)


def _files_remain(resources):
    """True when a detection names a file that still exists (or names none)."""
    paths = {re.split(r'->|\|', r, 1)[0] for r in resources}
    paths = {p for p in paths if re.match(r'^[A-Za-z]:[\\/]', p)}
    return not paths or any(os.path.exists(p) for p in paths)


def product_state(state):
    """Decode a Security Center productState into (enabled, up_to_date)."""
    try:
        state = int(state)
    except (TypeError, ValueError):
        return None, None
    return ((state >> 12) & 0xF) == 1, ((state >> 4) & 0xF) == 0


def _iso(value):
    d = winutil.ps_date(value)
    return d.strftime('%Y-%m-%d %H:%M') if d else ''


def parse_collected(raw):
    """Shape the PowerShell result. Split from collect() so it can be tested."""
    raw = raw or {}
    st = raw.get('status') or {}
    defender = {
        'available': bool(st), 'error': raw.get('status_error') or '',
        'enabled': bool(st.get('AntivirusEnabled')),
        'realtime': bool(st.get('RealTimeProtectionEnabled')),
        'behavior_monitor': bool(st.get('BehaviorMonitorEnabled')),
        'download_scanning': bool(st.get('IoavProtectionEnabled')),
        'on_access': bool(st.get('OnAccessProtectionEnabled')),
        'network_inspection': bool(st.get('NISEnabled')),
        'tamper_protection': bool(st.get('IsTamperProtected')),
        'signature_version': st.get('AntivirusSignatureVersion') or '',
        'signature_updated': _iso(st.get('AntivirusSignatureLastUpdated')),
        'signature_age_days': st.get('AntivirusSignatureAge'),
        'engine_version': st.get('AMEngineVersion') or '',
        'product_version': st.get('AMProductVersion') or '',
        'quick_scan_end': _iso(st.get('QuickScanEndTime')),
        'quick_scan_age_days': st.get('QuickScanAge'),
        'full_scan_end': _iso(st.get('FullScanEndTime')),
        'running_mode': st.get('AMRunningMode') or '',
    }
    # Defender reports 4294967295 for "never".
    for key in ('signature_age_days', 'quick_scan_age_days'):
        if isinstance(defender[key], int) and defender[key] > 100000:
            defender[key] = None
    products = []
    for p in winutil.as_list(raw.get('products')):
        enabled, current = product_state(p.get('productState'))
        products.append({'name': p.get('displayName') or '', 'enabled': enabled,
                         'up_to_date': current})
    names = {t.get('ThreatID'): t for t in winutil.as_list(raw.get('threats'))}
    detections = []
    for d in winutil.as_list(raw.get('detections')):
        threat = names.get(d.get('ThreatID')) or {}
        status = _THREAT_STATUS.get(d.get('ThreatStatusID'), 'unknown')
        resources = [clean_resource(r) for r in winutil.as_list(d.get('Resources'))]
        handled = status in _HANDLED
        if not handled and not threat.get('IsActive') and not _files_remain(resources):
            # Defender records "remove failed" when the file vanished before
            # it could act (deleted by the user, or a temp file).
            handled = True
            status += ', file no longer present'
        detections.append({
            'threat': threat.get('ThreatName') or 'Threat %s' % d.get('ThreatID'),
            'severity': _THREAT_SEVERITY.get(threat.get('SeverityID'), 'Unknown'),
            'detected': _iso(d.get('InitialDetectionTime')),
            'status': status,
            'handled': handled,
            'active': bool(threat.get('IsActive')),
            'process': d.get('ProcessName') if d.get('ProcessName') not in (None, 'Unknown') else '',
            'resources': resources[:6],
        })
    detections.sort(key=lambda d: d['detected'], reverse=True)
    return {'defender': defender, 'preferences': raw.get('pref') or {},
            'products': products, 'detections': detections}


def collect():
    try:
        raw = winutil.ps_json(_COLLECT, timeout=120)
    except RuntimeError as e:
        raw = {'status_error': str(e)}
    return parse_collected(raw)


# ------------------------------------------------------------------ scans ----
def run_defender_scan(kind='quick', path='', timeout=3600):
    """Start a Defender scan and wait for it. Returns a result dict."""
    result = {'engine': 'Microsoft Defender', 'type': kind, 'path': path, 'ok': False,
              'seconds': 0, 'message': ''}
    if kind == 'custom':
        if not path or not os.path.exists(path):
            result['message'] = 'Scan path does not exist: %s' % path
            return result
        args = "-ScanType CustomScan -ScanPath '%s'" % os.path.abspath(path).replace("'", "''")
    elif kind == 'full':
        args = '-ScanType FullScan'
    else:
        args = '-ScanType QuickScan'
    started = time.time()
    ok, _out, err = winutil.run_ps('Start-MpScan %s -ErrorAction Stop' % args, timeout=timeout)
    result['seconds'] = int(time.time() - started)
    result['ok'] = ok
    if ok:
        result['message'] = 'Scan finished.'
    elif 'timed out' in err:
        result['message'] = ('Still running after %d s. Defender continues in the background; '
                             'results will appear in Windows Security.' % timeout)
    else:
        result['message'] = (err.splitlines() or ['Scan failed.'])[0][:300]
    result['started'] = datetime.fromtimestamp(started).strftime('%Y-%m-%d %H:%M')
    return result


def find_clamscan():
    exe = shutil.which('clamscan')
    if exe:
        return exe
    for base in (os.environ.get('ProgramFiles', r'C:\Program Files'),
                 os.environ.get('ProgramFiles(x86)', r'C:\Program Files (x86)')):
        candidate = os.path.join(base, 'ClamAV', 'clamscan.exe')
        if os.path.isfile(candidate):
            return candidate
    return ''


def parse_clam_output(text):
    hits = []
    for line in text.splitlines():
        m = re.match(r'^(.*): (.+) FOUND$', line.strip())
        if m:
            hits.append({'path': m.group(1), 'signature': m.group(2)})
    return hits


def run_clam_scan(path, timeout=3600):
    result = {'engine': 'ClamAV', 'type': 'custom', 'path': path, 'ok': False, 'seconds': 0,
              'message': '', 'hits': []}
    exe = find_clamscan()
    if not exe:
        result['message'] = 'ClamAV is not installed (clamscan.exe not found).'
        return result
    if not os.path.exists(path):
        result['message'] = 'Scan path does not exist: %s' % path
        return result
    started = time.time()
    try:
        p = subprocess.run([exe, '--recursive', '--infected', '--no-summary', path],
                           stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                           stderr=subprocess.PIPE, timeout=timeout, creationflags=winutil.NO_WINDOW)
    except subprocess.TimeoutExpired:
        result['message'] = 'ClamAV scan stopped after %d s.' % timeout
        return result
    except OSError as e:
        result['message'] = str(e)
        return result
    result['seconds'] = int(time.time() - started)
    result['hits'] = parse_clam_output(p.stdout.decode('utf-8', 'replace'))
    # clamscan exits 0 for clean, 1 for "virus found", 2 for an error.
    result['ok'] = p.returncode in (0, 1)
    result['message'] = ('%d infected file(s).' % len(result['hits']) if result['ok']
                         else (p.stderr.decode('utf-8', 'replace').strip().splitlines()
                               or ['ClamAV failed.'])[-1][:300])
    return result


# ------------------------------------------------------------------ module ---
class VirusScanner:
    def __init__(self, scan='', scan_path='', scan_timeout=3600, use_clam=False, log=None):
        self.scan = scan
        self.scan_path = scan_path
        self.scan_timeout = scan_timeout
        self.use_clam = use_clam
        self.log = log or (lambda msg: None)

    def run(self):
        scans = []
        if self.scan:
            self.log('  starting Microsoft Defender %s scan (this can take a while)' % self.scan)
            scans.append(run_defender_scan(self.scan, self.scan_path, self.scan_timeout))
        if self.use_clam:
            target = self.scan_path or os.path.join(os.path.expanduser('~'), 'Downloads')
            self.log('  starting ClamAV scan of %s' % target)
            scans.append(run_clam_scan(target, self.scan_timeout))
        result = collect()  # after the scan, so its detections are included
        result['scans'] = scans
        result['findings'] = self._findings(result)
        return result

    @staticmethod
    def _findings(result):
        findings = []
        for d in result['detections']:
            if d['handled'] and not d['active']:
                continue
            findings.append({
                'severity': d['severity'] if d['severity'] != 'Unknown' else 'High',
                'title': 'Unresolved detection: %s' % d['threat'],
                'detail': 'Status "%s", detected %s. %s' % (
                    d['status'], d['detected'] or 'at an unknown time',
                    '; '.join(d['resources'][:3])),
                'fix': 'Open Windows Security > Virus & threat protection > Protection history, '
                       'select the item and choose Remove or Quarantine. Then run a full scan.',
            })
        for scan in result.get('scans') or []:
            for hit in scan.get('hits') or []:
                findings.append({
                    'severity': 'High',
                    'title': 'ClamAV detection: %s' % hit['signature'],
                    'detail': hit['path'],
                    'fix': 'Do not open the file. Upload its hash to VirusTotal to confirm, then '
                           'delete it or let Defender quarantine it.',
                })
        return findings
