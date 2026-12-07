"""Suggested system changes: checks the settings that decide how much damage
an attack can do, and says how to change each one that is weak.

gather() reads the machine into a plain dict of facts; evaluate() turns facts
into check results. Keeping them apart lets the rules be tested without a
Windows machine in a particular state.

Each result: id, title, severity, status (pass, warn, fail, unknown), current
(what was found), why, steps (clicks) and commands (PowerShell, elevated).
"""
import re
from datetime import date, datetime

from . import winutil
from .winutil import HKCU, HKLM

SEVERITY_ORDER = {'Critical': 0, 'High': 1, 'Medium': 2, 'Low': 3}
_STATUS_ORDER = {'fail': 0, 'warn': 1, 'unknown': 2, 'pass': 3}

# End of servicing: (Home and Pro, Enterprise and Education).
END_OF_SERVICING = {
    ('10', '22h2'): ('2025-10-14', '2025-10-14'),
    ('11', '21h2'): ('2023-10-10', '2024-10-08'),
    ('11', '22h2'): ('2024-10-08', '2025-10-14'),
    ('11', '23h2'): ('2025-11-11', '2026-11-10'),
    ('11', '24h2'): ('2026-10-13', '2027-10-12'),
    ('11', '25h2'): ('2027-10-12', '2028-10-10'),
}
_LONG_EDITIONS = ('enterprise', 'education', 'iot')

_LEGACY_SERVICES = {'RemoteRegistry': 'Remote Registry', 'TlntSvr': 'Telnet server',
                    'SNMP': 'SNMP service', 'simptcp': 'Simple TCP/IP services',
                    'FTPSVC': 'FTP server', 'SSDPSRV': None, 'upnphost': None}

_POLICIES_SYSTEM = r'SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'
_TS = r'SYSTEM\CurrentControlSet\Control\Terminal Server'
_WINLOGON = r'SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon'
_ADVANCED = r'Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced'

_FACTS_PS = (
    "$r=@{};"
    "try{$r.firewall=@(Get-NetFirewallProfile -ErrorAction Stop|ForEach-Object{"
    "@{name=\"$($_.Name)\";enabled=[bool]$_.Enabled}})}catch{};"
    "try{$r.users=@(Get-LocalUser -ErrorAction Stop|ForEach-Object{@{name=$_.Name;"
    "enabled=[bool]$_.Enabled;password_required=[bool]$_.PasswordRequired;sid=$_.SID.Value}})}catch{};"
    "try{$r.bitlocker=(New-Object -ComObject Shell.Application).NameSpace($env:SystemDrive)."
    "Self.ExtendedProperty('System.Volume.BitLockerProtection')}catch{};"
    "try{$r.user_is_admin=[bool]((whoami /groups /fo csv) -match 'S-1-5-32-544')}catch{};"
    "try{$r.net_accounts=(net accounts 2>$null) -join \"`n\"}catch{};"
    "$r|ConvertTo-Json -Depth 4 -Compress")


def parse_net_accounts(text):
    """Minimum password length and lockout threshold from "net accounts".

    The labels are translated on non-English Windows; the order of the lines
    is not, so values are read by position (4th and 6th).
    """
    values = [ln.split(':', 1)[1].strip() for ln in (text or '').splitlines() if ':' in ln]
    out = {'min_length': None, 'lockout_threshold': None}
    if len(values) >= 6:
        if values[3].isdigit():
            out['min_length'] = int(values[3])
        out['lockout_threshold'] = int(values[5]) if values[5].isdigit() else 0
    return out


def gather(virus=None, os_info=None, hotfixes=None):
    """Read the machine. `virus` is the virus_scan result, reused so the
    antivirus is asked only once."""
    virus = virus or {}
    facts = {'defender': virus.get('defender') or {}, 'preferences': virus.get('preferences') or {},
             'av_products': virus.get('products') or [], 'os': os_info or {},
             'hotfix_dates': sorted(h.get('installed_on') for h in hotfixes or []
                                    if h.get('installed_on')),
             'is_admin': winutil.is_admin(), 'today': date.today().isoformat()}
    try:
        facts.update(winutil.ps_json(_FACTS_PS, timeout=90) or {})
    except RuntimeError as e:
        facts['error'] = str(e)
    g = winutil.reg_get
    facts['reg'] = {
        'EnableLUA': g(HKLM, _POLICIES_SYSTEM, 'EnableLUA'),
        'ConsentPromptBehaviorAdmin': g(HKLM, _POLICIES_SYSTEM, 'ConsentPromptBehaviorAdmin'),
        'fDenyTSConnections': g(HKLM, _TS, 'fDenyTSConnections'),
        'RdpNla': g(HKLM, _TS + r'\WinStations\RDP-Tcp', 'UserAuthentication'),
        'fAllowToGetHelp': g(HKLM, r'SYSTEM\CurrentControlSet\Control\Remote Assistance', 'fAllowToGetHelp'),
        'SMB1': g(HKLM, r'SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters', 'SMB1'),
        'mrxsmb10': g(HKLM, r'SYSTEM\CurrentControlSet\Services\mrxsmb10', 'Start'),
        'AutoAdminLogon': g(HKLM, _WINLOGON, 'AutoAdminLogon'),
        'DefaultPassword': g(HKLM, _WINLOGON, 'DefaultPassword') is not None,
        'NoAutoUpdate': g(HKLM, r'SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU', 'NoAutoUpdate'),
        'PauseUpdatesExpiryTime': g(HKLM, r'SOFTWARE\Microsoft\WindowsUpdate\UX\Settings',
                                    'PauseUpdatesExpiryTime'),
        'RebootRequired': winutil.reg_key_exists(
            HKLM, r'SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired')
        or winutil.reg_key_exists(
            HKLM, r'SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending'),
        'RunAsPPL': g(HKLM, r'SYSTEM\CurrentControlSet\Control\Lsa', 'RunAsPPL'),
        'SecureBoot': g(HKLM, r'SYSTEM\CurrentControlSet\Control\SecureBoot\State', 'UEFISecureBootEnabled'),
        'SmartScreenEnabled': g(HKLM, r'SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer', 'SmartScreenEnabled'),
        'SmartScreenPolicy': g(HKLM, r'SOFTWARE\Policies\Microsoft\Windows\System', 'EnableSmartScreen'),
        'HideFileExt': g(HKCU, _ADVANCED, 'HideFileExt'),
        'DisableAutoplay': g(HKCU, r'Software\Microsoft\Windows\CurrentVersion\Explorer\AutoplayHandlers',
                             'DisableAutoplay'),
    }
    facts['services'] = {name: g(HKLM, r'SYSTEM\CurrentControlSet\Services' + '\\' + name, 'Start')
                         for name, label in _LEGACY_SERVICES.items() if label}
    return facts


def _days_between(earlier, later):
    try:
        return (datetime.strptime(later[:10], '%Y-%m-%d') - datetime.strptime(earlier[:10], '%Y-%m-%d')).days
    except (TypeError, ValueError):
        return None


class _Results:
    def __init__(self):
        self.items = []

    def add(self, id, title, severity, ok, current, why, steps=(), commands=(), caution='',
            warn=False):
        """ok: True pass, False fail (or warn when warn=True), None unknown."""
        status = 'unknown' if ok is None else 'pass' if ok else 'warn' if warn else 'fail'
        self.items.append({'id': id, 'title': title, 'severity': severity, 'status': status,
                           'current': current, 'why': why, 'steps': list(steps),
                           'commands': list(commands), 'caution': caution})


def evaluate(facts):
    """Turn facts into check results, worst first."""
    r = _Results()
    reg = facts.get('reg') or {}
    today = facts.get('today') or date.today().isoformat()
    _antivirus(r, facts)
    _firewall_and_network(r, facts, reg)
    _accounts(r, facts, reg)
    _updates(r, facts, reg, today)
    _platform(r, facts, reg)
    r.items.sort(key=lambda i: (_STATUS_ORDER[i['status']], SEVERITY_ORDER.get(i['severity'], 9)))
    return r.items


def _antivirus(r, facts):
    d = facts.get('defender') or {}
    prefs = facts.get('preferences') or {}
    others = [p for p in facts.get('av_products') or []
              if p.get('enabled') and 'defender' not in (p.get('name') or '').lower()]
    other_names = ', '.join(p['name'] for p in others)
    security = 'Windows Security > Virus & threat protection > Manage settings'
    if not d.get('available') and not facts.get('av_products'):
        r.add('av-active', 'Antivirus is active', 'Critical', None, 'Could not be read',
              'Without an antivirus engine known malware runs unhindered.')
        return
    active = bool(d.get('enabled')) or bool(others)
    r.add('av-active', 'Antivirus is active', 'Critical', active,
          'Microsoft Defender on' if d.get('enabled') else other_names or 'No active antivirus found',
          'Without an antivirus engine known malware runs unhindered.',
          ['Open Windows Security > Virus & threat protection and turn protection on.'],
          ['Set-MpPreference -DisableRealtimeMonitoring $false'])
    if others and not d.get('enabled'):
        outdated = [p['name'] for p in others if p.get('up_to_date') is False]
        r.add('av-current', 'Antivirus definitions are current', 'High', not outdated,
              '%s reports %s' % (other_names, 'out-of-date definitions' if outdated else 'up to date'),
              'An engine with old definitions misses recent malware.',
              ['Open %s and run its update.' % other_names])
        return  # the remaining checks are about Defender settings
    r.add('av-realtime', 'Real-time protection is on', 'High', bool(d.get('realtime')),
          'On' if d.get('realtime') else 'Off',
          'Real-time protection scans files as they are opened. Off means only manual scans.',
          ['%s > Real-time protection: On.' % security],
          ['Set-MpPreference -DisableRealtimeMonitoring $false'])
    age = d.get('signature_age_days')
    r.add('av-signatures', 'Virus definitions are recent', 'High' if (age or 0) > 7 else 'Medium',
          None if age is None else age <= 3,
          'Unknown' if age is None else '%s day(s) old (version %s)' % (age, d.get('signature_version')),
          'New malware appears daily; definitions older than a few days miss it.',
          ['Windows Security > Virus & threat protection > Protection updates > Check for updates.'],
          ['Update-MpSignature'], warn=(age or 0) <= 7)
    r.add('av-tamper', 'Tamper protection is on', 'Medium', bool(d.get('tamper_protection')),
          'On' if d.get('tamper_protection') else 'Off',
          'Stops malware from switching Defender off through the registry or PowerShell.',
          ['%s > Tamper Protection: On. It can only be changed in that window.' % security])
    maps = prefs.get('MAPSReporting')
    r.add('av-cloud', 'Cloud-delivered protection is on', 'Medium', None if maps is None else maps != 0,
          {0: 'Off', 1: 'Basic', 2: 'Advanced'}.get(maps, 'Unknown'),
          'Lets Defender block brand-new files within seconds, before definitions exist.',
          ['%s > Cloud-delivered protection: On.' % security],
          ['Set-MpPreference -MAPSReporting Advanced'])
    pua = prefs.get('PUAProtection')
    r.add('av-pua', 'Unwanted-app blocking is on', 'Low', None if pua is None else pua == 1,
          {0: 'Off', 1: 'On', 2: 'Audit only'}.get(pua, 'Unknown'),
          'Blocks adware, bundled installers and coin miners that are not classed as malware.',
          ['Windows Security > App & browser control > Reputation-based protection > '
           'Potentially unwanted app blocking: On.'],
          ['Set-MpPreference -PUAProtection Enabled'])
    cfa = prefs.get('EnableControlledFolderAccess')
    r.add('av-cfa', 'Ransomware protection (Controlled folder access) is on', 'Low',
          None if cfa is None else cfa == 1, {0: 'Off', 1: 'On', 2: 'Audit only'}.get(cfa, 'Unknown'),
          'Only trusted programs may change files in Documents, Pictures and Desktop, which '
          'stops most file-encrypting malware.',
          ['Windows Security > Virus & threat protection > Ransomware protection > '
           'Controlled folder access: On.'],
          ['Set-MpPreference -EnableControlledFolderAccess Enabled'],
          caution='Games and older programs that save into Documents get blocked until you '
                  'allow them. Try "AuditMode" first.', warn=True)
    netp = prefs.get('EnableNetworkProtection')
    r.add('av-network', 'Network protection is on', 'Low', None if netp is None else netp == 1,
          {0: 'Off', 1: 'On', 2: 'Audit only'}.get(netp, 'Unknown'),
          'Blocks connections to known phishing and malware hosts from every program, not '
          'only the browser.', [], ['Set-MpPreference -EnableNetworkProtection Enabled'], warn=True)
    scan_age = d.get('quick_scan_age_days')
    r.add('av-scan', 'A scan ran in the last two weeks', 'Low', None if scan_age is None and
          d.get('quick_scan_end') else (scan_age is not None and scan_age <= 14),
          'Last quick scan: %s' % (d.get('quick_scan_end') or 'never'),
          'Scheduled scans catch what real-time protection let through before it knew better.',
          ['Windows Security > Virus & threat protection > Quick scan.'],
          ['Start-MpScan -ScanType QuickScan'], warn=True)


def _firewall_and_network(r, facts, reg):
    profiles = facts.get('firewall')
    off = [p['name'] for p in profiles or [] if not p.get('enabled')]
    r.add('firewall', 'Windows Firewall is on for every network type', 'High',
          None if not profiles else not off,
          'Unknown' if not profiles else ('Off for: ' + ', '.join(off) if off else 'On (Domain, Private, Public)'),
          'The firewall keeps other devices on the network from reaching services on this PC.',
          ['Windows Security > Firewall & network protection: turn on each profile.'],
          ['Set-NetFirewallProfile -Profile Domain,Private,Public -Enabled True'])
    rdp_on = reg.get('fDenyTSConnections') == 0
    r.add('rdp', 'Remote Desktop is off', 'Medium', not rdp_on, 'On' if rdp_on else 'Off',
          'Remote Desktop is the most attacked Windows service. Keep it on only if you use '
          'it, and never forward its port from the internet.',
          ['Settings > System > Remote Desktop: Off.'],
          ['Set-ItemProperty "HKLM:\\SYSTEM\\CurrentControlSet\\Control\\Terminal Server" '
           '-Name fDenyTSConnections -Value 1'],
          caution='Turns off remote access to this PC through Remote Desktop.', warn=True)
    if rdp_on:
        r.add('rdp-nla', 'Remote Desktop requires Network Level Authentication', 'High',
              reg.get('RdpNla') == 1, 'Required' if reg.get('RdpNla') == 1 else 'Not required',
              'Without it the logon screen itself is exposed to anyone who can reach the port.',
              ['Settings > System > Remote Desktop > "Require devices to use Network Level '
               'Authentication".'],
              ['Set-ItemProperty "HKLM:\\SYSTEM\\CurrentControlSet\\Control\\Terminal Server\\'
               'WinStations\\RDP-Tcp" -Name UserAuthentication -Value 1'])
    assist = reg.get('fAllowToGetHelp') == 1
    r.add('remote-assistance', 'Remote Assistance invitations are off', 'Low', not assist,
          'Allowed' if assist else 'Off',
          'Tech-support scammers ask victims to send a Remote Assistance invitation.',
          ['System Properties > Remote: clear "Allow Remote Assistance connections".'],
          ['Set-ItemProperty "HKLM:\\SYSTEM\\CurrentControlSet\\Control\\Remote Assistance" '
           '-Name fAllowToGetHelp -Value 0'], warn=True)
    smb1 = reg.get('SMB1') == 1 or reg.get('mrxsmb10') in (0, 1, 2, 3)
    r.add('smb1', 'SMB version 1 is removed', 'High', not smb1, 'Enabled' if smb1 else 'Not enabled',
          'SMBv1 is the protocol WannaCry and NotPetya spread through. Nothing current needs it.',
          ['Turn Windows features on or off: clear "SMB 1.0/CIFS File Sharing Support".'],
          ['Disable-WindowsOptionalFeature -Online -FeatureName SMB1Protocol -NoRestart'],
          caution='Very old NAS boxes and printers that only speak SMBv1 stop working.')
    running = [label for name, label in _LEGACY_SERVICES.items()
               if label and (facts.get('services') or {}).get(name) in (2, 3)
               and not (name == 'RemoteRegistry' and (facts.get('services') or {}).get(name) == 3)]
    auto = [name for name, label in _LEGACY_SERVICES.items()
            if label and (facts.get('services') or {}).get(name) == 2]
    r.add('legacy-services', 'No legacy network services are set to start', 'Medium', not auto,
          ('Starts automatically: ' + ', '.join(_LEGACY_SERVICES[n] for n in auto)) if auto else
          ('Installed, manual start: ' + ', '.join(running) if running else 'None'),
          'Telnet, FTP, SNMP and Remote Registry send or expose data without modern protection.',
          ['Open services.msc, set the service to Disabled and stop it.'],
          ['Set-Service -Name %s -StartupType Disabled; Stop-Service -Name %s -Force' % (n, n)
           for n in auto])


def _accounts(r, facts, reg):
    lua = reg.get('EnableLUA')
    r.add('uac', 'User Account Control is on', 'High', None if lua is None else lua == 1,
          'On' if lua == 1 else 'Off' if lua == 0 else 'Unknown',
          'With UAC off every program you start has full administrator rights.',
          ['Control Panel > User Accounts > Change User Account Control settings: move the '
           'slider to the second step from the top or higher, then restart.'],
          ['Set-ItemProperty "HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System" '
           '-Name EnableLUA -Value 1'])
    if lua == 1:
        silent = reg.get('ConsentPromptBehaviorAdmin') == 0
        r.add('uac-prompt', 'UAC asks before elevating', 'Medium', not silent,
              'Elevates without asking' if silent else 'Asks',
              '"Never notify" lets any program become administrator silently.',
              ['Change User Account Control settings: move the slider up from "Never notify".'],
              ['Set-ItemProperty "HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System" '
               '-Name ConsentPromptBehaviorAdmin -Value 5'])
    auto = str(reg.get('AutoAdminLogon') or '0') == '1'
    r.add('autologon', 'Automatic logon is off', 'Critical' if reg.get('DefaultPassword') else 'High',
          not auto, ('On' + (', password stored in the registry in clear text'
                             if reg.get('DefaultPassword') else '')) if auto else 'Off',
          'Anyone who switches the PC on is logged in, and the stored password can be read.',
          ['Run netplwiz and tick "Users must enter a user name and password".'],
          ['Set-ItemProperty "HKLM:\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon" '
           '-Name AutoAdminLogon -Value 0',
           'Remove-ItemProperty "HKLM:\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon" '
           '-Name DefaultPassword -ErrorAction SilentlyContinue'])
    users = facts.get('users')
    if users is not None:
        enabled = [u for u in users if u.get('enabled')]
        guest = [u['name'] for u in enabled if (u.get('sid') or '').endswith('-501')]
        r.add('guest', 'Guest account is disabled', 'High', not guest,
              'Enabled' if guest else 'Disabled',
              'The Guest account gives anyone a session without a password.', [],
              ['Disable-LocalUser -SID (Get-LocalUser | Where-Object { $_.SID -like "*-501" }).SID'])
        admin = [u['name'] for u in enabled if (u.get('sid') or '').endswith('-500')]
        r.add('builtin-admin', 'Built-in Administrator account is disabled', 'Medium', not admin,
              'Enabled (%s)' % admin[0] if admin else 'Disabled',
              'Its name is known to every attacker and it is exempt from account lockout.', [],
              ['Disable-LocalUser -SID (Get-LocalUser | Where-Object { $_.SID -like "*-500" }).SID'],
              caution='Make sure another administrator account works first.')
        no_pw = [u['name'] for u in enabled if not u.get('password_required')
                 and not (u.get('sid') or '').endswith(('-501', '-503', '-504'))]
        r.add('password-required', 'Every account needs a password', 'Medium', not no_pw,
              'May have a blank password: ' + ', '.join(no_pw) if no_pw else 'All enabled accounts require one',
              'An account that is allowed a blank password can be opened by anyone at the keyboard.',
              ['Settings > Accounts > Sign-in options: set a password or PIN.'],
              ['Set-LocalUser -Name "%s" -PasswordNotRequired $false' % n for n in no_pw])
    na = parse_net_accounts(facts.get('net_accounts'))
    if na['min_length'] is not None:
        r.add('password-length', 'Local passwords must have at least 8 characters', 'Low',
              na['min_length'] >= 8, 'Minimum length %d' % na['min_length'],
              'Short passwords fall to guessing in seconds. This rule applies to local '
              'accounts; a Microsoft account has its own rules.', [],
              ['net accounts /minpwlen:12'], warn=True)
        r.add('lockout', 'Accounts lock after repeated wrong passwords', 'Low',
              (na['lockout_threshold'] or 0) > 0,
              'After %d attempts' % na['lockout_threshold'] if na['lockout_threshold'] else 'Never',
              'Without a lockout an attacker can try passwords without limit, over Remote '
              'Desktop or file sharing too.', [], ['net accounts /lockoutthreshold:10'], warn=True)
    if facts.get('user_is_admin') is not None:
        r.add('daily-admin', 'Daily account is a standard user', 'Low', not facts['user_is_admin'],
              'Current user is an administrator' if facts['user_is_admin'] else 'Standard user',
              'Malware that runs in an administrator session is one UAC click from owning the '
              'machine. A standard account for daily use removes that step.',
              ['Settings > Accounts > Other users: add a second account as Administrator, '
               'then change your daily account to Standard user.'], warn=True)


def _updates(r, facts, reg, today):
    no_auto = reg.get('NoAutoUpdate') == 1
    r.add('updates-auto', 'Automatic Windows updates are on', 'High', not no_auto,
          'Disabled by policy' if no_auto else 'On',
          'Most attacks use flaws that already have a patch. Automatic updates close them '
          'without anyone having to remember.',
          ['Remove the policy, then check Settings > Windows Update.'],
          ['Remove-ItemProperty "HKLM:\\SOFTWARE\\Policies\\Microsoft\\Windows\\WindowsUpdate\\AU" '
           '-Name NoAutoUpdate'])
    paused_until = str(reg.get('PauseUpdatesExpiryTime') or '')[:10]
    paused = bool(paused_until) and paused_until > today
    r.add('updates-paused', 'Updates are not paused', 'Medium', not paused,
          'Paused until %s' % paused_until if paused else 'Not paused',
          'While updates are paused, new security fixes are not installed.',
          ['Settings > Windows Update > Resume updates.'])
    r.add('updates-reboot', 'No restart is pending', 'Medium', not reg.get('RebootRequired'),
          'Restart needed to finish installing updates' if reg.get('RebootRequired') else 'None pending',
          'An update that waits for a restart is not protecting the machine yet.',
          ['Restart the PC.'], warn=True)
    dates = facts.get('hotfix_dates') or []
    if dates:
        age = _days_between(dates[-1], today)
        r.add('updates-recent', 'A Windows update was installed in the last 40 days',
              'High' if (age or 0) > 75 else 'Medium', None if age is None else age <= 40,
              'Newest update installed %s (%s days ago)' % (dates[-1], age),
              'Microsoft ships security fixes every month. Longer gaps mean known holes stay open.',
              ['Settings > Windows Update > Check for updates.'],
              ['Start-Process ms-settings:windowsupdate'])
    os_info = facts.get('os') or {}
    key = (os_info.get('family') or '', (os_info.get('display_version') or '').lower())
    if key in END_OF_SERVICING and not os_info.get('is_server'):
        edition = (os_info.get('edition') or '').lower()
        end = END_OF_SERVICING[key][1 if any(e in edition for e in _LONG_EDITIONS) else 0]
        left = _days_between(today, end)
        label = 'Windows %s %s' % (key[0], key[1].upper())
        if left is not None and left < 0:
            r.add('os-supported', 'This Windows release still gets security updates', 'Critical',
                  False, '%s stopped receiving updates on %s' % (label, end),
                  'No more fixes are made for this release; every new flaw stays open.',
                  ['Settings > Windows Update: install the offered feature update, or upgrade '
                   'to a supported Windows release.'])
        else:
            r.add('os-supported', 'This Windows release still gets security updates', 'Medium',
                  left is None or left > 90, '%s is serviced until %s' % (label, end),
                  'After that date no more fixes are made for this release.',
                  ['Install the next feature update from Settings > Windows Update when offered.'],
                  warn=True)


def _platform(r, facts, reg):
    ppl = reg.get('RunAsPPL') in (1, 2)
    r.add('lsa', 'Stored credentials are protected (LSA protection)', 'Low', ppl,
          'On' if ppl else 'Off',
          'Stops tools like Mimikatz from reading passwords out of memory after a break-in.',
          ['Windows Security > Device security > Core isolation details > Local Security '
           'Authority protection: On, then restart.'],
          ['Set-ItemProperty "HKLM:\\SYSTEM\\CurrentControlSet\\Control\\Lsa" -Name RunAsPPL '
           '-Value 1 -Type DWord'],
          caution='Needs a restart. Old smart-card or password-filter drivers may stop loading.',
          warn=True)
    bl = facts.get('bitlocker')
    r.add('bitlocker', 'System drive is encrypted', 'Medium', None if bl is None else bl in (1, 3, 5),
          {1: 'Encrypted', 2: 'Not encrypted', 3: 'Encryption in progress',
           5: 'Encrypted, protection suspended'}.get(bl, 'Unknown'),
          'Without encryption anyone who takes the PC or its drive can read every file.',
          ['Settings > Privacy & security > Device encryption (or BitLocker on Pro): turn on, '
           'and save the recovery key somewhere other than this PC.'],
          caution='Keep the recovery key. Without it a hardware change can lock you out.',
          warn=True)
    sb = reg.get('SecureBoot')
    r.add('secure-boot', 'Secure Boot is on', 'Medium', None if sb is None else sb == 1,
          'On' if sb == 1 else 'Off' if sb == 0 else 'Unknown (legacy BIOS mode?)',
          'Secure Boot stops boot-level malware from loading before Windows.',
          ['Enable Secure Boot in the UEFI firmware settings.'], warn=True)
    ss_off = str(reg.get('SmartScreenEnabled') or '').lower() == 'off' or reg.get('SmartScreenPolicy') == 0
    r.add('smartscreen', 'SmartScreen checks downloaded programs', 'Medium', not ss_off,
          'Off' if ss_off else 'On',
          'SmartScreen warns before an unknown downloaded program runs for the first time.',
          ['Windows Security > App & browser control > Reputation-based protection: turn on '
           '"Check apps and files".'])
    hidden = reg.get('HideFileExt') != 0
    r.add('file-extensions', 'File extensions are shown', 'Low', not hidden,
          'Hidden' if hidden else 'Shown',
          'With extensions hidden "invoice.pdf.exe" shows as "invoice.pdf".',
          ['File Explorer > View > Show > File name extensions.'],
          ['Set-ItemProperty "HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\Advanced" '
           '-Name HideFileExt -Value 0'], warn=True)
    autoplay = reg.get('DisableAutoplay') != 1
    r.add('autoplay', 'AutoPlay is off', 'Low', not autoplay, 'On' if autoplay else 'Off',
          'AutoPlay offers to run content from any USB stick that is plugged in.',
          ['Settings > Bluetooth & devices > AutoPlay: Off.'],
          ['Set-ItemProperty "HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\'
           'AutoplayHandlers" -Name DisableAutoplay -Value 1'], warn=True)


def summarize(items):
    counts = {'fail': 0, 'warn': 0, 'pass': 0, 'unknown': 0}
    for i in items:
        counts[i['status']] += 1
    return counts


def run(virus=None, os_info=None, hotfixes=None):
    return evaluate(gather(virus, os_info, hotfixes))
