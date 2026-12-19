"""What the window's Run and Open buttons do for a fix-plan entry or a finding.

The *_action() functions only decide (and run anywhere, so they are tested);
run_in_powershell() and open_target() do the Windows part. An action is a dict:
  run      [(label, PowerShell command)], run one after another in a new window
  admin    whether that window must be elevated
  open     (button label, file or URI, parameters) or None
  caution  text to show before running
"""
import base64
import ctypes
import os
import re
import tempfile
from datetime import datetime

from . import fix_matrix, winutil

WINDOWS_UPDATE = ('Open Windows Update', 'ms-settings:windowsupdate', '')
WINDOWS_SECURITY = ('Open Windows Security', 'windowsdefender://threat', '')
_ACCOUNTS = ('Open account settings', 'ms-settings:otherusers', '')
_REMOTE_DESKTOP = ('Open Remote Desktop settings', 'ms-settings:remotedesktop', '')
_UAC = ('Open UAC settings', 'UserAccountControlSettings.exe', '')

# Where each setting check can be changed by hand. Checks missing here have no
# page of their own (password policy lives in secpol.msc, which Home lacks).
SETTING_PAGES = {
    'firewall': ('Open Firewall settings', 'windowsdefender://network', ''),
    'rdp': _REMOTE_DESKTOP,
    'rdp-nla': _REMOTE_DESKTOP,
    'remote-assistance': ('Open Remote settings', 'SystemPropertiesRemote.exe', ''),
    'smb1': ('Open Windows features', 'optionalfeatures.exe', ''),
    'legacy-services': ('Open Services', 'services.msc', ''),
    'uac': _UAC,
    'uac-prompt': _UAC,
    'autologon': ('Open User Accounts', 'netplwiz.exe', ''),
    'guest': _ACCOUNTS,
    'builtin-admin': _ACCOUNTS,
    'password-required': _ACCOUNTS,
    'daily-admin': _ACCOUNTS,
    'os-supported': WINDOWS_UPDATE,
    'lsa': ('Open Device security', 'windowsdefender://devicesecurity', ''),
    'bitlocker': ('Open BitLocker', 'control.exe', '/name Microsoft.BitLockerDriveEncryption'),
    'secure-boot': ('Open System Information', 'msinfo32.exe', ''),
    'smartscreen': ('Open App & browser control', 'windowsdefender://appbrowser', ''),
    'file-extensions': ('Open Folder options', 'control.exe', 'folders'),
    'autoplay': ('Open AutoPlay settings', 'ms-settings:autoplay', ''),
}

# The product map names the vendor's site in its update text ("from python.org").
_SITE = re.compile(r'\bfrom ((?:[a-z0-9-]+\.)+[a-z]{2,}(?:/[a-z0-9._/-]*[a-z0-9/])?)', re.I)
_CVE_ID = re.compile(r'^CVE-\d{4}-\d{4,}$')
_OPEN_SETTINGS = re.compile(r'^Start-Process (ms-settings:[a-z-]+)$', re.I)


def _action(run=(), admin=False, open=None, caution=''):
    return {'run': list(run), 'admin': admin, 'open': open, 'caution': caution}


def plan_action(entry):
    """Run: the entry's winget update. Open: Windows Update, the vendor's site
    named in the steps, or the first CVE on the NVD site."""
    run = []
    if entry.get('winget_id') and entry.get('confidence') != 'name':
        run = [(entry['product'], fix_matrix.winget_command(entry['winget_id']))]
    if entry.get('component') == 'os':
        return _action(run, open=WINDOWS_UPDATE)
    for step in entry.get('steps') or []:
        m = _SITE.search(step)
        if m:
            site = m.group(1).lower()
            return _action(run, open=('Open %s' % site.split('/')[0], 'https://' + site, ''))
    cves = [c for c in entry.get('cves') or [] if _CVE_ID.match(c)]
    if cves:
        return _action(run, open=('Open %s' % cves[0], 'https://nvd.nist.gov/vuln/detail/' + cves[0], ''))
    return _action(run)


def run_all_action(plan):
    """Every winget update in the plan, elevated so no installer asks again."""
    return _action(fix_matrix.winget_steps(plan), admin=True,
                   caution='Programs that are open may be closed while they update.')


def setting_action(check):
    run, page = [], SETTING_PAGES.get(check.get('id'))
    if not page and (check.get('id') or '').startswith(('av-', 'updates-')):
        page = WINDOWS_SECURITY if check['id'].startswith('av-') else WINDOWS_UPDATE
    for command in check.get('commands') or []:
        m = _OPEN_SETTINGS.match(command.strip())
        if m:
            page = page or ('Open Settings', m.group(1), '')
        else:
            run.append((check.get('title') or 'Change the setting', command))
    # A change under HKCU belongs to the signed-in user; elevated with another
    # account's password it would land in that account instead.
    admin = any('HKCU:' not in command for _label, command in run)
    return _action(run, admin=admin, open=page, caution=check.get('caution') or '')


def virus_action(_finding):
    return _action(open=WINDOWS_SECURITY)


def malware_action(finding):
    path = finding.get('path') or ''
    if path and os.path.exists(path):
        # /select only highlights the file; nothing is opened or run.
        return _action(open=('Show in Explorer', 'explorer.exe', '/select,"%s"' % path))
    if finding.get('category') == 'Autorun':
        return _action(open=('Open Startup apps', 'ms-settings:startupapps', ''))
    # The window reopens the last report, which may predate the US spelling.
    if finding.get('category') in ('Defense evasion', 'Defence evasion'):
        return _action(open=WINDOWS_SECURITY)
    return _action()


# ------------------------------------------------------------------ Windows --
def _ps_quote(text):
    return "'%s'" % text.replace("'", "''")


def powershell_script(title, steps):
    """A script that shows each command before it runs it."""
    lines = ['$Host.UI.RawUI.WindowTitle = %s' % _ps_quote('WinVulCheck: ' + title),
             'Write-Host %s -ForegroundColor Cyan' % _ps_quote('WinVulCheck: ' + title)]
    for i, (label, command) in enumerate(steps, 1):
        head = '[%d/%d] %s' % (i, len(steps), label) if len(steps) > 1 else label
        lines += ["Write-Host ''",
                  'Write-Host %s -ForegroundColor Cyan' % _ps_quote(head),
                  'Write-Host %s -ForegroundColor DarkGray' % _ps_quote('> ' + command),
                  command]
    lines += ["Write-Host ''",
              'Write-Host %s -ForegroundColor Green' % _ps_quote(
                  'Finished. Read the output above, then press Run check in WinVulCheck to confirm.')]
    return '\r\n'.join(lines) + '\r\n'


def _shell_execute(verb, file, params):
    rc = ctypes.windll.shell32.ShellExecuteW(None, verb, file, params or None, None, 1)
    if rc == 5:  # SE_ERR_ACCESSDENIED: the UAC prompt was declined
        return False, 'Canceled at the administrator prompt.'
    if rc <= 32:  # ShellExecute returns a value above 32 on success
        return False, 'Windows could not start it (error %d).' % rc
    return True, ''


def run_in_powershell(title, steps, admin=False):
    """Open a PowerShell window that runs the steps and stays open. Returns (started, message)."""
    script = powershell_script(title, steps)
    params = '-NoExit -NoProfile -EncodedCommand ' + base64.b64encode(script.encode('utf-16-le')).decode('ascii')
    if len(params) > 30000:
        # Past the command-line limit: run the same script from a file instead.
        folder = os.path.join(tempfile.gettempdir(), 'WinVulCheck')
        os.makedirs(folder, exist_ok=True)
        path = os.path.join(folder, 'fix-%s.ps1' % datetime.now().strftime('%Y%m%d-%H%M%S'))
        with open(path, 'w', encoding='utf-8-sig') as f:
            f.write(script)
        params = '-NoExit -NoProfile -ExecutionPolicy Bypass -File "%s"' % path
    return _shell_execute('runas' if admin else 'open', winutil.powershell_exe(), params)


def open_target(target):
    """Open a (label, file or URI, parameters) target. Returns (started, message)."""
    _label, file, params = target
    return _shell_execute('open', file, params)
