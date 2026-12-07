"""Windows system and software enumeration, plus inventory snapshots."""
import json
import os
import re

from .winutil import (HKCU, HKLM, VIEW32, VIEW64, as_list, is_windows, ps_date,
                      ps_json, reg_get, reg_subkeys, reg_values)

UNINSTALL = r'SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall'
OSVER = r'SOFTWARE\Microsoft\Windows NT\CurrentVersion'
ENVIRONMENT = r'SYSTEM\CurrentControlSet\Control\Session Manager\Environment'

_ARCH = {'amd64': 'x64', 'x86': 'x86', 'arm64': 'arm64'}


def describe_os(product_name='', build='', ubr=None, display_version='',
                edition='', installation_type='', arch=''):
    """Build the OS record from raw registry values."""
    product_name = (product_name or '').strip()
    build = str(build or '').strip()
    is_server = 'server' in (installation_type or '').lower() or 'server' in product_name.lower()
    family = ''
    if not is_server and build.isdigit():
        # The registry ProductName still reads "Windows 10" on Windows 11, so
        # the build number decides: 22000 was the first Windows 11 build.
        family = '11' if int(build) >= 22000 else '10'
        product_name = re.sub(r'Windows 1[01]', 'Windows ' + family, product_name)
    year = re.search(r'\b(20\d{2})\b', product_name) if is_server else None
    try:
        ubr = int(ubr)
    except (TypeError, ValueError):
        ubr = None
    return {
        'product_name': product_name or 'Windows',
        'family': family,
        'is_server': is_server,
        'server_year': year.group(1) if year else '',
        'display_version': (display_version or '').strip(),
        'edition': (edition or '').strip(),
        'build': build,
        'ubr': ubr,
        'build_full': build + ('.%d' % ubr if ubr is not None else ''),
        'version': ('10.0.%s' % build + ('.%d' % ubr if ubr is not None else '')) if build else '',
        'architecture': _ARCH.get((arch or '').lower(), (arch or '').lower()),
    }


def os_label(os_info):
    """Short text such as 'Windows 11 Pro 25H2 (build 26200.9974)'."""
    bits = [os_info.get('product_name') or 'Windows']
    if os_info.get('display_version'):
        bits.append(os_info['display_version'])
    if os_info.get('build_full'):
        bits.append('(build %s)' % os_info['build_full'])
    return ' '.join(bits)


class InventoryCollector:
    """Enumerate OS, installed software and hotfixes on the local Windows box."""

    def collect(self):
        if not is_windows():
            raise RuntimeError('a live inventory needs Windows; use --demo or --inventory FILE')
        return {
            'schema': 1,
            'os': self._os_info(),
            'software': self._installed_software(),
            'hotfixes': self._hotfixes(),
        }

    def _os_info(self):
        v = reg_values(HKLM, OSVER)
        return describe_os(
            product_name=v.get('ProductName'),
            build=v.get('CurrentBuildNumber') or v.get('CurrentBuild'),
            ubr=v.get('UBR'),
            display_version=v.get('DisplayVersion') or v.get('ReleaseId'),
            edition=v.get('EditionID'),
            installation_type=v.get('InstallationType'),
            arch=reg_get(HKLM, ENVIRONMENT, 'PROCESSOR_ARCHITECTURE')
            or os.environ.get('PROCESSOR_ARCHITECTURE', ''))

    def _installed_software(self):
        items, seen = [], set()
        for hive, view in ((HKLM, VIEW64), (HKLM, VIEW32), (HKCU, VIEW64)):
            for sub in reg_subkeys(hive, UNINSTALL, view):
                v = reg_values(hive, UNINSTALL + '\\' + sub, view)
                name = str(v.get('DisplayName') or '').strip()
                # SystemComponent hides installer plumbing; ParentKeyName marks
                # a patch that belongs to another entry.
                if not name or v.get('SystemComponent') == 1 or v.get('ParentKeyName'):
                    continue
                version = str(v.get('DisplayVersion') or '').strip()
                key = (name.lower(), version)
                if key in seen:
                    continue
                seen.add(key)
                items.append({'name': name, 'version': version,
                              'publisher': str(v.get('Publisher') or '').strip()})
        items.sort(key=lambda s: s['name'].lower())
        return items

    def _hotfixes(self):
        try:
            rows = as_list(ps_json(
                "Get-HotFix | Select-Object HotFixID, Description, InstalledOn"
                " | ConvertTo-Json -Compress", timeout=120))
        except RuntimeError:
            return []
        out = []
        for r in rows:
            kb = str(r.get('HotFixID') or '').upper()
            if not kb:
                continue
            when = ps_date(r.get('InstalledOn'))
            out.append({'kb': kb, 'description': r.get('Description') or '',
                        'installed_on': when.strftime('%Y-%m-%d') if when else ''})
        out.sort(key=lambda h: h['installed_on'])
        return out


def newest_hotfix_date(inventory):
    """ISO date of the most recently installed hotfix, or '' when unknown."""
    dates = [h.get('installed_on') for h in inventory.get('hotfixes') or []
             if isinstance(h, dict) and h.get('installed_on')]
    return max(dates) if dates else ''


def save_snapshot(inventory, path):
    d = os.path.dirname(os.path.abspath(path))
    os.makedirs(d, exist_ok=True)
    with open(path, 'w', encoding='utf-8') as f:
        json.dump(inventory, f, indent=2)


def load_snapshot(path):
    with open(path, 'r', encoding='utf-8') as f:
        inv = json.load(f)
    if not isinstance(inv, dict) or 'os' not in inv or 'software' not in inv:
        raise ValueError('not an inventory snapshot (needs "os" and "software")')
    inv.setdefault('hotfixes', [])
    return inv


# A deliberately outdated Windows 10 machine, patched to December 2023.
DEMO_INVENTORY = {
    'schema': 1,
    'os': describe_os('Windows 10 Pro', '19045', 3803, '22H2', 'Professional', 'Client', 'AMD64'),
    'software': [
        {'name': '7-Zip 19.00 (x64)', 'version': '19.00', 'publisher': 'Igor Pavlov'},
        {'name': 'Contoso Label Printer Utility', 'version': '2.1.0', 'publisher': 'Contoso Ltd'},
        {'name': 'Git', 'version': '2.39.0', 'publisher': 'The Git Development Community'},
        {'name': 'Google Chrome', 'version': '115.0.5790.102', 'publisher': 'Google LLC'},
        {'name': 'Microsoft 365 - en-us', 'version': '16.0.16731.20234', 'publisher': 'Microsoft Corporation'},
        {'name': 'Mozilla Firefox (x64 en-US)', 'version': '104.0.2', 'publisher': 'Mozilla'},
        {'name': 'Node.js', 'version': '18.12.0', 'publisher': 'Node.js Foundation'},
        {'name': 'Notepad++ (64-bit x64)', 'version': '8.4.1', 'publisher': 'Notepad++ Team'},
        {'name': 'PuTTY release 0.76 (64-bit)', 'version': '0.76.0.0', 'publisher': 'Simon Tatham'},
        {'name': 'Python 3.9.0 (64-bit)', 'version': '3.9.150.0', 'publisher': 'Python Software Foundation'},
        {'name': 'VLC media player', 'version': '3.0.16', 'publisher': 'VideoLAN'},
        {'name': 'WinRAR 6.11 (64-bit)', 'version': '6.11.0', 'publisher': 'win.rar GmbH'},
    ],
    'hotfixes': [
        {'kb': 'KB5033372', 'description': 'Security Update', 'installed_on': '2023-12-12'},
    ],
}
