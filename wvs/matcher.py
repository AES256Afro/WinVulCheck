"""Match the inventory against the CVE store.

How a CVE is decided for one installed product:

  * A record with NVD configurations is evaluated as NVD defines them: nodes
    of CPE criteria joined by AND/OR, each criterion a product plus a version
    range. "Application X running on operating system Y" only matches when
    Y is this Windows.
  * A record without configurations is evaluated on the vendor's "affected"
    ranges. Vendors write these in several dialects; see affected_status().
  * Windows itself is matched by release (for example Windows 11 25H2) and by
    the full build number 10.0.<build>.<revision>.

Which records are looked at for a product comes from PRODUCTS below. Software
without an entry is tried by name (see guess_keys); those results are kept
apart as "matched by name" because a name can collide.
"""
import json
import os
import re
from datetime import datetime, timedelta
from functools import lru_cache

from .cve_fetcher import name_key, norm
from .versioncmp import compare_versions, parse_cpe as _parse_cpe, version_in_range

parse_cpe = lru_cache(maxsize=65536)(_parse_cpe)

UNBOUNDED_MAX_AGE_DAYS = 365


# ------------------------------------------------------------ product map ----
def _name_version(pattern):
    """Version taken from the display name, for installers whose DisplayVersion
    is in another scheme (Python reports 3.13.14 as 3.13.14150.0)."""
    rx = re.compile(pattern, re.I)

    def get(item):
        m = rx.search(item.get('name') or '')
        return m.group(1) if m else item.get('version') or ''
    return get


def _brave_version(item):
    # Brave prefixes its own version with the Chromium major: 158.1.100.62.
    parts = (item.get('version') or '').split('.')
    return '.'.join(parts[1:]) if len(parts) == 4 else item.get('version') or ''


def _java_version(item):
    m = re.search(r'java(?:\(tm\))?(?: se runtime environment)? (\d+) update (\d+)',
                  item.get('name') or '', re.I)
    if m:
        return '1.%s.0.%s' % (m.group(1), m.group(2))
    return (item.get('version') or '').split('+')[0]


def P(match, names=(), winget=(), update='', version=None, pub=None, skip='', esr_of='',
      sdk_bands=False, line=1):
    """One product map entry.

    match   regex searched in the lowercased display name
    pub     optional regex the lowercased publisher must match too
    names   (vendor, product) pairs as NVD or the vendor spell them; {major}
            and {minor} are filled from the installed version
    winget  candidate winget package ids ({major}/{minor} allowed); one is
            only put in a command if winget reports it installed
    update  how to update without winget
    skip    reason this product cannot be compared by version
    esr_of  key of the product this is the extended-support edition of
    line    how many leading version numbers name a release line that gets
            its own fixes (Python 3.13 and 3.14: 2)
    sdk_bands  Microsoft files .NET SDK versions (8.0.132, 8.0.426) under the
            runtime's name; a runtime patch number never reaches 100, so
            such ranges are left out instead of flagging every runtime
    """
    return {'match': re.compile(match), 'pub': re.compile(pub) if pub else None,
            'names': tuple(names), 'winget': (winget,) if isinstance(winget, str) else tuple(winget),
            'update': update, 'version': version, 'skip': skip, 'esr_of': esr_of,
            'sdk_bands': sdk_bands, 'line': line}


_SELF_UPDATING = 'It updates itself; restart it to apply a pending update.'

PRODUCTS = [
    # --- browsers
    P(r'^google chrome$', [('google', 'chrome')], 'Google.Chrome',
      'Chrome menu > Help > About Google Chrome, then Relaunch.'),
    P(r'^microsoft edge$', [('microsoft', 'edge_chromium'), ('microsoft', 'edge'),
                            ('microsoft', 'Microsoft Edge (Chromium-based)'),
                            ('microsoft', 'Microsoft Edge for Windows')], 'Microsoft.Edge',
      'Edge menu > Help and feedback > About Microsoft Edge, then Restart.'),
    P(r'^microsoft edge webview2 runtime$', [('microsoft', 'edge_chromium'),
                                             ('microsoft', 'Microsoft Edge (Chromium-based)')],
      'Microsoft.EdgeWebView2Runtime', _SELF_UPDATING),
    P(r'^mozilla firefox esr\b', [('mozilla', 'firefox_esr'), ('mozilla', 'Firefox ESR')],
      'Mozilla.Firefox.ESR', 'Firefox menu > Help > About Firefox.', esr_of='mozilla:firefox'),
    P(r'^mozilla firefox\b', [('mozilla', 'firefox')], 'Mozilla.Firefox',
      'Firefox menu > Help > About Firefox, then Restart.'),
    P(r'^mozilla thunderbird\b', [('mozilla', 'thunderbird')], 'Mozilla.Thunderbird',
      'Thunderbird menu > Help > About Thunderbird.'),
    P(r'^brave$', [('brave', 'brave'), ('brave', 'browser')], 'Brave.Brave',
      'Brave menu > Help > About Brave.', version=_brave_version),
    P(r'^opera( gx)? stable\b', [('opera', 'opera_browser'), ('opera', 'opera')], 'Opera.Opera',
      'Opera menu > Update & Recovery.'),
    # --- Microsoft
    P(r'^microsoft 365\b|^microsoft office\b', skip='Microsoft records Office fixes per update '
      'channel, not as a comparable version. Keep updates on: File > Account > Update Options.'),
    P(r'^microsoft visual studio code\b', [('microsoft', 'visual_studio_code')],
      ('Microsoft.VisualStudioCode',), 'VS Code: Help > Check for Updates.'),
    P(r'^visual studio (community|professional|enterprise|build tools) 2022\b',
      [('microsoft', 'visual_studio_2022'),
       ('microsoft', 'Microsoft Visual Studio 2022 version {major}.{minor}')],
      update='Open Visual Studio Installer and choose Update.'),
    P(r'^visual studio (community|professional|enterprise|build tools) 2019\b',
      [('microsoft', 'visual_studio_2019')],
      update='Open Visual Studio Installer and choose Update.'),
    P(r'^microsoft (windows desktop runtime|\.net runtime) ',
      [('microsoft', '.net'), ('microsoft', '.NET {major}.{minor}'),
       ('microsoft', '.NET {major}.{minor} runtime')],
      ('Microsoft.DotNet.DesktopRuntime.{major}', 'Microsoft.DotNet.Runtime.{major}'),
      'Install the current .NET {major}.{minor} runtime from dotnet.microsoft.com/download.',
      version=_name_version(r'(\d+\.\d+\.\d+)'), sdk_bands=True, line=2),
    P(r'^microsoft asp\.net core \d', [('microsoft', 'asp.net_core'),
                                       ('microsoft', 'ASP.NET Core {major}.{minor}')],
      'Microsoft.DotNet.AspNetCore.{major}',
      'Install the current ASP.NET Core {major}.{minor} runtime from dotnet.microsoft.com/download.',
      version=_name_version(r'(\d+\.\d+\.\d+)'), sdk_bands=True, line=2),
    P(r'^powershell \d', [('microsoft', 'powershell'), ('microsoft', 'PowerShell {major}.{minor}')],
      'Microsoft.PowerShell', 'Install the current PowerShell release from aka.ms/powershell.'),
    P(r'^microsoft onedrive$', [('microsoft', 'onedrive')], 'Microsoft.OneDrive', _SELF_UPDATING),
    P(r'^(microsoft )?sql server management studio\b',
      [('microsoft', 'sql_server_management_studio')]),
    # --- developer tools and runtimes
    P(r'^git$|^git version ', [('git-scm', 'git'), ('git', 'git'), ('git-for-windows', 'git'),
                               ('git_for_windows_project', 'git_for_windows')], 'Git.Git',
      'Run "git update-git-for-windows" or install the current Git for Windows.'),
    P(r'^node\.js$', [('nodejs', 'node.js'), ('nodejs', 'node'), ('nodejs', 'nodejs')],
      ('OpenJS.NodeJS.{major}', 'OpenJS.NodeJS.LTS', 'OpenJS.NodeJS'),
      'Install the current release of your Node.js line from nodejs.org.'),
    P(r'^python \d+\.\d+\.\d+\S* \(', [('python', 'python'),
                                       ('Python Software Foundation', 'CPython')],
      'Python.Python.{major}.{minor}',
      'Install the current Python {major}.{minor} from python.org.',
      version=_name_version(r'python (\d+\.\d+\.\d+\S*) \('), line=2),
    P(r'^go programming language\b', [('golang', 'go')], 'GoLang.Go',
      version=_name_version(r'go(\d+\.\d+(?:\.\d+)?)')),
    P(r'^java(\(tm\))? (\d+ update|se )', [('oracle', 'jre'), ('oracle', 'jdk')],
      'Oracle.JavaRuntimeEnvironment', 'Install the current Java release from java.com.',
      version=_java_version),
    P(r'^eclipse temurin\b|^openjdk\b', [('oracle', 'openjdk'), ('eclipse', 'temurin')],
      update='Install the current build of your JDK line from adoptium.net.',
      version=_java_version),
    P(r'^docker desktop$', [('docker', 'desktop'), ('docker', 'docker_desktop')],
      'Docker.DockerDesktop', 'Docker Desktop: Settings > Software updates.'),
    P(r'^github desktop$', [('github', 'desktop'), ('desktop', 'desktop')], 'GitHub.GitHubDesktop',
      _SELF_UPDATING),
    P(r'^rustup\b', [('rust-lang', 'rustup')], 'Rustlang.Rustup', 'Run "rustup self update".'),
    P(r'^proton mail bridge$', [('proton', 'mail_bridge'), ('protonmail', 'bridge'),
                                ('ProtonMail', 'proton-bridge')], 'Proton.ProtonMailBridge'),
    P(r'^microsoft visual c\+\+ .*redistributable', skip='Runtime library: Microsoft services it '
      'through Windows Update and publishes no comparable version ranges.'),
    P(r'^github cli$', [('github', 'cli'), ('cli', 'cli')], 'GitHub.cli'),
    P(r'^uv$', [('astral', 'uv'), ('astral-sh', 'uv')], 'astral-sh.uv', 'Run "uv self update".',
      pub=r'astral'),
    P(r'^notepad\+\+', [('notepad-plus-plus', 'notepad++'), ('notepad-plus-plus', 'notepad-plus-plus'),
                        ('Notepad++ Project', 'Notepad++'), ('Notepad++', 'Notepad++')],
      'Notepad++.Notepad++', 'Notepad++: ? menu > Update Notepad++.'),
    P(r'^intellij idea\b', [('jetbrains', 'intellij_idea')],
      update='IntelliJ IDEA: Help > Check for Updates.'),
    P(r'^pycharm\b', [('jetbrains', 'pycharm')], update='PyCharm: Help > Check for Updates.'),
    P(r'^unity \d', [('unity', 'editor'), ('unity3d', 'unity_editor')],
      update='Install the patched editor version through Unity Hub.'),
    P(r'^putty\b', [('putty', 'putty')], 'PuTTY.PuTTY',
      version=_name_version(r'release (\d+\.\d+)')),
    P(r'^winscp\b', [('winscp', 'winscp')], 'WinSCP.WinSCP'),
    P(r'^wireshark\b', [('wireshark', 'wireshark'), ('Wireshark Foundation', 'Wireshark')],
      'WiresharkFoundation.Wireshark'),
    P(r'^nmap\b', [('nmap', 'nmap')], 'Insecure.Nmap'),
    P(r'^openssl \d', [('openssl', 'openssl')], version=_name_version(r'openssl (\d+\.\d+\.\d+\w*)')),
    P(r'^ollama\b', [('ollama', 'ollama')], 'Ollama.Ollama', _SELF_UPDATING),
    P(r'^oracle (vm )?virtualbox\b', [('oracle', 'vm_virtualbox'),
                                      ('Oracle Corporation', 'Oracle VM VirtualBox')],
      'Oracle.VirtualBox'),
    P(r'^vmware workstation\b', [('vmware', 'workstation')]),
    # --- utilities
    P(r'^7-zip\b', [('7-zip', '7-zip')], '7zip.7zip',
      '7-Zip has no updater: install the current version from 7-zip.org.'),
    P(r'^winrar\b', [('rarlab', 'winrar')], 'RARLab.WinRAR',
      'WinRAR has no updater: install the current version from rarlab.com.'),
    P(r'^vlc media player$', [('videolan', 'vlc_media_player'), ('videolan', 'vlc')],
      'VideoLAN.VLC', 'VLC: Help > Check for Updates.'),
    P(r'^ffmpeg$', [('ffmpeg', 'ffmpeg')], 'Gyan.FFmpeg'),
    P(r'^calibre\b', [('calibre-ebook', 'calibre'), ('kovidgoyal', 'calibre')], 'calibre.calibre'),
    P(r'^qbittorrent\b', [('qbittorrent', 'qbittorrent')], 'qBittorrent.qBittorrent'),
    P(r'^obsidian$', [('obsidian', 'obsidian')], 'Obsidian.Obsidian',
      'Obsidian: Settings > General > Check for updates.'),
    P(r'^paint\.net$', [('dotpdn', 'paint.net')], 'dotPDN.PaintDotNet'),
    P(r'^irfanview\b', [('irfanview', 'irfanview')], 'IrfanSkiljan.IrfanView'),
    P(r'^gimp \d', [('gimp', 'gimp')], ('GIMP.GIMP', 'GIMP.GIMP.3')),
    P(r'^inkscape\b', [('inkscape', 'inkscape')], 'Inkscape.Inkscape'),
    P(r'^blender\b', [('blender', 'blender'), ('Blender Foundation', 'Blender')],
      'BlenderFoundation.Blender'),
    P(r'^audacity\b', [('audacityteam', 'audacity')], 'Audacity.Audacity'),
    P(r'^imagemagick\b', [('imagemagick', 'imagemagick')], 'ImageMagick.ImageMagick',
      version=_name_version(r'imagemagick (\d+\.\d+\.\d+-\d+)')),
    P(r'^gpl ghostscript\b', [('artifex', 'ghostscript')]),
    P(r'^libreoffice\b', [('libreoffice', 'libreoffice'), ('The Document Foundation', 'LibreOffice')],
      'TheDocumentFoundation.LibreOffice'),
    P(r'^adobe acrobat\b', [('adobe', 'acrobat_reader_dc'), ('adobe', 'acrobat_dc'),
                            ('adobe', 'acrobat_reader'), ('adobe', 'acrobat'),
                            ('adobe', 'Acrobat Reader'), ('adobe', 'Acrobat Reader DC')],
      'Adobe.Acrobat.Reader.64-bit', 'Acrobat: Menu > Help > Check for updates.'),
    P(r'^foxit (pdf )?reader\b', [('foxit', 'pdf_reader'), ('foxitsoftware', 'foxit_reader'),
                                  ('Foxit Software Inc.', 'Foxit PDF Reader')], 'Foxit.FoxitReader'),
    P(r'^sumatrapdf\b', [('sumatrapdfreader', 'sumatrapdf')], 'SumatraPDF.SumatraPDF'),
    P(r'^keepassxc\b', [('keepassxc', 'keepassxc')], 'KeePassXCTeam.KeePassXC'),
    P(r'^keepass password safe\b', [('keepass', 'keepass')], 'DominikReichl.KeePass'),
    P(r'^veracrypt\b', [('idrix', 'veracrypt'), ('veracrypt', 'veracrypt')], 'IDRIX.VeraCrypt'),
    P(r'^itunes$', [('apple', 'itunes')], 'Apple.iTunes'),
    P(r'^icloud$', [('apple', 'icloud')], 'Apple.iCloud'),
    P(r'^samsung magician$', [('samsung', 'magician')],
      update='Samsung Magician offers its update when it starts.'),
    P(r'^steam$', skip='The Steam client updates itself at every start; the version in the '
      'registry is the installer version, not the client version.'),
    # --- communication and remote access
    P(r'^zoom( workplace)?( \(|$)', [('zoom', 'zoom'), ('zoom', 'meetings'),
                                    ('zoom', 'workplace_desktop')], 'Zoom.Zoom',
      'Zoom: profile picture > Check for Updates.', version=_name_version(r'^$')),
    P(r'^signal \d', [('signal', 'signal-desktop')], 'OpenWhisperSystems.Signal', _SELF_UPDATING),
    P(r'^discord$', [('discord', 'discord')], 'Discord.Discord', _SELF_UPDATING),
    P(r'^telegram desktop\b', [('telegram', 'telegram_desktop')], 'Telegram.TelegramDesktop'),
    P(r'^teamviewer\b', [('teamviewer', 'teamviewer')], 'TeamViewer.TeamViewer'),
    P(r'^anydesk\b', [('anydesk', 'anydesk')], 'AnyDesk.AnyDesk'),
    P(r'^rustdesk\b', [('rustdesk', 'rustdesk'), ('rustdesk-client', 'RustDesk Client')],
      'RustDesk.RustDesk'),
    P(r'^ultravnc\b', [('uvnc', 'ultravnc')]),
    P(r'^tightvnc\b', [('tightvnc', 'tightvnc')]),
    P(r'^tailscale$', [('tailscale', 'tailscale')], 'Tailscale.Tailscale',
      'Tailscale tray icon > About > Check for updates.', pub=r'tailscale'),
    P(r'^proton vpn$', [('protonvpn', 'protonvpn'), ('proton', 'protonvpn')], 'Proton.ProtonVPN'),
    P(r'^mullvad vpn\b', [('mullvad', 'mullvad_vpn'), ('mullvad', 'mullvadvpn-app')],
      'MullvadVPN.MullvadVPN'),
    P(r'^openvpn\b', [('openvpn', 'openvpn')], 'OpenVPNTechnologies.OpenVPN'),
    P(r'^wireguard$', [('wireguard', 'wireguard')], 'WireGuard.WireGuard'),
    P(r'^forticlient\b', [('fortinet', 'forticlient'), ('fortinet', 'FortiClientWindows')]),
    P(r'^globalprotect\b', [('paloaltonetworks', 'globalprotect'),
                            ('Palo Alto Networks', 'GlobalProtect App')]),
    P(r'^cisco (secure client|anyconnect)\b', [('cisco', 'secure_client'),
                                               ('cisco', 'anyconnect_secure_mobility_client')]),
    P(r'^citrix workspace\b', [('citrix', 'workspace')]),
    # --- servers and media
    P(r'^plex media server\b', [('plex', 'media_server'), ('plex', 'Plex Media Server')],
      'Plex.PlexMediaServer', 'Plex Media Server tray icon > Check for Updates.'),
    P(r'^postgresql \d', [('postgresql', 'postgresql')]),
    P(r'^mysql server\b', [('oracle', 'mysql'), ('Oracle Corporation', 'MySQL Server')]),
    P(r'^mariadb \d', [('mariadb', 'mariadb'), ('mariadb', 'server')]),
    P(r'^mongodb \d', [('mongodb', 'mongodb'), ('mongodb', 'MongoDB Server')]),
    # --- vendor tools
    P(r'^amd software$', [('amd', 'radeon_software')],
      update='AMD Software: Settings > System > Check for Updates.'),
    P(r'^nvidia geforce experience\b', [('nvidia', 'geforce_experience')]),
    P(r'^armoury crate\b', [('asus', 'armoury_crate')]),
    P(r'^dell supportassist\b', [('dell', 'supportassist_for_home_pcs')]),
    P(r'^lenovo vantage\b', [('lenovo', 'vantage')]),
    P(r'^hp support assistant\b', [('hp', 'support_assistant')]),
]

# Start-menu shortcuts that browsers register as "installed programs".
_WEB_APP_PUBLISHER = re.compile(r'^(google\\chrome|microsoft\\edge|bravesoftware\\|chromium\\)', re.I)


def _version_parts(version):
    nums = re.findall(r'\d+', version or '')
    return {'major': nums[0] if nums else '', 'minor': nums[1] if len(nums) > 1 else '0'}


USER_PRODUCTS_FILE = 'user_products.json'


def load_user_products(path):
    """Entries the person approved in the window (data\\user_products.json)."""
    try:
        with open(path, 'r', encoding='utf-8') as f:
            return list(json.load(f).get('products') or [])
    except (OSError, ValueError, AttributeError):
        return []


def save_user_product(path, entry):
    """Add or replace (by its match pattern) one approved entry."""
    products = [p for p in load_user_products(path) if p.get('match') != entry['match']]
    products.append(entry)
    os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
    with open(path, 'w', encoding='utf-8') as f:
        json.dump({'products': products}, f, indent=1)


def use_user_products(raw_entries):
    """Put approved entries after the built-in map (which always wins), in
    place of any added before. Returns how many were usable."""
    PRODUCTS[:] = [e for e in PRODUCTS if not e.get('user')]
    used = 0
    for raw in raw_entries:
        try:
            entry = P(raw['match'], [tuple(n) for n in raw.get('names') or []],
                      raw.get('winget') or (), raw.get('update') or '', line=int(raw.get('line') or 1))
        except (KeyError, TypeError, ValueError, re.error):
            continue
        if not entry['names'] or any(len(n) != 2 for n in entry['names']):
            continue
        entry['user'] = True
        PRODUCTS.append(entry)
        used += 1
    return used


def find_entry(item):
    name = (item.get('name') or '').lower().strip()
    pub = (item.get('publisher') or '').lower()
    for entry in PRODUCTS:
        if entry['match'].search(name) and (not entry['pub'] or entry['pub'].search(pub)):
            return entry
    return None


def fill(text, version):
    """Fill {major}/{minor} in a map string from an installed version."""
    try:
        return text.format(**_version_parts(version))
    except (KeyError, IndexError, ValueError):
        return text


# ---------------------------------------------------------- name guessing ----
_ARCH_NOISE = re.compile(
    r'\((?:[^)]*\b(?:x64|x86|64-?bit|32-?bit|arm64|user|machine|en-us|remove only)\b[^)]*)\)'
    r'|\b(?:x64|x86|amd64|arm64|64-?bit|32-?bit|64 ?bit|32 ?bit)\b', re.I)
_VERSION_TAIL = re.compile(r'(?:\s+version)?[\s\-_]+v?\d[\w.+\-]*$', re.I)
_COMPANY_WORDS = {'inc', 'llc', 'ltd', 'limited', 'corp', 'corporation', 'co', 'company',
                  'gmbh', 'ag', 'sa', 'srl', 'bv', 'pbc', 'oy', 'ab', 'aps', 'the', 'and',
                  'software', 'technologies', 'technology', 'systems', 'solutions', 'team',
                  'project', 'foundation', 'developers', 'development', 'community',
                  'contributors', 'studio', 'studios', 'games', 'entertainment', 'labs',
                  'group', 'international', 'electronics', 'computer'}


def clean_name(name):
    """Display name without architecture tags and the trailing version."""
    s = _ARCH_NOISE.sub(' ', name or '')
    for _ in range(3):
        t = _VERSION_TAIL.sub('', s.strip())
        if t == s:
            break
        s = t
    return ' '.join(s.replace(' - ', ' ').split())


def guess_keys(item):
    """Candidate index keys for software that has no product map entry.

    A key is vendor:product. The product is the cleaned display name (also
    tried without the publisher's words: "Samsung Magician" -> magician). The
    vendor has to come from the publisher or the name itself, which is what
    keeps an unrelated product that merely shares the name from matching.
    """
    name = clean_name(item.get('name'))
    words = re.findall(r'[a-z0-9]+', name.lower())
    pub_words = [w for w in re.findall(r'[a-z0-9]+', (item.get('publisher') or '').lower())
                 if w not in _COMPANY_WORDS]
    products = {norm(name)}
    rest = [w for w in words if w not in pub_words]
    if rest and len(rest) < len(words):
        products.add(''.join(rest))
    vendors = {norm(name), ''.join(pub_words)}
    vendors.update(w for w in pub_words if len(w) >= 3)
    if words and len(words[0]) >= 3:
        vendors.add(words[0])
    return {'%s:%s' % (v, p) for v in vendors for p in products
            if len(v) >= 2 and len(p) >= 5}


# ------------------------------------------------------- vendor "affected" ---
_OPEN_LOW = {'', '0', '0.0', '0.0.0', '0.0.0.0', '*', '-', 'unspecified', 'n/a', 'na',
             'none', 'unknown', 'all', 'all versions', 'any'}
_EVERYTHING = {'*', 'all', 'all versions', 'any'}
_COMPARATOR = re.compile(r'(<=|>=|<|>|=)\s*v?(\d[0-9A-Za-z.\-+_]*)')
_BEFORE = re.compile(r'^(?:before|prior to)\s+v?(\d[0-9A-Za-z.\-+_]*)$', re.I)
_VERSIONISH = re.compile(r'^v?\d[0-9A-Za-z.\-+_ ]*$')
_OTHER_OS = re.compile(r'linux|mac ?os|os ?x|darwin|android|\bios\b|ipados|iphone|unix|'
                       r'solaris|chrome ?os|harmonyos|freebsd', re.I)


def _nums(version):
    return [int(n) for n in re.findall(r'\d+', version or '')]


def parse_range(v):
    """One vendor version entry as a range dict, or None when not comparable.

    Keys: lo, lo_incl, hi, hi_incl (None = unbounded), prefix (a "140.*"
    upper bound), same_major (see below), status.
    """
    ver = (v.get('v') or '').strip()
    r = {'lo': None, 'lo_incl': True, 'hi': None, 'hi_incl': False, 'prefix': None,
         'same_major': False, 'status': v.get('status') or 'affected'}
    top = v.get('lt') if v.get('lt') is not None else v.get('le')
    if top is not None:
        r['hi_incl'] = v.get('lt') is None
        if ver.lower() not in _OPEN_LOW:
            if not _VERSIONISH.match(ver):
                return None
            r['lo'] = ver
        if top == '*':
            pass
        elif top.endswith('.*') and _VERSIONISH.match(top[:-2]):
            r['prefix'] = top[:-2]
        elif _VERSIONISH.match(top):
            r['hi'] = top
        else:
            return None  # Microsoft 365 Apps gives a URL as the upper bound
        if r['lo'] and r['hi'] and compare_versions(r['lo'], r['hi']) == 0:
            # Start equals end. Read literally that is an empty range or one
            # version, but the vendors who write it mean "up to this one":
            # Chrome repeats the fixed version (exclusive), Node.js gives the
            # last affected version of each release line (inclusive).
            r['lo'] = None
            r['same_major'] = r['hi_incl']
        return r
    before = _BEFORE.match(ver)
    if before:
        r['hi'] = before.group(1)
        return r
    comparators = _COMPARATOR.findall(ver)
    if comparators:
        for op, num in comparators:  # GitHub advisories: ">= 2.0.0, < 2.4.1"
            if op in ('>', '>='):
                r['lo'], r['lo_incl'] = num, op == '>='
            elif op in ('<', '<='):
                r['hi'], r['hi_incl'] = num, op == '<='
            else:
                r['lo'] = r['hi'] = num
                r['lo_incl'] = r['hi_incl'] = True
        return r
    if ver.lower() in _EVERYTHING:
        return r
    if ver.lower() not in _OPEN_LOW and _VERSIONISH.match(ver):
        r['lo'] = r['hi'] = ver
        r['hi_incl'] = True
        return r
    return None


def _in_range(version, r):
    if r['lo'] is not None:
        c = compare_versions(version, r['lo'])
        if c < 0 or (c == 0 and not r['lo_incl']):
            return False
    if r['hi'] is not None:
        c = compare_versions(version, r['hi'])
        if c > 0 or (c == 0 and not r['hi_incl']):
            return False
    if r['prefix'] is not None:
        want = _nums(r['prefix'])
        if _nums(version)[:len(want)] != want:
            return False
    if r['same_major'] and _nums(version)[:1] != _nums(r['hi'])[:1]:
        return False
    return True


def affected_status(version, entry):
    """Decide one vendor "affected" entry for an installed version.

    Returns (status, detail): status is 'affected', 'unaffected' or 'unknown';
    detail has 'range' (text), 'fixed' (version or ''), 'fix_exact' and
    'inferred' (True when a vendor dialect had to be interpreted).
    """
    ranges = [r for r in (parse_range(v) for v in entry.get('versions') or []) if r]
    for r in ranges:
        if _in_range(version, r):
            return r['status'], _detail(r)
    default = entry.get('default') or 'unknown'
    if default == 'affected' and (ranges or not entry.get('versions')):
        return 'affected', {'range': 'all versions not listed as fixed', 'fixed': '',
                            'fix_exact': False, 'inferred': False}
    if default == 'unknown' and ranges and all(r['status'] == 'unaffected' for r in ranges):
        # Mozilla's dialect: only the fixed lines are listed ("153.0.3 and up",
        # "140.9 within 140.*"). Anything older than the newest fix and not
        # inside a fixed line is affected.
        fixes = sorted((r['lo'] for r in ranges if r['lo']),
                       key=lambda lo: _nums(lo))
        if fixes and compare_versions(version, fixes[-1]) < 0:
            same_line = [lo for lo in fixes if _nums(lo)[:1] == _nums(version)[:1]
                         and compare_versions(version, lo) < 0]
            fixed = same_line[0] if same_line else fixes[-1]
            return 'affected', {'range': '< ' + fixed, 'fixed': fixed,
                                'fix_exact': True, 'inferred': True}
    return (default if default in ('affected', 'unaffected') else 'unknown'), None


def _detail(r):
    bits = []
    if r['lo'] is not None and r['lo'] != r['hi']:
        bits.append(('>= ' if r['lo_incl'] else '> ') + r['lo'])
    if r['hi'] is not None:
        if r['lo'] == r['hi']:
            bits.append('= ' + r['hi'])
        else:
            bits.append(('<= ' if r['hi_incl'] else '< ') + r['hi'])
    if r['prefix'] is not None:
        bits.append(r['prefix'] + '.*')
    exact = r['hi'] is not None and not r['hi_incl']
    fixed = r['hi'] if exact else ('after ' + r['hi'] if r['hi'] is not None else '')
    return {'range': ', '.join(bits) or 'all versions', 'fixed': fixed,
            'fix_exact': exact, 'inferred': r['same_major']}


def _platform_ok(platforms, arch=''):
    """False when a vendor entry is explicitly for other platforms only."""
    if not platforms:
        return True
    text = [str(p).lower() for p in platforms]
    if arch:  # Microsoft lists "x64-based Systems", "ARM64-based Systems", "32-bit Systems"
        tags = {'x64': 'x64', 'arm64': 'arm64', 'x86': '32-bit'}
        known = [p for p in text if any(t in p for t in tags.values())]
        if known:
            return any(tags.get(arch, arch) in p for p in known)
    return any('windows' in p or not _OTHER_OS.search(p) for p in text)


# ------------------------------------------------------------- Windows OS ----
_ORIGINAL_RELEASE = {'10': '1507', '11': '21h2'}


def os_target(os_info):
    """Describe this Windows install as a match target."""
    family = os_info.get('family') or ''
    display = (os_info.get('display_version') or '').lower()
    exact, vendor_names = set(), set()
    if os_info.get('is_server'):
        year = os_info.get('server_year') or ''
        if year:
            # Server 2022 "23H2 edition" is a separate product with its own builds.
            base = 'windowsserver' + year + ('23h2' if year == '2022' and display == '23h2' else '')
            exact.add('microsoft:' + base)
            edition = 'edition' if base.endswith('23h2') else ''
            vendor_names.update(('microsoft:' + base + edition,
                                 'microsoft:' + base + edition + 'servercoreinstallation'))
    elif family and display:
        exact.add('microsoft:windows%s%s' % (family, display))
        vendor_names.add('microsoft:windows%sversion%s' % (family, display))
        if family == '11' and display == '23h2':
            vendor_names.add('microsoft:windows11version22h3')  # Microsoft's own typo
    family_key = 'microsoft:windows' + family if family else ''
    return {
        'kind': 'os',
        'name': os_info.get('product_name') or 'Windows',
        'version': os_info.get('version') or '',
        'shown_version': os_info.get('build_full') or '',
        'keys': exact | vendor_names | ({family_key} if family_key else set()),
        'exact': exact, 'vendor_names': vendor_names, 'family_key': family_key,
        'family': family, 'display': display, 'arch': os_info.get('architecture') or '',
        'confidence': 'mapped', 'entry': None, 'esr_of': '',
    }


def _bounds(m):
    b = {}
    for short, name in (('si', 'start_incl'), ('se', 'start_excl'),
                        ('ei', 'end_incl'), ('ee', 'end_excl')):
        if m.get(short):
            b[name] = m[short]
    return b


def _os_criterion(cpe, m, osd):
    """How an operating-system criterion relates to this Windows.

    Returns False, 'platform' (it is some Windows: true, but says nothing
    about this build), 'bounded' (this build is inside a stated range) or
    'open' (this release is named with no fixed build on record).
    """
    if cpe['vendor'] != 'microsoft' or not osd:
        return False
    key = name_key(cpe['vendor'], cpe['product'])
    if key == 'microsoft:windows':
        return 'platform'
    hw = cpe['target_hw']
    if hw not in ('*', '-') and osd['arch'] and hw != osd['arch']:
        return False
    bounds = _bounds(m)
    if key in osd['exact']:
        if bounds:
            return 'bounded' if version_in_range(osd['version'], **bounds) else False
        if cpe['version'] in ('*', '-'):
            return 'open'
        return 'bounded' if compare_versions(osd['version'], cpe['version']) == 0 else False
    if key and key == osd['family_key']:
        # Older records name the family and put the release in the version
        # field: windows_10:1809, or windows_11:- for the first release.
        if bounds:
            return 'bounded' if version_in_range(osd['version'], **bounds) else False
        v = cpe['version']
        if v == '*':
            return 'open'
        if v == '-':
            return 'open' if osd['display'] == _ORIGINAL_RELEASE.get(osd['family']) else False
        return 'open' if v == osd['display'] else False
    return False


# ----------------------------------------------------------------- matcher ---
def _criterion_text(cpe, m):
    lo = ('>= ' + m['si']) if m.get('si') else ('> ' + m['se']) if m.get('se') else ''
    hi = ('< ' + m['ee']) if m.get('ee') else ('<= ' + m['ei']) if m.get('ei') else ''
    if lo or hi:
        return ', '.join(x for x in (lo, hi) if x)
    if cpe['version'] in ('*', '-'):
        return 'all versions'
    update = cpe['update'] if cpe['update'] not in ('*', '-') else ''
    return '= ' + cpe['version'] + (' ' + update if update else '')


_DATE_BOUND = re.compile(r'^(19|20)\d\d-\d\d-\d\d')


def _scheme_differs(installed, other):
    """True when two versions are clearly from different numbering schemes
    (26.213 against 2024.11050). Only used for name matches."""
    a, b = _nums(installed)[:1], _nums(other)[:1]
    if not a or not b or 0 in (a[0], b[0]):
        return False
    return max(a[0], b[0]) >= 50 * min(a[0], b[0])


class Matcher:
    def __init__(self, store):
        self.store = store

    def run(self, inventory):
        """Match everything. Returns {'findings', 'coverage', 'superseded'}."""
        os_info = inventory.get('os') or {}
        osd = os_target(os_info) if os_info.get('version') else None
        dates = [h.get('installed_on') for h in inventory.get('hotfixes') or []
                 if isinstance(h, dict) and h.get('installed_on')]
        self.newest_hotfix = max(dates) if dates else ''
        self.osd = osd
        self.unbounded_cutoff = (datetime.now() - timedelta(days=UNBOUNDED_MAX_AGE_DAYS)
                                 ).strftime('%Y-%m-%d')

        targets, coverage = [], []
        for item in inventory.get('software') or []:
            target, row = self._app_target(item)
            coverage.append(row)
            if target:
                target['row'] = row
                targets.append(target)
        # Installed products by key, for criteria that name a second product
        # ("plugin X when used with application Y").
        self.installed = {}
        for t in targets:
            for key in t['keys']:
                self.installed.setdefault(key, []).append(t)

        findings, superseded = [], 0
        if osd and osd['keys']:
            row = {'name': osd['name'], 'version': osd['shown_version'], 'publisher': 'Microsoft',
                   'status': 'checked', 'records': 0, 'affected': 0, 'unversioned': 0, 'note': ''}
            coverage.insert(0, row)
            osd['row'] = row
            found, superseded = self._match_target(osd)
            findings.extend(found)
        for t in targets:
            found, _ = self._match_target(t)
            findings.extend(found)
        return {'findings': findings, 'coverage': coverage, 'superseded': superseded,
                'unversioned': sum(r['unversioned'] for r in coverage)}

    # ------------------------------------------------------------ targets ----
    def _app_target(self, item):
        row = {'name': item.get('name') or '', 'version': item.get('version') or '',
               'publisher': item.get('publisher') or '', 'status': 'no-data',
               'records': 0, 'affected': 0, 'unversioned': 0, 'note': ''}
        if _WEB_APP_PUBLISHER.match(row['publisher']):
            row.update(status='not-comparable', note='Browser web-app shortcut, not a program.')
            return None, row
        entry = find_entry(item)
        if entry and entry['skip']:
            row.update(status='not-comparable', note=entry['skip'])
            return None, row
        version = (entry['version'](item) if entry and entry['version']
                   else item.get('version') or '').strip()
        if entry:
            keys = {name_key(v, fill(p, version)) for v, p in entry['names']}
        else:
            keys = guess_keys(item)
        if not re.match(r'v?\d', version):
            if entry:
                row.update(status='no-version', note='Installed version is not recorded.')
            return None, row
        target = {'kind': 'app', 'name': row['name'], 'version': version,
                  'shown_version': version, 'keys': keys, 'entry': entry,
                  'confidence': 'mapped' if entry else 'name',
                  'esr_of': entry['esr_of'] if entry else ''}
        if target['esr_of']:
            target['keys'] = keys | {target['esr_of']}
        return target, row

    def _match_target(self, target):
        row = target['row']
        cves = self.store.candidates(target['keys'])
        row['records'] = len(cves)
        if target['kind'] == 'app':
            row['status'] = ('checked' if target['entry'] else
                             'name-matched' if cves else 'no-data')
        findings, superseded = [], 0
        for cve in cves:
            hit = (self._eval_configs(cve, target) if cve.get('configs')
                   else self._eval_affected(cve, target))
            if not hit:
                continue
            if hit.get('open'):
                # No fixed build on record. Windows updates are cumulative, so
                # an update installed after the CVE was published contains its
                # fix; without such an update on record it counts as open.
                if not self.newest_hotfix or self.newest_hotfix >= (cve.get('published') or ''):
                    superseded += 1
                    continue
                hit['inferred'] = True
            if hit.get('unbounded'):
                # "All versions" with no fixed version on record. For a recent
                # CVE that can be true; for an old one it nearly always means
                # the record was never given version data (the 2017 CVEs of
                # the retired EdgeHTML browser are filed under plain "edge").
                if (cve.get('published') or '') < self.unbounded_cutoff:
                    row['unversioned'] += 1
                    continue
                hit['inferred'] = True
            findings.append(self._finding(cve, target, hit))
        row['affected'] = len(findings)
        return findings, superseded

    # ----------------------------------------------------- NVD criteria ------
    def _criterion(self, m, target):
        """(truth, hit) for one CPE criterion. hit is set when the criterion
        is about the target itself and the target's version is inside it."""
        cpe = parse_cpe(m['cpe'])
        if not cpe:
            return False, None
        if cpe['part'] == 'o':
            kind = _os_criterion(cpe, m, self.osd)
            if not kind:
                return False, None
            if target['kind'] == 'os' and kind != 'platform':
                return True, {'m': m, 'cpe': cpe, 'open': kind == 'open'}
            return True, None
        if cpe['part'] != 'a':
            return False, None  # hardware cannot be checked from here
        tsw = cpe['target_sw']
        if tsw not in ('*', '-') and not tsw.startswith('windows'):
            return False, None  # the Android, iOS, macOS or npm-package namesake
        key = name_key(cpe['vendor'], cpe['product'])
        if target['kind'] == 'app' and key in target['keys']:
            esr = cpe['sw_edition'] == 'esr'
            if esr != (key == target['esr_of']) and (esr or target['esr_of']):
                return False, None
            ok = self._version_matches(cpe, m, target)
            unbounded = cpe['version'] == '*' and not _bounds(m)
            return ok, ({'m': m, 'cpe': cpe, 'open': False, 'unbounded': unbounded} if ok else None)
        for other in self.installed.get(key, ()):
            if other is not target and self._version_matches(cpe, m, other):
                return True, None
        return False, None

    @staticmethod
    def _version_matches(cpe, m, target):
        version = target['version']
        bounds = _bounds(m)
        if any(_DATE_BOUND.match(b) for b in bounds.values()):
            return False  # "fixed on 2020-06-15": not comparable with a version
        if target['confidence'] == 'name':
            if any(_scheme_differs(version, b) for k, b in bounds.items() if k.startswith('end')):
                return False
        if bounds:
            return version_in_range(version, **bounds)
        v = cpe['version']
        if v == '*':
            return True
        if v == '-':
            return False  # "no version recorded": cannot be confirmed either way
        if cpe['update'] not in ('*', '-'):
            v = v + '.' + cpe['update']
        return compare_versions(version, v) == 0

    def _eval_configs(self, cve, target):
        best = None
        for conf in cve['configs']:
            hits, node_results = [], []
            for node in conf['nodes']:
                results = []
                for m in node['match']:
                    ok, hit = self._criterion(m, target)
                    results.append(ok)
                    if hit and m.get('vuln', True):
                        hits.append(hit)
                r = all(results) if node.get('op') == 'AND' else any(results)
                node_results.append(not r if node.get('neg') else r)
            truth = all(node_results) if conf.get('op') == 'AND' else any(node_results)
            if conf.get('neg'):
                truth = not truth
            if not truth or not hits:
                continue
            # Prefer the criterion that names a fixed version.
            hits.sort(key=lambda h: (h['open'], bool(h.get('unbounded')), not h['m'].get('ee'),
                                     not h['m'].get('ei')))
            h = hits[0]
            found = {'range': _criterion_text(h['cpe'], h['m']),
                     'fixed': h['m'].get('ee') or ('after ' + h['m']['ei'] if h['m'].get('ei') else ''),
                     'fix_exact': bool(h['m'].get('ee')), 'open': h['open'],
                     'unbounded': bool(h.get('unbounded')), 'inferred': False, 'basis': 'NVD'}
            if best is None or (best['open'] and not found['open']) or \
                    (best['unbounded'] and not found['unbounded']) or \
                    (found['fix_exact'] and not best['fix_exact']):
                best = found
        return best

    # ---------------------------------------------------- vendor ranges ------
    def _eval_affected(self, cve, target):
        names = target['vendor_names'] if target['kind'] == 'os' else target['keys']
        arch = target['arch'] if target['kind'] == 'os' else ''
        sdk_bands = bool(target['entry'] and target['entry']['sdk_bands'])
        best = None
        for entry in cve.get('affected') or []:
            if name_key(entry['vendor'], entry['product']) not in names:
                continue
            if not _platform_ok(entry.get('platforms'), arch):
                continue
            status, detail = affected_status(target['version'], entry)
            if status != 'affected' or not detail:
                continue
            if target['confidence'] == 'name' and _scheme_differs(
                    target['version'], detail['fixed'].replace('after ', '')):
                continue
            if sdk_bands and len(_nums(detail['fixed'])) >= 3 and _nums(detail['fixed'])[2] >= 100:
                continue
            detail = dict(detail, open=False, basis='vendor',
                          unbounded=detail['range'] == 'all versions')
            if best is None or (detail['fix_exact'] and not best['fix_exact']):
                best = detail
        return best

    # ----------------------------------------------------------- finding -----
    def _finding(self, cve, target, hit):
        cvss = cve.get('cvss') or {}
        kev = cve.get('kev') or {}
        if target['confidence'] == 'name':
            confidence = 'name'
        elif hit.get('inferred'):
            confidence = 'likely'
        else:
            confidence = 'confirmed'
        refs = cve.get('refs') or []
        entry = target['entry']
        return {
            'cve_id': cve['id'],
            'published': cve.get('published') or '',
            'severity': cvss.get('severity') or 'Unknown',
            'cvss_score': cvss.get('score'),
            'cvss_vector': cvss.get('vector') or '',
            'kev': bool(kev),
            'kev_added': kev.get('added') or '',
            'kev_due': kev.get('due') or '',
            'component': target['kind'],
            'product': target['name'],
            'installed_version': target['shown_version'],
            'vulnerable_range': hit['range'],
            'fixed_in': hit['fixed'],
            'fix_exact': hit['fix_exact'],
            'confidence': confidence,
            'basis': hit['basis'],
            'winget': [fill(w, target['version']) for w in entry['winget']] if entry else [],
            'update_hint': fill(entry['update'], target['version']) if entry else '',
            'line_depth': entry['line'] if entry else 1,
            'description': cve.get('desc') or '',
            'advisory': refs[0][0] if refs else '',
            'nvd_url': 'https://nvd.nist.gov/vuln/detail/' + cve['id'],
        }
