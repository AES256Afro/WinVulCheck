"""Windows helpers: PowerShell runner, registry access, console colors."""
import ctypes
import json
import os
import re
import subprocess
import sys
import tempfile
from datetime import datetime, timedelta, timezone

try:
    import winreg
except ImportError:  # non-Windows host (demo and snapshot modes still work)
    winreg = None

HKLM = winreg.HKEY_LOCAL_MACHINE if winreg else None
HKCU = winreg.HKEY_CURRENT_USER if winreg else None
VIEW64 = getattr(winreg, 'KEY_WOW64_64KEY', 0) if winreg else 0
VIEW32 = getattr(winreg, 'KEY_WOW64_32KEY', 0) if winreg else 0


def is_windows():
    return os.name == 'nt'


def is_frozen():
    return bool(getattr(sys, 'frozen', False))


def app_home():
    """The folder that holds data\\ and reports\\. From source that is the
    project folder. The packaged exe uses %LOCALAPPDATA%\\WinVulCheck, so the
    250 MB CVE database does not land next to the exe on a Desktop or in a
    Downloads folder, and an exe under Program Files still has somewhere to write."""
    if not is_frozen():
        return os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    home = os.path.join(os.environ.get('LOCALAPPDATA') or os.path.expanduser('~'), 'WinVulCheck')
    iocs = os.path.join(home, 'data', 'iocs.json')
    if not os.path.exists(iocs):
        # The exe carries the empty known-bad hash list; copy it out once so it can be edited.
        os.makedirs(os.path.dirname(iocs), exist_ok=True)
        bundled = os.path.join(getattr(sys, '_MEIPASS', ''), 'data', 'iocs.json')
        if os.path.exists(bundled):
            with open(bundled, 'rb') as src, open(iocs, 'wb') as dst:
                dst.write(src.read())
    return home


def is_admin():
    if not is_windows():
        return False
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


def system_root():
    return os.environ.get('SystemRoot') or r'C:\Windows'


def _powershell_exe():
    # Full path: a powershell.exe planted earlier on PATH must never be run by
    # a security tool. Sysnative only exists for a 32-bit Python on 64-bit
    # Windows, where System32 would silently give the 32-bit PowerShell.
    for sub in ('Sysnative', 'System32'):
        p = os.path.join(system_root(), sub, 'WindowsPowerShell', 'v1.0', 'powershell.exe')
        if os.path.isfile(p):
            return p
    return 'powershell'


# Windows PowerShell writes to a pipe in the OEM code page unless told otherwise.
_PS_PREFIX = ("$ProgressPreference='SilentlyContinue';"
              "[Console]::OutputEncoding=[Text.Encoding]::UTF8;")


# Started from the desktop app (pythonw, no console), every child console
# program would otherwise flash its own window.
NO_WINDOW = getattr(subprocess, 'CREATE_NO_WINDOW', 0)


def run_ps(script, timeout=90):
    """Run a PowerShell snippet. Returns (ok, stdout_text, stderr_text)."""
    if not is_windows():
        return False, '', 'not on Windows'
    cmd = [_powershell_exe(), '-NoLogo', '-NoProfile', '-NonInteractive',
           '-ExecutionPolicy', 'Bypass', '-Command', _PS_PREFIX + script]
    try:
        p = subprocess.run(cmd, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                           stderr=subprocess.PIPE, timeout=timeout, creationflags=NO_WINDOW)
    except subprocess.TimeoutExpired:
        return False, '', 'PowerShell timed out after %ss' % timeout
    except OSError as e:
        return False, '', str(e)
    out = p.stdout.decode('utf-8', 'replace').lstrip('\ufeff').strip()
    err = p.stderr.decode('utf-8', 'replace').strip()
    return p.returncode == 0, out, err


def ps_json(script, timeout=90):
    """Run PowerShell that prints JSON and return the parsed value.

    Returns None when the command printed nothing (no objects). Raises
    RuntimeError when PowerShell failed or printed something that is not JSON.
    """
    ok, out, err = run_ps(script, timeout)
    if not out:
        if ok:
            return None
        raise RuntimeError((err.splitlines() or ['PowerShell failed'])[0][:300])
    try:
        return json.loads(out)
    except ValueError:
        pass
    # Warnings printed before the JSON: retry from the first line that opens it.
    lines = out.splitlines()
    for i, ln in enumerate(lines):
        if ln[:1] in '{[':
            try:
                return json.loads('\n'.join(lines[i:]))
            except ValueError:
                break
    raise RuntimeError('unexpected PowerShell output: %s' % out[:200])


def ps_json_with_input(script, data, timeout=120):
    """Like ps_json, with `data` available to the script as $in (from JSON).

    The data travels through a temp file because a command line is capped at
    about 32k characters, which a few hundred file paths exceed.
    """
    fd, path = tempfile.mkstemp(prefix='wvs-', suffix='.json')
    try:
        with os.fdopen(fd, 'w', encoding='utf-8') as f:
            json.dump(data, f)
        load = ("$in = Get-Content -LiteralPath '%s' -Raw -Encoding UTF8 | ConvertFrom-Json;"
                % path.replace("'", "''"))
        return ps_json(load + script, timeout)
    finally:
        try:
            os.remove(path)
        except OSError:
            pass


def as_list(value):
    """ConvertTo-Json prints one object bare and several as an array."""
    if value is None:
        return []
    return value if isinstance(value, list) else [value]


_PS_DATE = re.compile(r'/Date\((-?\d+)([+-]\d{4})?\)/')


def ps_date(value):
    """Convert a PowerShell 5.1 JSON date to a naive local datetime, or None."""
    if isinstance(value, dict):
        value = value.get('value') or value.get('DateTime')
    if not value or not isinstance(value, str):
        return None
    m = _PS_DATE.search(value)
    if m:
        try:
            utc = datetime(1970, 1, 1, tzinfo=timezone.utc) + timedelta(milliseconds=int(m.group(1)))
            return utc.astimezone().replace(tzinfo=None)
        except (OverflowError, OSError, ValueError):
            return None
    try:
        return datetime.fromisoformat(value[:19])
    except ValueError:
        return None


# ---------------------------------------------------------------- registry ---
def _open(hive, path, view):
    if winreg is None:
        raise OSError('registry unavailable')
    return winreg.OpenKey(hive, path, 0, winreg.KEY_READ | (VIEW64 if view is None else view))


def _plain(v):
    return v.decode('utf-8', 'replace') if isinstance(v, bytes) else v


def reg_get(hive, path, name, view=None):
    """One registry value, or None when the key or value is missing/unreadable."""
    try:
        with _open(hive, path, view) as k:
            return _plain(winreg.QueryValueEx(k, name)[0])
    except OSError:
        return None


def reg_values(hive, path, view=None):
    """All values of a key as {name: value}; empty when the key is missing."""
    out = {}
    try:
        with _open(hive, path, view) as k:
            for i in range(winreg.QueryInfoKey(k)[1]):
                name, value, _type = winreg.EnumValue(k, i)
                out[name] = _plain(value)
    except OSError:
        pass
    return out


def reg_subkeys(hive, path, view=None):
    try:
        with _open(hive, path, view) as k:
            return [winreg.EnumKey(k, i) for i in range(winreg.QueryInfoKey(k)[0])]
    except OSError:
        return []


def reg_key_exists(hive, path, view=None):
    try:
        with _open(hive, path, view):
            return True
    except OSError:
        return False


# ---------------------------------------------------------------- console ----
_COLORS = {
    'reset': '\x1b[0m', 'bold': '\x1b[1m', 'red': '\x1b[31m',
    'green': '\x1b[32m', 'yellow': '\x1b[33m', 'blue': '\x1b[34m',
    'cyan': '\x1b[36m', 'gray': '\x1b[90m',
}
_use_color = False


def enable_color():
    """Turn on ANSI colors when stdout is a console that can show them."""
    global _use_color
    if os.environ.get('NO_COLOR') or not sys.stdout.isatty():
        return
    if os.name == 'nt':
        try:
            k32 = ctypes.windll.kernel32
            h = k32.GetStdHandle(-11)
            mode = ctypes.c_uint32()
            if not k32.GetConsoleMode(h, ctypes.byref(mode)):
                return
            k32.SetConsoleMode(h, mode.value | 0x0004)  # virtual terminal processing
        except Exception:
            return
    _use_color = True


def c(text, color):
    if not _use_color or color not in _COLORS:
        return str(text)
    return _COLORS[color] + str(text) + _COLORS['reset']
