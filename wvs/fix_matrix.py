"""Turn findings into something a person can act on.

Two views of the same data:

  * the fix matrix: one row per CVE, worst first, with the action that closes it
  * the fix plan: one entry per product, because one update usually closes
    many CVEs at once

plus a PowerShell script that carries out the plan.
"""
import json
import os
import re
import subprocess
import tempfile

from . import winutil
from .versioncmp import compare_versions

SEVERITY_RANK = {'Critical': 4, 'High': 3, 'Medium': 2, 'Low': 1}
_WINGET_ID = re.compile(r'^[A-Za-z0-9][A-Za-z0-9.+\-_]*$')
# Answers every question winget or the installer would ask, so a copied
# command runs to the end without stopping for input.
WINGET_FLAGS = '--silent --accept-package-agreements --accept-source-agreements --disable-interactivity'


def winget_command(package_id):
    return 'winget upgrade --id %s --exact --source winget %s' % (package_id, WINGET_FLAGS)


def winget_steps(plan):
    """(program, winget command) for every plan entry that winget updates."""
    return [(e['product'], winget_command(e['winget_id'])) for e in plan
            if e.get('winget_id') and e.get('confidence') != 'name']


def combined_command(plan):
    """Every winget update in the plan as one line. winget upgrade takes one
    package per call, so the calls are joined with ';', which carries on past a
    package that fails. Command Prompt does not treat ';' as a separator and
    PowerShell 5.1 has no '&&', so the chain is handed to powershell -Command:
    the same line then works pasted into either shell."""
    calls = [command for _program, command in winget_steps(plan)]
    if not calls:
        return ''
    return 'powershell -NoProfile -Command "%s"' % '; '.join(calls)


def severity_rank(severity):
    return SEVERITY_RANK.get(severity, 0)


def sort_key(f):
    return (not f.get('kev'), -severity_rank(f.get('severity')),
            -(f.get('cvss_score') or 0), f.get('cve_id') or '')


def priority(f):
    if f.get('kev'):
        return 'Now'
    return {4: 'Now', 3: 'Soon', 2: 'Planned'}.get(severity_rank(f.get('severity')), 'Low')


def _shown(version):
    """10.0.26200.9711 reads better as build 26200.9711."""
    m = re.match(r'^10\.0\.(\d{5}\.\d+)$', version or '')
    return 'build ' + m.group(1) if m else version


def action_for(f):
    fixed = f.get('fixed_in') or ''
    what = 'Windows' if f.get('component') == 'os' else f.get('product') or 'the product'
    if f.get('component') == 'os':
        if fixed and f.get('fix_exact'):
            text = 'Install Windows updates until the %s is reached.' % _shown(fixed)
        else:
            text = 'Install the latest cumulative update from Windows Update.'
    elif fixed and f.get('fix_exact'):
        text = 'Update %s to %s or later.' % (what, fixed)
    elif fixed:
        text = 'Update %s to a version %s.' % (what, fixed.replace('after', 'newer than'))
    else:
        text = 'No fixed version is on record. Update %s to the current release and read the advisory.' % what
    if f.get('kev'):
        text += ' Exploited in real attacks (CISA KEV%s).' % (
            ', remediation due ' + f['kev_due'] if f.get('kev_due') else '')
    return text


PLAN_GROUPS = (('winget', 'Update with winget'), ('windows-update', 'Update through Windows Update'),
               ('manual', 'Update by hand'), ('name', 'Matched by name only: check before acting'))


def plan_groups(plan):
    """Plan entries grouped by how they are updated: [(title, entries)], empty groups left out."""
    buckets = {key: [] for key, _ in PLAN_GROUPS}
    for p in plan:
        # Reports written before winget_id existed carry the id only inside the command.
        if p.get('method') == 'winget' and not p.get('winget_id'):
            m = re.search(r'--id (\S+)', p.get('command') or '')
            if m:
                p['winget_id'] = m.group(1)
                p['command'] = winget_command(m.group(1))
        key = 'name' if p.get('confidence') == 'name' else p.get('method')
        buckets.get(key, buckets['manual']).append(p)
    return [(title, buckets[key]) for key, title in PLAN_GROUPS if buckets[key]]


def build_matrix(findings):
    """One row per finding, most urgent first."""
    rows = []
    for f in sorted(findings, key=sort_key):
        row = dict(f)
        row['priority'] = priority(f)
        row['action'] = action_for(f)
        rows.append(row)
    return rows


def _line(version, depth):
    return [int(n) for n in re.findall(r'\d+', version or '')][:depth]


def build_plan(findings, winget_ids=None):
    """One entry per product. winget_ids is the set of package ids winget
    reports as installed (lowercase), or None when winget was not asked."""
    groups = {}
    for f in findings:
        groups.setdefault((f.get('component'), f.get('product'), f.get('installed_version')),
                          []).append(f)
    plan = []
    for (component, product, installed), items in groups.items():
        items.sort(key=sort_key)
        first = items[0]
        depth = first.get('line_depth') or 1
        exact = [f['fixed_in'] for f in items if f.get('fix_exact') and f.get('fixed_in')]
        here = installed if component != 'os' else '10.0.' + (installed or '')
        same = [v for v in exact if _line(v, depth) == _line(here, depth)]
        target = _max_version(same or exact)
        later = _max_version(exact) if same else ''
        if later and compare_versions(later, target) <= 0:
            later = ''
        later_count = sum(1 for v in exact if _line(v, depth) != _line(here, depth)) if later else 0
        no_fix = sum(1 for f in items if not f.get('fix_exact'))
        entry = {
            'component': component, 'product': product, 'installed_version': installed,
            'cve_count': len(items),
            'kev_count': sum(1 for f in items if f.get('kev')),
            'worst_severity': max((f.get('severity') or 'Unknown' for f in items),
                                  key=severity_rank),
            'confidence': 'name' if first.get('confidence') == 'name' else 'mapped',
            'target_version': _shown(target), 'later_line_version': later,
            'later_line_count': later_count, 'no_fixed_version_count': no_fix,
            'cves': [f['cve_id'] for f in items],
            'method': 'manual', 'command': '', 'steps': [],
        }
        _fill_method(entry, first, winget_ids)
        plan.append(entry)
    plan.sort(key=lambda e: (e['confidence'] == 'name', not e['kev_count'],
                             -severity_rank(e['worst_severity']), -e['cve_count']))
    return plan


def _max_version(versions):
    best = ''
    for v in versions:
        if not best or compare_versions(v, best) > 0:
            best = v
    return best


def _fill_method(entry, first, winget_ids):
    steps = entry['steps']
    goal = ('to %s or later' % entry['target_version'] if entry['target_version']
            else 'to the current release')
    if entry['component'] == 'os':
        entry['method'] = 'windows-update'
        entry['command'] = 'Start-Process ms-settings:windowsupdate'
        steps.append('Open Settings > Windows Update and choose "Check for updates".')
        steps.append('Install everything offered, restart, and check again until nothing is left.')
        if entry['target_version']:
            steps.append('Done when winver shows %s or higher.' % entry['target_version'])
        return
    if entry['confidence'] == 'name':
        steps.append('This match was made by name only. Open the CVE and confirm it is about '
                     'this program before acting.')
    winget = [w for w in first.get('winget') or [] if _WINGET_ID.match(w)]
    chosen = ''
    if winget_ids is not None:
        chosen = next((w for w in winget if w.lower() in winget_ids), '')
    if chosen:
        entry['method'] = 'winget'
        entry['winget_id'] = chosen
        entry['command'] = winget_command(chosen)
        steps.append('Run its command (in the Commands list) in a terminal. It updates %s %s.'
                     % (entry['product'], goal))
    hint = first.get('update_hint') or ''
    if hint:
        steps.append(hint)
    elif not chosen:
        steps.append('Update %s %s from the vendor\'s site or its built-in updater.'
                     % (entry['product'], goal))
        if winget and winget_ids is None:
            steps.append('If you use winget: %s' % winget_command(winget[0]))
    if entry['later_line_version']:
        steps.append('%d of these CVEs are fixed only in %s, a newer release line. '
                     'Plan the move to that line.' % (entry['later_line_count'],
                                                      entry['later_line_version']))
    if entry['no_fixed_version_count']:
        steps.append('%d CVE(s) have no exact fixed version on record: read their advisories.'
                     % entry['no_fixed_version_count'])


def winget_installed_ids(timeout=120):
    """Package ids winget knows as installed, lowercase. None when winget is
    missing or fails. Uses "winget export", which reads only and needs no
    licence prompt to be answered."""
    fd, path = tempfile.mkstemp(suffix='.json', prefix='wvs-winget-')
    os.close(fd)
    try:
        subprocess.run(['winget', 'export', '-o', path, '--disable-interactivity'],
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                       stdin=subprocess.DEVNULL, timeout=timeout, creationflags=winutil.NO_WINDOW)
        with open(path, 'r', encoding='utf-8-sig') as f:
            data = json.load(f)
    except (OSError, ValueError, subprocess.SubprocessError):
        return None
    finally:
        try:
            os.remove(path)
        except OSError:
            pass
    ids = set()
    for source in data.get('Sources') or []:
        for pkg in source.get('Packages') or []:
            if pkg.get('PackageIdentifier'):
                ids.add(pkg['PackageIdentifier'].lower())
    return ids


# ------------------------------------------------------------ fix script ----
def _comment(text):
    return '# ' + re.sub(r'[\r\n]+', ' ', text)


def render_fix_script(plan, hardening=(), generated=''):
    """PowerShell that applies the plan. Software updates run; changes to
    system settings are written commented out, to be enabled one by one."""
    out = [
        '# WinVulCheck fix plan' + (', generated ' + generated if generated else ''),
        '# Review before running. Part 1 updates software through winget.',
        '# Part 2 lists setting changes; each is commented out. Remove the "#" in',
        '# front of the ones you want, and run those from an elevated PowerShell.',
        '',
        '# ---- Part 1: updates ----',
    ]
    for e in plan:
        if e['confidence'] == 'name':
            continue
        out.append('')
        out.append(_comment('%s %s: %d CVE(s), worst %s%s' % (
            e['product'], e['installed_version'], e['cve_count'], e['worst_severity'],
            ', %d exploited in the wild' % e['kev_count'] if e['kev_count'] else '')))
        if e['method'] == 'winget':
            out.append("Write-Host 'Updating %s'" % e['product'].replace("'", "''"))
            out.append(e['command'])
        elif e['method'] == 'windows-update':
            out.append("Write-Host 'Opening Windows Update: install everything offered, then restart.'")
            out.append(e['command'])
        else:
            out.append('# No winget package found for this one. Do it by hand:')
            out.extend(_comment('  ' + s) for s in e['steps'])
    todo = [h for h in hardening if h.get('status') in ('fail', 'warn') and h.get('commands')]
    out += ['', '# ---- Part 2: settings (commented out on purpose) ----']
    if not todo:
        out.append('# Nothing to change.')
    for h in todo:
        out.append('')
        out.append(_comment('[%s] Goal: %s' % (h.get('severity', ''), h.get('title', ''))))
        if h.get('caution'):
            out.append(_comment('Caution: ' + h['caution']))
        out.extend('# ' + cmd for cmd in h['commands'])
    out.append('')
    return '\r\n'.join(out)


def write_fix_script(path, plan, hardening=(), generated=''):
    text = render_fix_script(plan, hardening, generated)
    # Windows PowerShell 5.1 reads a script without a byte order mark as ANSI.
    with open(path, 'w', encoding='utf-8-sig', newline='') as f:
        f.write(text)
    return path
