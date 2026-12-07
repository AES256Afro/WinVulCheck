"""Report writers: one self-contained HTML page, plus JSON and CSV."""
import csv
import json
from html import escape as e

from . import fix_matrix

SEVERITIES = ('Critical', 'High', 'Medium', 'Low', 'Unknown')

_CSS = """
:root{--bg:#f6f7f9;--card:#fff;--ink:#1c2330;--dim:#5d6878;--line:#dfe3ea;--accent:#1f5fbf;
--crit:#a8071a;--high:#c2410c;--med:#a16207;--low:#3f6212;--info:#475569;--ok:#166534;--code:#eef1f5}
@media(prefers-color-scheme:dark){:root{--bg:#12161c;--card:#1a2029;--ink:#e4e8ee;--dim:#98a3b3;
--line:#2c3542;--accent:#7fb0ff;--crit:#ff7b84;--high:#ff9a5c;--med:#e9c15b;--low:#a3d977;
--info:#a8b3c4;--ok:#7fd69b;--code:#232b36}}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--ink);font:14px/1.5 "Segoe UI",system-ui,sans-serif}
main{max-width:1180px;margin:0 auto;padding:24px 20px 60px}
h1{font-size:22px;margin:0 0 4px}h2{font-size:17px;margin:34px 0 10px;padding-top:6px;scroll-margin-top:44px}
h3{font-size:14px;margin:18px 0 6px}
p{margin:6px 0}a{color:var(--accent)}.dim{color:var(--dim)}
nav{position:sticky;top:0;background:var(--bg);border-bottom:1px solid var(--line);padding:8px 20px;
display:flex;gap:16px;flex-wrap:wrap;font-size:13px;z-index:2}
nav a{text-decoration:none}
.cards{display:grid;grid-template-columns:repeat(auto-fit,minmax(230px,1fr));gap:12px;margin:16px 0}
.card{background:var(--card);border:1px solid var(--line);border-radius:8px;padding:14px 16px}
.card b.big{font-size:26px;display:block;line-height:1.2}
.box{background:var(--card);border:1px solid var(--line);border-radius:8px;padding:6px 16px 12px;margin:10px 0}
table{width:100%;border-collapse:collapse;background:var(--card);border:1px solid var(--line);border-radius:8px}
th,td{text-align:left;padding:7px 10px;border-bottom:1px solid var(--line);vertical-align:top}
th{font-size:12px;color:var(--dim);font-weight:600;white-space:nowrap}
tr:last-child td{border-bottom:0}
td.n{white-space:nowrap}
.wrap{overflow-x:auto}
code,pre{font:12.5px Consolas,"Cascadia Mono",monospace;background:var(--code);border-radius:4px}
code{padding:1px 5px;word-break:break-word}pre{padding:8px 10px;white-space:pre-wrap;word-break:break-word;margin:6px 0}
.tag{display:inline-block;padding:0 8px;border-radius:10px;font-size:12px;font-weight:600;border:1px solid currentColor;white-space:nowrap}
.Critical,.fail{color:var(--crit)}.High{color:var(--high)}.Medium,.warn{color:var(--med)}
.Low{color:var(--low)}.Info,.Unknown,.unknown{color:var(--info)}.pass{color:var(--ok)}
.kev{color:var(--crit);font-weight:700}
ol.todo{margin:8px 0;padding-left:22px}ol.todo li{margin:6px 0}
details{margin:6px 0}summary{cursor:pointer;color:var(--accent)}
.tools{display:flex;gap:10px;flex-wrap:wrap;margin:8px 0}
input,select{font:inherit;padding:5px 8px;border:1px solid var(--line);border-radius:6px;background:var(--card);color:var(--ink)}
ul{margin:6px 0;padding-left:20px}
.cmd{display:flex;gap:8px;align-items:flex-start;margin:6px 0}.cmd pre{flex:1;margin:0}
.cmds td{vertical-align:middle}.cmds td:first-child{width:24%}
button.copy{font:inherit;font-size:13px;padding:5px 12px;border:1px solid var(--line);border-radius:6px;
background:var(--card);color:var(--ink);cursor:pointer;white-space:nowrap}button.copy:hover{border-color:var(--accent)}
.all pre{max-height:9em;overflow:auto}
"""

_JS = """
function wvsFilter(){var q=document.getElementById('q').value.toLowerCase(),
s=document.getElementById('sev').value,rows=document.querySelectorAll('#matrix tbody tr'),n=0;
rows.forEach(function(r){var ok=(!s||r.dataset.sev===s)&&(!q||r.textContent.toLowerCase().indexOf(q)>=0);
r.style.display=ok?'':'none';if(ok)n++;});document.getElementById('shown').textContent=n+' shown';}
function wvsCopy(b){var t=b.parentNode.querySelector('pre').textContent;
function done(){b.textContent='Copied';setTimeout(function(){b.textContent='Copy';},1500);}
function old(){var a=document.createElement('textarea');a.value=t;document.body.appendChild(a);a.select();
try{document.execCommand('copy');done();}catch(x){}document.body.removeChild(a);}
if(navigator.clipboard&&window.isSecureContext){navigator.clipboard.writeText(t).then(done,old);}else{old();}}
"""


def _cmd(text):
    return ('<div class="cmd"><pre>%s</pre><button type="button" class="copy" onclick="wvsCopy(this)">'
            'Copy</button></div>' % e(text))


def _tag(text, cls=None):
    return '<span class="tag %s">%s</span>' % (e(cls or text), e(text))


def _link(url, text):
    if not str(url).lower().startswith(('https://', 'http://')):
        return e(text)
    return '<a href="%s" target="_blank" rel="noopener noreferrer">%s</a>' % (e(url, True), e(text))


def _table(headers, rows, table_id=''):
    head = ''.join('<th>%s</th>' % e(h) for h in headers)
    return ('<div class="wrap"><table%s><thead><tr>%s</tr></thead><tbody>%s</tbody></table></div>'
            % (' id="%s"' % table_id if table_id else '', head, ''.join(rows)))


def count_by_severity(findings):
    counts = {s: 0 for s in SEVERITIES}
    for f in findings:
        counts[f.get('severity') if f.get('severity') in counts else 'Unknown'] += 1
    return counts


def first_steps(result, limit=8):
    """The few actions that remove the most risk, in order."""
    steps = []
    virus = result.get('virus') or {}
    for f in (virus.get('findings') or [])[:2]:
        steps.append(('Critical', f['title'], f['fix']))
    for f in ((result.get('malware') or {}).get('findings') or []):
        if f['severity'] in ('Critical', 'High') and len(steps) < 4:
            steps.append((f['severity'], f['title'], f.get('fix') or ''))
    vuln = result.get('vulnerabilities') or {}
    for p in vuln.get('plan') or []:
        if p['confidence'] == 'name' or len(steps) >= limit - 2:
            continue
        if p['kev_count'] or p['worst_severity'] in ('Critical', 'High'):
            what = 'Update %s%s: closes %d CVE(s)%s' % (
                p['product'], ' to ' + p['target_version'] if p['target_version'] else '',
                p['cve_count'], ', %d exploited in real attacks' % p['kev_count'] if p['kev_count'] else '')
            steps.append((p['worst_severity'], what, p['command'] or (p['steps'] or [''])[0]))
    for h in result.get('hardening') or []:
        if h['status'] == 'fail' and h['severity'] in ('Critical', 'High') and len(steps) < limit:
            steps.append((h['severity'], '%s (now: %s)' % (h['title'], h['current']),
                          (h['steps'] or h['commands'] or [''])[0]))
    return steps[:limit]


# ------------------------------------------------------------------- HTML ----
def _summary(result):
    vuln = result.get('vulnerabilities')
    out = ['<div class="cards">']
    if vuln is not None:
        c = count_by_severity(vuln['findings'])
        kev = sum(1 for f in vuln['findings'] if f.get('kev'))
        out.append('<div class="card"><b class="big">%d</b>open CVEs in %d product(s)<br>'
                   '<span class="Critical">%d critical</span>, <span class="High">%d high</span>, '
                   '<span class="Medium">%d medium</span>, <span class="Low">%d low</span>%s</div>'
                   % (len(vuln['findings']), len([p for p in vuln['plan'] if p['confidence'] != 'name']),
                      c['Critical'], c['High'], c['Medium'], c['Low'],
                      '<br><span class="kev">%d exploited in real attacks</span>' % kev if kev else ''))
    virus = result.get('virus')
    if virus is not None:
        d = virus['defender']
        active = d.get('enabled') or any(p.get('enabled') for p in virus.get('products') or [])
        open_det = len(virus.get('findings') or [])
        out.append('<div class="card"><b class="big %s">%s</b>antivirus%s<br>%d detection(s) on record, '
                   '%d unresolved</div>' % ('pass' if active else 'fail', 'On' if active else 'Off',
                                            ', real-time protection on' if d.get('realtime') else '',
                                            len(virus.get('detections') or []), open_det))
    malware = result.get('malware')
    if malware is not None:
        real = [f for f in malware['findings'] if f['severity'] != 'Info']
        c = count_by_severity(real)
        out.append('<div class="card"><b class="big">%d</b>malware lead(s) to review<br>'
                   '<span class="Critical">%d critical</span>, <span class="High">%d high</span>, '
                   '<span class="Medium">%d medium</span>, <span class="Low">%d low</span></div>'
                   % (len(real), c['Critical'], c['High'], c['Medium'], c['Low']))
    hard = result.get('hardening')
    if hard is not None:
        fail = sum(1 for h in hard if h['status'] == 'fail')
        warn = sum(1 for h in hard if h['status'] == 'warn')
        out.append('<div class="card"><b class="big">%d</b>setting(s) to fix<br>%d more recommended, '
                   '%d already fine</div>' % (fail, warn, sum(1 for h in hard if h['status'] == 'pass')))
    out.append('</div>')
    steps = first_steps(result)
    if steps:
        out.append('<div class="box"><h3>Do these first</h3><ol class="todo">')
        for sev, what, how in steps:
            out.append('<li>%s %s%s</li>' % (_tag(sev), e(what),
                                            '<br><span class="dim">%s</span>' % e(how) if how else ''))
        out.append('</ol></div>')
    else:
        out.append('<div class="box"><p>Nothing urgent was found.</p></div>')
    return ''.join(out)


def _plan_rows(plan):
    rows = []
    for p in plan:
        how = ''.join('<li>%s</li>' % e(s) for s in p['steps'])
        rows.append('<tr><td><b>%s</b><br><span class="dim">installed: %s</span></td><td class="n">%s</td>'
                    '<td class="n">%d%s</td><td class="n">%s</td><td><ul>%s</ul></td></tr>' % (
                        e(p['product']), e(p['installed_version']), e(p['target_version'] or 'current release'),
                        p['cve_count'], ' <span class="kev">(%d exploited)</span>' % p['kev_count']
                        if p['kev_count'] else '', _tag(p['worst_severity']), how))
    return rows


def _commands(plan):
    rows = []
    for title, entries in fix_matrix.plan_groups(plan):
        for p in entries:
            if p['command']:
                rows.append('<tr><td>%s</td><td>%s</td></tr>' % (e(p['product']), _cmd(p['command'])))
    if not rows:
        return ''
    out = ['<h3 id="commands">Commands</h3>',
           '<div class="wrap"><table class="cmds"><tbody>%s</tbody></table></div>' % ''.join(rows)]
    combined = fix_matrix.combined_command(plan)
    if combined:
        count = sum(1 for p in plan if p.get('winget_id'))
        rest = [p['product'] for p in plan if not p.get('winget_id')]
        out.append('<h3>Update everything winget can, in one command</h3><div class="box all">%s'
                   '<p class="dim">Updates %d program(s), one after another, with every question answered in '
                   'the command. Paste it into PowerShell or Command Prompt; in an administrator window there is no '
                   'permission prompt for each program. Programs that are open may be closed while they '
                   'update.%s</p></div>' % (
                       _cmd(combined), count,
                       ' Not covered, update by hand: %s.' % e(', '.join(rest)) if rest else ''))
    return ''.join(out)


def _matrix_rows(rows):
    out = []
    for f in rows:
        score = '' if f.get('cvss_score') is None else '%.1f' % f['cvss_score']
        notes = []
        if f.get('kev'):
            notes.append('<span class="kev">exploited</span>')
        if f.get('confidence') == 'likely':
            notes.append('<span class="dim" title="The vendor record had to be interpreted">likely</span>')
        out.append('<tr data-sev="%s"><td class="n">%s<br><span class="dim">%s</span></td><td class="n">%s %s</td>'
                   '<td>%s<br><span class="dim">%s</span></td><td>%s</td><td class="n">%s</td>'
                   '<td>%s %s<details><summary>details</summary>%s %s</details></td></tr>' % (
                       e(f.get('severity') or ''), _link(f.get('nvd_url') or '', f['cve_id']),
                       e(f.get('published') or ''), _tag(f.get('severity') or 'Unknown'), score,
                       e(f.get('product') or ''), e(f.get('installed_version') or ''),
                       e(f.get('vulnerable_range') or ''), e(f.get('fixed_in') or 'not on record'),
                       e(f.get('action') or ''), ' '.join(notes), e(f.get('description') or ''),
                       _link(f.get('advisory') or '', 'advisory') if f.get('advisory') else ''))
    return out


def _vulnerabilities(vuln, meta):
    out = ['<h2 id="plan">Fix plan</h2>']
    db = meta.get('database') or {}
    out.append('<p class="dim">Compared against %s CVE records from the NVD%s. One update usually '
               'closes many CVEs, so start here; the matrix below lists every CVE.</p>'
               % ('{:,}'.format(db.get('records') or 0),
                  ', last synchronised ' + db['last_sync'] if db.get('last_sync') else ''))
    plan = [p for p in vuln['plan'] if p['confidence'] != 'name']
    if plan:
        for title, entries in fix_matrix.plan_groups(plan):
            out.append('<h3>%s (%d)</h3>' % (e(title), len(entries)))
            out.append(_table(['Product', 'Update to', 'CVEs', 'Worst', 'How'], _plan_rows(entries)))
        out.append(_commands(plan))
    else:
        out.append('<div class="box"><p>No known vulnerabilities match the installed versions.</p></div>')
    out.append('<h2 id="matrix-h">Fix matrix</h2>')
    if vuln['findings']:
        out.append('<div class="tools"><input id="q" placeholder="Filter: CVE, product, text" '
                   'oninput="wvsFilter()"><select id="sev" onchange="wvsFilter()"><option value="">'
                   'All severities</option>%s</select><span id="shown" class="dim">%d shown</span></div>'
                   % (''.join('<option>%s</option>' % s for s in SEVERITIES), len(vuln['findings'])))
        out.append(_table(['CVE', 'Severity', 'Product', 'Vulnerable', 'Fixed in', 'Action'],
                          _matrix_rows(vuln['findings']), 'matrix'))
    else:
        out.append('<div class="box"><p>Empty: nothing to fix.</p></div>')
    if vuln.get('name_matches'):
        out.append('<h3>Possible matches, by name only</h3><p class="dim">These programs are not in '
                   'the product map. They were matched to CVE records by name and publisher, which '
                   'can hit an unrelated product of the same name. Read the CVE before acting. '
                   'They are not counted above.</p>')
        out.append(_table(['CVE', 'Severity', 'Product', 'Vulnerable', 'Fixed in', 'Action'],
                          _matrix_rows(vuln['name_matches'])))
    return ''.join(out)


def _virus(virus):
    d = virus['defender']
    out = ['<h2 id="virus">Virus scan</h2>']
    if d.get('available'):
        def yn(v):
            return '<span class="%s">%s</span>' % ('pass' if v else 'fail', 'on' if v else 'off')
        out.append('<div class="box"><p><b>Microsoft Defender</b>: antivirus %s, real-time protection %s, '
                   'behaviour monitoring %s, download scanning %s, tamper protection %s.</p>'
                   '<p class="dim">Definitions %s, updated %s. Engine %s. Last quick scan: %s. '
                   'Last full scan: %s.</p></div>' % (
                       yn(d['enabled']), yn(d['realtime']), yn(d['behavior_monitor']),
                       yn(d['download_scanning']), yn(d['tamper_protection']),
                       e(d['signature_version']), e(d['signature_updated'] or 'unknown'),
                       e(d['engine_version']), e(d['quick_scan_end'] or 'never'),
                       e(d['full_scan_end'] or 'never')))
    else:
        out.append('<div class="box"><p>Microsoft Defender status could not be read%s.</p></div>'
                   % (': ' + e(d['error']) if d.get('error') else ''))
    others = [p for p in virus.get('products') or [] if 'defender' not in p['name'].lower()]
    if others:
        out.append('<p>Other registered antivirus products: %s</p>' % e(', '.join(
            '%s (%s)' % (p['name'], 'on' if p['enabled'] else 'off') for p in others)))
    for scan in virus.get('scans') or []:
        out.append('<div class="box"><p><b>%s %s scan</b>%s: %s (%d s)</p></div>' % (
            e(scan['engine']), e(scan['type']), ' of <code>%s</code>' % e(scan['path']) if scan.get('path') else '',
            e(scan['message']), scan.get('seconds') or 0))
    if not virus.get('scans'):
        out.append('<p class="dim">No scan was started in this run. Use <code>--scan quick</code>, '
                   '<code>--scan full</code> or <code>--scan custom --scan-path FOLDER</code>.</p>')
    for f in virus.get('findings') or []:
        out.append('<div class="box"><p>%s <b>%s</b></p><p>%s</p><p class="dim">%s</p></div>'
                   % (_tag(f['severity']), e(f['title']), e(f['detail']), e(f['fix'])))
    det = virus.get('detections') or []
    if det:
        rows = ['<tr><td class="n">%s</td><td>%s</td><td>%s</td><td>%s</td></tr>' % (
            e(x['detected']), e(x['threat']), '<span class="%s">%s</span>' % (
                'pass' if x['handled'] else 'fail', e(x['status'])),
            '<br>'.join('<code>%s</code>' % e(r) for r in x['resources'][:3])) for x in det[:50]]
        out.append('<h3>Detection history</h3>' + _table(['Detected', 'Threat', 'Outcome', 'Where'], rows))
    else:
        out.append('<p>No detections on record.</p>')
    return ''.join(out)


def _malware(malware):
    out = ['<h2 id="malware">Malware scan</h2>']
    s = malware['stats']
    out.append('<p class="dim">Checked %d processes, %d autostart entries, %d scheduled tasks, %d services, '
               '%d files and %d signatures. A finding is a lead to check, not a verdict.</p>'
               % (s.get('processes', 0), s.get('autoruns', 0), s.get('tasks', 0), s.get('services', 0),
                  s.get('files', 0), s.get('signatures_checked', 0)))
    if not [f for f in malware['findings'] if f['severity'] != 'Info']:
        out.append('<div class="box"><p>No signs of malware in the places checked.</p></div>')
    if malware['findings']:
        rows = ['<tr><td class="n">%s</td><td class="n">%s</td><td><b>%s</b><br>%s%s</td><td>%s</td></tr>' % (
            _tag(f['severity']), e(f['category']), e(f['title']), e(f['detail']),
            '<br><code>%s</code>' % e(f['path']) if f.get('path') else '', e(f.get('fix') or ''))
            for f in malware['findings']]
        out.append(_table(['Severity', 'Area', 'Finding', 'What to do'], rows))
    if malware.get('notes'):
        out.append('<ul class="dim">%s</ul>' % ''.join('<li>%s</li>' % e(n) for n in malware['notes']))
    return ''.join(out)


def _hardening(items):
    out = ['<h2 id="hardening">Suggested system changes</h2>',
           '<p class="dim">Commands need an elevated PowerShell. The fix plan script contains '
           'them commented out.</p>']
    labels = {'fail': 'fix', 'warn': 'recommended', 'pass': 'ok', 'unknown': 'unknown'}
    rows = []
    for h in items:
        how = ''
        if h['status'] != 'pass':
            how = ''.join('<li>%s</li>' % e(s) for s in h['steps'])
            how = '<ul>%s</ul>' % how if how else ''
            how += ''.join('<pre>%s</pre>' % e(c) for c in h['commands'])
            if h.get('caution'):
                how += '<p class="warn">Caution: %s</p>' % e(h['caution'])
        rows.append('<tr><td class="n"><span class="tag %s">%s</span></td><td class="n">%s</td>'
                    '<td><b>%s</b><br><span class="dim">%s</span></td><td>%s</td><td>%s</td></tr>' % (
                        h['status'], labels[h['status']], _tag(h['severity']) if h['status'] != 'pass' else '',
                        e(h['title']), e(h['why']), e(h['current']), how))
    out.append(_table(['Status', 'Weight', 'Check', 'Now', 'How to change'], rows))
    return ''.join(out)


def _coverage(vuln, inventory):
    cov = vuln['coverage']
    checked = [c for c in cov if c['status'] == 'checked']
    other = [c for c in cov if c['status'] in ('not-comparable', 'no-version')]
    named = [c for c in cov if c['status'] == 'name-matched']
    nodata = [c for c in cov if c['status'] == 'no-data']
    out = ['<h2 id="coverage">What was checked</h2>',
           '<p>%d installed programs and Windows itself. %d are in the product map and were '
           'compared version by version. %d more were matched by name. %d have no CVE records '
           'under their name. %d cannot be compared by version.</p>'
           % (len(inventory.get('software') or []), len(checked), len(named), len(nodata), len(other))]
    rows = ['<tr><td>%s</td><td class="n">%s</td><td class="n">%d</td><td class="n">%s</td></tr>' % (
        e(c['name']), e(c['version']), c['records'],
        '<b class="High">%d</b>' % c['affected'] if c['affected'] else '0') for c in checked + named]
    out.append('<details><summary>Compared products (%d)</summary>%s</details>' % (
        len(rows), _table(['Product', 'Installed', 'CVE records read', 'Affecting this version'], rows)))
    if other:
        out.append('<details><summary>Not comparable (%d)</summary><ul>%s</ul></details>' % (
            len(other), ''.join('<li>%s: %s</li>' % (e(c['name']), e(c['note'])) for c in other)))
    if nodata:
        out.append('<details><summary>No CVE records found (%d)</summary><p class="dim">Either nothing '
                   'is known, or the vendor files its CVEs under another name.</p><p>%s</p></details>' % (
                       len(nodata), e(', '.join(c['name'] for c in nodata))))
    return ''.join(out)


_LIMITS = [
    'Version matching finds known flaws in software that records its version in the registry. '
    'Portable programs, browser extensions, drivers, firmware and Microsoft Store apps are not covered.',
    'Windows itself is matched by build number. A CVE with no fixed build on record is treated '
    'as fixed when an update was installed after the CVE was published.',
    'Some vendors (Microsoft 365, Steam) do not publish version ranges that can be compared; '
    'they are listed under "Not comparable".',
    'Records that say "all versions" with no fixed version and are older than a year are left '
    'out: they nearly always lack data instead of describing a flaw that is still open.',
    'The malware scan is heuristic. It can miss well-hidden malware and it can flag developer '
    'tools. It does not replace the antivirus engine.',
    'Checks that need administrator rights are skipped in a normal prompt and say so.',
]


def render_html(result):
    meta = result['meta']
    vuln = result.get('vulnerabilities')
    nav = [('#summary', 'Summary')]
    body = ['<h1>WinVulCheck report</h1>',
            '<p class="dim">%s, %s. Generated %s%s.%s</p>' % (
                e(meta.get('host') or ''), e(meta.get('os_label') or ''), e(meta.get('generated') or ''),
                ' in %d s' % meta['elapsed'] if meta.get('elapsed') else '',
                ' <b>%s</b>' % e(meta['mode_note']) if meta.get('mode_note') else ''),
            '<div id="summary">%s</div>' % _summary(result)]
    if vuln is not None:
        nav += [('#plan', 'Fix plan'), ('#matrix-h', 'Fix matrix')]
        body.append(_vulnerabilities(vuln, meta))
    if result.get('virus') is not None:
        nav.append(('#virus', 'Virus scan'))
        body.append(_virus(result['virus']))
    if result.get('malware') is not None:
        nav.append(('#malware', 'Malware scan'))
        body.append(_malware(result['malware']))
    if result.get('hardening') is not None:
        nav.append(('#hardening', 'System changes'))
        body.append(_hardening(result['hardening']))
    if vuln is not None:
        nav.append(('#coverage', 'Coverage'))
        body.append(_coverage(vuln, result.get('inventory') or {}))
    nav.append(('#limits', 'Limits'))
    body.append('<h2 id="limits">Limits</h2><ul>%s</ul>' % ''.join(
        '<li>%s</li>' % e(t) for t in _LIMITS + list(meta.get('notes') or [])))
    return ('<!DOCTYPE html><html lang="en"><head><meta charset="utf-8">'
            '<meta name="viewport" content="width=device-width,initial-scale=1">'
            '<title>WinVulCheck report</title><style>%s</style></head><body><nav>%s</nav>'
            '<main>%s</main><script>%s</script></body></html>' % (
                _CSS, ''.join('<a href="%s">%s</a>' % (h, e(t)) for h, t in nav), ''.join(body), _JS))


# ------------------------------------------------------------- JSON / CSV ----
CSV_FIELDS = ['priority', 'cve_id', 'severity', 'cvss_score', 'kev', 'product', 'installed_version',
              'vulnerable_range', 'fixed_in', 'confidence', 'action', 'published', 'nvd_url', 'advisory']


def write_html(path, result):
    with open(path, 'w', encoding='utf-8') as f:
        f.write(render_html(result))


def write_json(path, result):
    with open(path, 'w', encoding='utf-8') as f:
        json.dump(result, f, indent=1, sort_keys=False, default=str)


def write_csv(path, result):
    vuln = result.get('vulnerabilities') or {}
    with open(path, 'w', encoding='utf-8-sig', newline='') as f:
        w = csv.DictWriter(f, fieldnames=CSV_FIELDS, extrasaction='ignore')
        w.writeheader()
        for row in (vuln.get('findings') or []) + (vuln.get('name_matches') or []):
            w.writerow(row)
