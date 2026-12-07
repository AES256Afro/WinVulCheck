#!/usr/bin/env python3
r"""WinVulCheck: vulnerability, virus and malware check for one Windows PC.

    python winvulnscan.py                 full check of this machine
    python winvulnscan.py --demo          sample run on bundled data, no network
    python winvulnscan.py --scan quick    also start a Microsoft Defender scan

Reports go to the "reports" folder next to this file (for the packaged exe:
%LOCALAPPDATA%\WinVulCheck\reports).
"""
import argparse
import os
import platform
import sys
import time
from datetime import datetime

from wvs import __version__, fix_matrix, hardening, report, winutil
from wvs.cve_fetcher import FIRST_YEAR, CveStore, FeedSync, MemoryStore, load_demo_cves
from wvs.inventory import DEMO_INVENTORY, InventoryCollector, load_snapshot, os_label, save_snapshot
from wvs.malware_scan import MalwareScanner
from wvs.matcher import USER_PRODUCTS_FILE, Matcher, load_user_products, use_user_products
from wvs.virus_scan import VirusScanner
from wvs.winutil import c

HERE = winutil.app_home()
PARTS = ('vulnerabilities', 'virus', 'malware', 'hardening')


def parse_args(argv=None):
    p = argparse.ArgumentParser(
        description='Vulnerability, virus and malware check for one Windows PC.',
        epilog='Exit code: 0 nothing urgent, 2 something urgent was found, 1 the run failed.')
    src = p.add_argument_group('what to check')
    src.add_argument('--demo', action='store_true',
                     help='run on a bundled sample PC and sample CVE data (no network, any OS)')
    src.add_argument('--inventory', metavar='FILE',
                     help='check a saved inventory snapshot instead of this machine')
    src.add_argument('--snapshot-out', metavar='FILE',
                     help='save this machine\'s inventory to FILE (for --inventory elsewhere)')
    src.add_argument('--skip', action='append', choices=PARTS, default=[],
                     help='leave a part out; can be given more than once')
    db = p.add_argument_group('CVE database')
    db.add_argument('--no-network', action='store_true',
                    help='do not download anything; use the CVE data already on disk')
    db.add_argument('--refresh', action='store_true',
                    help='download and re-import every NVD feed, even if unchanged')
    db.add_argument('--since', type=int, default=FIRST_YEAR, metavar='YEAR',
                    help='only keep CVEs from YEAR on (default %d: all of them)' % FIRST_YEAR)
    av = p.add_argument_group('scans')
    av.add_argument('--scan', choices=('quick', 'full', 'custom'),
                    help='start a Microsoft Defender scan and wait for it')
    av.add_argument('--scan-path', metavar='PATH', help='folder or file for --scan custom and --clam')
    av.add_argument('--scan-timeout', type=int, default=3600, metavar='SECONDS',
                    help='give up waiting for a scan after this long (default 3600)')
    av.add_argument('--clam', action='store_true',
                    help='also scan with ClamAV if it is installed (Downloads, or --scan-path)')
    av.add_argument('--vt-key', metavar='KEY', default=os.environ.get('VT_API_KEY', ''),
                    help='VirusTotal API key: look up the hashes of flagged files '
                         '(or set VT_API_KEY). Only hashes are sent.')
    out = p.add_argument_group('output')
    out.add_argument('--out', metavar='DIR', default=os.path.join(HERE, 'reports'),
                     help='folder for the reports (default: reports)')
    out.add_argument('--data-dir', metavar='DIR', default=os.path.join(HERE, 'data'),
                     help='folder for the CVE database and IOC list (default: data)')
    out.add_argument('--open', action='store_true', help='open the HTML report when done')
    out.add_argument('-v', '--verbose', action='store_true', help='show progress details')
    out.add_argument('--version', action='version', version='WinVulCheck ' + __version__)
    args = p.parse_args(argv)
    if args.scan == 'custom' and not args.scan_path:
        p.error('--scan custom needs --scan-path')
    if args.demo and args.inventory:
        p.error('--demo and --inventory cannot be combined')
    return args


def say(text=''):
    print(text, flush=True)


def head(text):
    say()
    say(c(text, 'bold'))


def sev_color(severity):
    return {'Critical': 'red', 'High': 'red', 'Medium': 'yellow', 'Low': 'green'}.get(severity, 'gray')


# -------------------------------------------------------------------- parts --
def open_store(args, notes):
    """Return (store, database info) or (None, info) when there is no CVE data."""
    if args.demo:
        return MemoryStore(load_demo_cves()), {'records': 0, 'last_sync': 'bundled sample'}
    store = CveStore(os.path.join(args.data_dir, 'cvedb.sqlite'))
    if not args.no_network:
        first = store.count() == 0
        if first:
            say('  first run: downloading the NVD feeds (about 250 MB, a few minutes)')
        try:
            summary = FeedSync(store, os.path.join(args.data_dir, 'feeds'), log=say).sync(
                since_year=args.since, force=args.refresh)
            if summary.get('skipped'):
                say('  CVE data is current (%s)' % summary['skipped'])
            else:
                say('  CVE data updated: %d new, %d changed, %d withdrawn'
                    % (summary['new'], summary['changed'], summary['removed']))
        except Exception as e:  # network, disk or feed format: keep going on old data
            store.rollback()
            notes.append('CVE data could not be updated (%s). The report uses the data from '
                         'the last successful update.' % e)
            say(c('  update failed: %s' % e, 'yellow'))
    last = store.last_sync()
    info = {'records': store.count(),
            'last_sync': datetime.fromtimestamp(last).strftime('%Y-%m-%d %H:%M') if last else ''}
    if not info['records']:
        notes.append('No CVE data on disk, so software versions were not checked. '
                     'Run once without --no-network.')
        store.close()
        return None, info
    return store, info


def run_vulnerabilities(args, inventory, live, notes):
    head('Vulnerabilities')
    store, db = open_store(args, notes)
    if store is None:
        say(c('  skipped: no CVE data', 'yellow'))
        return None, db
    if args.demo:
        db['records'] = store.count()
    # The demo stays the same everywhere; real checks add entries approved in the window.
    used = use_user_products([] if args.demo else
                             load_user_products(os.path.join(args.data_dir, USER_PRODUCTS_FILE)))
    if used:
        say('  using %d product mapping(s) you approved (%s)' % (used, USER_PRODUCTS_FILE))
    matched = Matcher(store).run(inventory)
    store.close()
    real = [f for f in matched['findings'] if f['confidence'] != 'name']
    named = [f for f in matched['findings'] if f['confidence'] == 'name']
    winget_ids = None
    if live and any(f.get('winget') for f in real):
        say('  asking winget which packages it manages')
        winget_ids = fix_matrix.winget_installed_ids()
    vuln = {'findings': fix_matrix.build_matrix(real),
            'name_matches': fix_matrix.build_matrix(named),
            'plan': fix_matrix.build_plan(matched['findings'], winget_ids),
            'coverage': matched['coverage'], 'superseded': matched['superseded'],
            'unversioned': matched['unversioned']}
    counts = report.count_by_severity(real)
    kev = sum(1 for f in real if f['kev'])
    checked = sum(1 for r in matched['coverage'] if r['status'] in ('checked', 'name-matched'))
    say('  %d product(s) compared against %s CVE records' % (checked, '{:,}'.format(db['records'])))
    say('  %s open CVEs: %s critical, %s high, %d medium, %d low%s' % (
        c(len(real), 'bold'), c(counts['Critical'], 'red'), c(counts['High'], 'red'),
        counts['Medium'], counts['Low'],
        c(', %d exploited in real attacks' % kev, 'red') if kev else ''))
    for p in [p for p in vuln['plan'] if p['confidence'] != 'name'][:12]:
        say('    %s %-44s %3d CVE(s)  update to %s' % (
            c('%-8s' % p['worst_severity'], sev_color(p['worst_severity'])),
            ('%s %s' % (p['product'], p['installed_version']))[:44], p['cve_count'],
            p['target_version'] or 'the current release'))
    if named:
        say(c('  %d more possible match(es) by name only: see the report' % len(named), 'gray'))
    return vuln, db


def run_virus(args):
    head('Virus scan')
    result = VirusScanner(scan=args.scan or '', scan_path=args.scan_path or '',
                          scan_timeout=args.scan_timeout, use_clam=args.clam, log=say).run()
    d = result['defender']
    if d['available']:
        say('  Microsoft Defender: %s, real-time protection %s, definitions %s' % (
            c('on', 'green') if d['enabled'] else c('off', 'red'),
            c('on', 'green') if d['realtime'] else c('off', 'red'),
            'from ' + d['signature_updated'] if d['signature_updated'] else 'of unknown age'))
    else:
        say(c('  Microsoft Defender status not available', 'yellow'))
    for scan in result['scans']:
        say('  %s %s scan: %s' % (scan['engine'], scan['type'], scan['message']))
    say('  %d detection(s) on record, %s unresolved' % (
        len(result['detections']), c(len(result['findings']), 'red' if result['findings'] else 'green')))
    for f in result['findings']:
        say('    %s %s' % (c('%-8s' % f['severity'], sev_color(f['severity'])), f['title']))
    return result


def run_malware(args, virus):
    head('Malware scan')
    scanner = MalwareScanner(ioc_path=os.path.join(args.data_dir, 'iocs.json'), vt_key=args.vt_key,
                             defender_prefs=(virus or {}).get('preferences'),
                             log=say if args.verbose else None)
    result = scanner.run()
    real = [f for f in result['findings'] if f['severity'] != 'Info']
    s = result['stats']
    say('  checked %d processes, %d autostart entries, %d tasks, %d services, %d files' % (
        s['processes'], s['autoruns'], s['tasks'], s['services'], s['files']))
    say('  %s lead(s) to review' % c(len(real), 'red' if real else 'green'))
    for f in real[:15]:
        say('    %s %s' % (c('%-8s' % f['severity'], sev_color(f['severity'])), f['title'][:110]))
    return result


def run_hardening(inventory, virus):
    head('Suggested system changes')
    items = hardening.run(virus, inventory.get('os'), inventory.get('hotfixes'))
    counts = hardening.summarize(items)
    say('  %s to fix, %s recommended, %d fine' % (
        c(counts['fail'], 'red' if counts['fail'] else 'green'), c(counts['warn'], 'yellow'),
        counts['pass']))
    for h in [h for h in items if h['status'] in ('fail', 'warn')][:15]:
        say('    %s %s (now: %s)' % (c('%-8s' % h['severity'], sev_color(h['severity'])
                                       if h['status'] == 'fail' else 'gray'), h['title'], h['current']))
    return items


def is_urgent(result):
    vuln = result.get('vulnerabilities') or {}
    if any(f.get('kev') or f.get('severity') == 'Critical' for f in vuln.get('findings') or []):
        return True
    if (result.get('virus') or {}).get('findings'):
        return True
    return any(f['severity'] in ('Critical', 'High')
               for f in (result.get('malware') or {}).get('findings') or [])


# --------------------------------------------------------------------- main --
def main(argv=None):
    args = parse_args(argv)
    winutil.enable_color()
    outcome = execute(args)
    if outcome is None:
        return 1
    if args.open and winutil.is_windows():
        os.startfile(outcome['paths']['html'])  # noqa: only exists on Windows
    return outcome['code']


def execute(args):
    """One full run. Returns {'code', 'result', 'paths'}, or None when this
    machine cannot be checked. The desktop app calls this too."""
    started = time.time()
    notes = []
    live = not (args.demo or args.inventory)
    if live and not winutil.is_windows():
        say('This tool checks a Windows PC. On another system use --demo, or --inventory FILE '
            'with a snapshot made on Windows.')
        return None

    say(c('WinVulCheck %s' % __version__, 'bold'))
    if args.demo:
        inventory, mode_note = DEMO_INVENTORY, 'Demo run on sample data, not this machine.'
    elif args.inventory:
        inventory = load_snapshot(args.inventory)
        mode_note = 'From the inventory snapshot %s. Host checks were not run.' % os.path.basename(args.inventory)
    else:
        say('Reading installed software')
        inventory, mode_note = InventoryCollector().collect(), ''
        if not winutil.is_admin():
            notes.append('Run from a normal (not elevated) prompt: Defender exclusions and WMI '
                         'event subscriptions were not readable.')
    if args.snapshot_out and live:
        save_snapshot(inventory, args.snapshot_out)
        say('Inventory saved to %s' % args.snapshot_out)
    say('%s, %d installed programs, %d update(s) on record' % (
        os_label(inventory['os']), len(inventory['software']), len(inventory.get('hotfixes') or [])))
    if mode_note:
        say(c(mode_note, 'yellow'))

    result = {'meta': {'tool': 'WinVulCheck', 'version': __version__,
                       'generated': datetime.now().strftime('%Y-%m-%d %H:%M'),
                       'host': platform.node() if live else ('sample PC' if args.demo else 'snapshot'),
                       'os_label': os_label(inventory['os']), 'mode_note': mode_note,
                       'elevated': winutil.is_admin() if live else False, 'notes': notes},
              'inventory': inventory, 'vulnerabilities': None, 'virus': None, 'malware': None,
              'hardening': None}
    if 'vulnerabilities' not in args.skip:
        result['vulnerabilities'], result['meta']['database'] = run_vulnerabilities(
            args, inventory, live, notes)
    if live:
        if 'virus' not in args.skip:
            result['virus'] = run_virus(args)
        if 'malware' not in args.skip:
            result['malware'] = run_malware(args, result['virus'])
        if 'hardening' not in args.skip:
            virus = result['virus'] or VirusScanner().run()
            result['hardening'] = run_hardening(inventory, virus)
    result['meta']['elapsed'] = int(time.time() - started)

    os.makedirs(args.out, exist_ok=True)
    stamp = datetime.now().strftime('%Y%m%d-%H%M%S')
    paths = {k: os.path.join(args.out, 'report-%s.%s' % (stamp, k)) for k in ('html', 'json', 'csv')}
    report.write_html(paths['html'], result)
    report.write_json(paths['json'], result)
    head('Reports')
    say('  %s' % paths['html'])
    say('  %s' % paths['json'])
    if result['vulnerabilities'] is not None:
        report.write_csv(paths['csv'], result)
        say('  %s' % paths['csv'])
        paths['ps1'] = os.path.join(args.out, 'fix-plan-%s.ps1' % stamp)
        fix_matrix.write_fix_script(paths['ps1'], result['vulnerabilities']['plan'],
                                    result['hardening'] or (), result['meta']['generated'])
        say('  %s  (review it, then run it to apply the updates)' % paths['ps1'])
    else:
        del paths['csv']
    for note in notes:
        say(c('  note: ' + note, 'gray'))
    return {'code': 2 if is_urgent(result) else 0, 'result': result, 'paths': paths}


if __name__ == '__main__':
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        print('\nStopped.')
        sys.exit(1)
    except (OSError, ValueError, RuntimeError) as err:
        print('Error: %s' % err, file=sys.stderr)
        sys.exit(1)
