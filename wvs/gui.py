"""Desktop window for WinVulCheck (tkinter, part of the standard library).

The window only collects choices and shows results. Every check is the same
code the command line runs: winvulnscan.execute(), on a worker thread, with
its progress lines sent to the window instead of a console.
"""
import ctypes
import glob
import json
import os
import platform
import queue
import sqlite3
import subprocess
import sys
import threading
import traceback
from datetime import datetime

import tkinter as tk
from tkinter import filedialog, messagebox, ttk
from tkinter import font as tkfont

from . import __version__, actions, ai, fix_matrix, report, winutil
from .gui_ai import AiPanel

HERE = winutil.app_home()
REPORTS = os.path.join(HERE, 'reports')
DATA = os.path.join(HERE, 'data')

SEV_COLORS = {'Critical': '#a8071a', 'High': '#c2410c', 'Medium': '#946200', 'Low': '#3f6212',
              'Info': '#5d6878', 'Unknown': '#5d6878'}
SEV_RANK = {'Critical': 0, 'High': 1, 'Medium': 2, 'Low': 3, 'Info': 4, 'Unknown': 5}
FONT = ('Segoe UI', 10)


def database_status():
    """(records, last update text) for the local CVE database, read without creating it."""
    path = os.path.join(DATA, 'cvedb.sqlite')
    if not os.path.isfile(path):
        return 0, ''
    try:
        db = sqlite3.connect('file:%s?mode=ro' % path.replace('\\', '/'), uri=True)
        try:
            count = db.execute('SELECT COUNT(*) FROM cves').fetchone()[0]
            last = db.execute('SELECT MAX(checked_at) FROM sources').fetchone()[0]
        finally:
            db.close()
    except sqlite3.Error:
        return 0, ''
    return count, datetime.fromtimestamp(last).strftime('%Y-%m-%d %H:%M') if last else ''


def latest_report():
    """The newest JSON report in the reports folder, or None."""
    files = sorted(glob.glob(os.path.join(REPORTS, 'report-*.json')))
    for path in reversed(files):
        try:
            with open(path, 'r', encoding='utf-8') as f:
                return path, json.load(f)
        except (OSError, ValueError):
            continue
    return None


def summarize(result):
    """The figures the summary cards show, from a report result."""
    out = {}
    vuln = result.get('vulnerabilities')
    if vuln is not None:
        found = vuln.get('findings') or []
        counts = report.count_by_severity(found)
        out['vuln'] = {'total': len(found), 'critical': counts['Critical'], 'high': counts['High'],
                       'kev': sum(1 for f in found if f.get('kev')),
                       'products': len([p for p in vuln.get('plan') or [] if p.get('confidence') != 'name'])}
    virus = result.get('virus')
    if virus is not None:
        d = virus.get('defender') or {}
        on = d.get('enabled') or any(p.get('enabled') for p in virus.get('products') or [])
        out['virus'] = {'on': bool(on), 'realtime': bool(d.get('realtime')),
                        'unresolved': len(virus.get('findings') or []),
                        'detections': len(virus.get('detections') or [])}
    malware = result.get('malware')
    if malware is not None:
        real = [f for f in malware.get('findings') or [] if f.get('severity') != 'Info']
        out['malware'] = {'leads': len(real),
                          'serious': sum(1 for f in real if f.get('severity') in ('Critical', 'High'))}
    hard = result.get('hardening')
    if hard is not None:
        out['hardening'] = {'fail': sum(1 for h in hard if h['status'] == 'fail'),
                            'warn': sum(1 for h in hard if h['status'] == 'warn'),
                            'pass': sum(1 for h in hard if h['status'] == 'pass')}
    return out


def findings_rows(result):
    """Everything besides CVEs that needs a look, as (severity, area, finding, detail, what to do,
    action for the Run and Open buttons)."""
    rows = []
    for f in (result.get('virus') or {}).get('findings') or []:
        rows.append((f['severity'], 'Virus', f['title'], f.get('detail') or '', f.get('fix') or '',
                     actions.virus_action(f)))
    for f in (result.get('malware') or {}).get('findings') or []:
        if f['severity'] != 'Info':
            rows.append((f['severity'], f.get('category') or 'Malware', f['title'],
                         f.get('detail') or '', f.get('fix') or '', actions.malware_action(f)))
    for h in result.get('hardening') or []:
        if h['status'] in ('fail', 'warn'):
            how = list(h.get('steps') or [])
            if h.get('commands'):
                how.append('PowerShell as administrator: %s' % h['commands'][0])
            if h.get('caution'):
                how.append('Note: %s' % h['caution'])
            label = h['severity'] if h['status'] == 'fail' else 'Low'
            rows.append((label, 'Setting', '%s (now: %s)' % (h['title'], h['current']),
                         h.get('why') or '', '\n'.join(how), actions.setting_action(h)))
    rows.sort(key=lambda r: SEV_RANK.get(r[0], 9))
    return rows


def open_path(path):
    if path and os.path.exists(path):
        os.startfile(path)  # noqa: Windows only, like this window


def open_in_notepad(path):
    # The default action for .ps1 can be "Run" on some machines; a fix script
    # must be read before it is run.
    if path and os.path.exists(path):
        subprocess.Popen([os.path.join(winutil.system_root(), 'notepad.exe'), path])


class App:
    def __init__(self, root):
        self.root = root
        self.events = queue.Queue()
        self.running = False
        self.paths = {}
        self.result = None
        self.all_command = ''
        root.title('WinVulCheck %s' % __version__)
        root.geometry('1180x780')
        root.minsize(960, 620)
        # A '*Font' option would override every ttk style's own font.
        for name in ('TkDefaultFont', 'TkTextFont', 'TkMenuFont', 'TkHeadingFont'):
            tkfont.nametofont(name).configure(family=FONT[0], size=FONT[1])
        style = ttk.Style(root)
        if 'vista' in style.theme_names():
            style.theme_use('vista')
        style.configure('Title.TLabel', font=('Segoe UI Semibold', 16))
        style.configure('Dim.TLabel', foreground='#5d6878')
        style.configure('Big.TLabel', font=('Segoe UI Semibold', 22))
        style.configure('CardTitle.TLabel', font=('Segoe UI Semibold', 10))
        style.configure('Run.TButton', font=('Segoe UI Semibold', 11), padding=(10, 8))
        style.configure('Treeview', rowheight=24)
        self._build()
        root.protocol('WM_DELETE_WINDOW', self.on_close)
        self.refresh_database_label()
        last = latest_report()
        if last:
            self.show_result(last[1], self._paths_for(last[0]))
            self.status.set('Showing the last check, from %s.' % last[1]['meta'].get('generated', '?'))
        else:
            self.status.set('No check has run yet. Choose what to check and press Run check.')
        root.after(100, self.pump)

    # ---------------------------------------------------------------- layout --
    def _build(self):
        top = ttk.Frame(self.root, padding=(16, 12, 16, 4))
        top.pack(fill='x')
        ttk.Label(top, text='WinVulCheck', style='Title.TLabel').pack(side='left')
        who = 'administrator' if winutil.is_admin() else 'normal user'
        ttk.Label(top, text='   %s, running as %s' % (platform.node(), who),
                  style='Dim.TLabel').pack(side='left', pady=(6, 0))
        if not winutil.is_admin():
            ttk.Button(top, text='Restart as administrator', command=self.restart_elevated).pack(side='right')

        body = ttk.Frame(self.root, padding=(16, 8, 16, 12))
        body.pack(fill='both', expand=True)
        body.columnconfigure(1, weight=1)
        body.rowconfigure(0, weight=1)
        self._build_options(body)
        self.tabs = ttk.Notebook(body)
        self.tabs.grid(row=0, column=1, sticky='nsew', padx=(14, 0))
        self._build_summary()
        self._build_plan()
        self._build_findings()
        self._build_log()
        self.ai = AiPanel(self, DATA, FONT)

        bottom = ttk.Frame(self.root, padding=(16, 0, 16, 10))
        bottom.pack(fill='x')
        self.progress = ttk.Progressbar(bottom, mode='determinate', length=220)
        self.progress.pack(side='left')
        self.status = tk.StringVar()
        ttk.Label(bottom, textvariable=self.status, style='Dim.TLabel').pack(side='left', padx=10)

    def _build_options(self, parent):
        left = ttk.Frame(parent, width=300)
        left.grid(row=0, column=0, sticky='ns')
        self.option_widgets = []

        box = ttk.LabelFrame(left, text='Check', padding=10)
        box.pack(fill='x')
        self.parts = {}
        for key, label in (('vulnerabilities', 'Software vulnerabilities (CVEs)'),
                           ('virus', 'Virus scan (Microsoft Defender)'),
                           ('malware', 'Signs of malware'),
                           ('hardening', 'Windows settings')):
            var = tk.BooleanVar(value=True)
            w = ttk.Checkbutton(box, text=label, variable=var)
            w.pack(anchor='w', pady=1)
            self.parts[key] = var
            self.option_widgets.append(w)

        box = ttk.LabelFrame(left, text='Defender scan', padding=10)
        box.pack(fill='x', pady=(10, 0))
        self.scan = tk.StringVar(value='')
        for value, label in (('', 'No new scan'), ('quick', 'Quick scan (minutes)'),
                             ('full', 'Full scan (an hour or more)'), ('custom', 'One folder:')):
            w = ttk.Radiobutton(box, text=label, value=value, variable=self.scan,
                                command=self._scan_changed)
            w.pack(anchor='w', pady=1)
            self.option_widgets.append(w)
        row = ttk.Frame(box)
        row.pack(fill='x', pady=(2, 0))
        self.scan_path = tk.StringVar(value=os.path.join(os.path.expanduser('~'), 'Downloads'))
        self.scan_entry = ttk.Entry(row, textvariable=self.scan_path, width=26)
        self.scan_entry.pack(side='left', fill='x', expand=True)
        self.scan_browse = ttk.Button(row, text='...', width=3, command=self.pick_folder)
        self.scan_browse.pack(side='left', padx=(4, 0))
        self._scan_changed()

        box = ttk.LabelFrame(left, text='CVE data', padding=10)
        box.pack(fill='x', pady=(10, 0))
        self.update_db = tk.BooleanVar(value=True)
        w = ttk.Checkbutton(box, text='Download updates first', variable=self.update_db)
        w.pack(anchor='w')
        self.option_widgets.append(w)
        self.db_label = tk.StringVar()
        ttk.Label(box, textvariable=self.db_label, style='Dim.TLabel', wraplength=260,
                  justify='left').pack(anchor='w', pady=(4, 0))

        box = ttk.LabelFrame(left, text='VirusTotal (optional)', padding=10)
        box.pack(fill='x', pady=(10, 0))
        self.vt_key = tk.StringVar(value=os.environ.get('VT_API_KEY', ''))
        w = ttk.Entry(box, textvariable=self.vt_key, show='*', width=30)
        w.pack(fill='x')
        self.option_widgets.append(w)
        ttk.Label(box, text='API key. Only the hashes of flagged files are sent.',
                  style='Dim.TLabel', wraplength=260, justify='left').pack(anchor='w', pady=(4, 0))

        self.run_button = ttk.Button(left, text='Run check', style='Run.TButton', command=self.run_check)
        self.run_button.pack(fill='x', pady=(14, 4))
        self.demo_button = ttk.Button(left, text='Try it on sample data', command=self.run_demo)
        self.demo_button.pack(fill='x')

    def _scan_changed(self):
        state = 'normal' if self.scan.get() == 'custom' and not self.running else 'disabled'
        self.scan_entry.configure(state=state)
        self.scan_browse.configure(state=state)

    def _build_summary(self):
        tab = ttk.Frame(self.tabs, padding=12)
        self.tabs.add(tab, text='Summary')
        self.heading = tk.StringVar()
        ttk.Label(tab, textvariable=self.heading, style='Dim.TLabel').pack(anchor='w')
        cards = ttk.Frame(tab)
        cards.pack(fill='x', pady=(8, 10))
        self.cards = {}
        for i, (key, title) in enumerate((('vuln', 'Vulnerabilities'), ('virus', 'Antivirus'),
                                          ('malware', 'Malware'), ('hardening', 'Settings'))):
            cards.columnconfigure(i, weight=1, uniform='card')
            card = ttk.LabelFrame(cards, padding=(12, 6))
            card.grid(row=0, column=i, sticky='nsew', padx=(0 if i == 0 else 8, 0))
            ttk.Label(card, text=title, style='CardTitle.TLabel').pack(anchor='w')
            big = ttk.Label(card, text='-', style='Big.TLabel')
            big.pack(anchor='w')
            small = ttk.Label(card, text='not checked', style='Dim.TLabel', wraplength=230, justify='left')
            small.pack(anchor='w', fill='x')
            # A fixed wraplength clips text when the window is narrow.
            small.bind('<Configure>', lambda e, w=small: w.configure(wraplength=max(e.width - 4, 80)))
            self.cards[key] = (big, small)

        ttk.Label(tab, text='Do these first', style='CardTitle.TLabel').pack(anchor='w', pady=(4, 2))
        frame = ttk.Frame(tab)
        frame.pack(fill='both', expand=True)
        self.todo = tk.Text(frame, height=10, wrap='word', relief='flat', padx=8, pady=6, font=FONT,
                            background='#ffffff', borderwidth=1, highlightthickness=1,
                            highlightbackground='#dfe3ea', cursor='arrow')
        scroll = ttk.Scrollbar(frame, command=self.todo.yview)
        self.todo.configure(yscrollcommand=scroll.set, state='disabled')
        self.todo.pack(side='left', fill='both', expand=True)
        scroll.pack(side='left', fill='y')
        for sev, color in SEV_COLORS.items():
            self.todo.tag_configure(sev, foreground=color, font=('Segoe UI Semibold', 10))
        self.todo.tag_configure('how', foreground='#5d6878', lmargin1=24, lmargin2=24)
        self.todo.tag_configure('what', lmargin2=24)

        buttons = ttk.Frame(tab)
        buttons.pack(fill='x', pady=(10, 0))
        self.open_report = ttk.Button(buttons, text='Open full report',
                                      command=lambda: open_path(self.paths.get('html')))
        self.open_report.pack(side='left')
        self.open_script = ttk.Button(buttons, text='Read the fix script',
                                      command=lambda: open_in_notepad(self.paths.get('ps1')))
        self.open_script.pack(side='left', padx=8)
        self.copy_all_summary = ttk.Button(buttons, text='Copy all updates as one command', state='disabled',
                                           command=lambda: self.copy_all() if self.all_command else None)
        self.copy_all_summary.pack(side='right')
        ttk.Button(buttons, text='Open reports folder',
                   command=lambda: (os.makedirs(REPORTS, exist_ok=True), open_path(REPORTS))).pack(side='left')

    def _tree(self, parent, columns, height=10, expand=True):
        frame = ttk.Frame(parent)
        frame.pack(fill='both' if expand else 'x', expand=expand)
        tree = ttk.Treeview(frame, columns=[c[0] for c in columns], show='headings', selectmode='browse',
                            height=height)
        for key, label, width, stretch in columns:
            tree.heading(key, text=label, anchor='w')
            tree.column(key, width=width, stretch=stretch, anchor='w')
        scroll = ttk.Scrollbar(frame, command=tree.yview)
        tree.configure(yscrollcommand=scroll.set)
        tree.pack(side='left', fill='both', expand=True)
        scroll.pack(side='left', fill='y')
        for sev, color in SEV_COLORS.items():
            tree.tag_configure(sev, foreground=color)
        return tree

    def _build_plan(self):
        tab = ttk.Frame(self.tabs, padding=12)
        self.tabs.add(tab, text='Fix plan')
        ttk.Label(tab, text='One update usually closes many CVEs. Select a program to see how to update it.',
                  style='Dim.TLabel').pack(anchor='w', pady=(0, 6))
        self.plan_tree = self._tree(tab, [('product', 'Program', 300, True), ('installed', 'Installed', 110, False),
                                          ('target', 'Update to', 140, False), ('cves', 'CVEs', 60, False),
                                          ('worst', 'Worst', 80, False), ('kev', 'Exploited', 80, False)],
                                    height=7, expand=False)
        self.plan_tree.tag_configure('group', font=('Segoe UI Semibold', 10), background='#eef1f5',
                                     foreground='#1f2937')

        detail = ttk.Frame(tab)
        detail.pack(fill='x', pady=(6, 0))
        self.plan_detail = tk.Text(detail, height=4, wrap='word', relief='flat', padx=8, pady=6, font=FONT,
                                   background='#f6f7f9', borderwidth=0)
        self.plan_detail.pack(side='left', fill='x', expand=True)
        self.plan_detail.configure(state='disabled')
        side = ttk.Frame(detail)
        side.pack(side='left', padx=(8, 0), anchor='n')
        self.copy_one_button = ttk.Button(side, text='Copy command', state='disabled',
                                          command=self.copy_plan_command)
        self.copy_one_button.grid(row=0, column=0, sticky='ew')
        self.run_one_button = ttk.Button(side, text='Run in PowerShell', state='disabled',
                                         command=self.run_plan)
        self.run_one_button.grid(row=0, column=1, sticky='ew', padx=(6, 0))
        self.open_one_button = ttk.Button(side, text='Open', state='disabled', command=self.open_plan)
        self.open_one_button.grid(row=1, column=0, sticky='ew', pady=(6, 0))
        self.explain_plan_button = ttk.Button(side, text='Explain (AI)', state='disabled',
                                              command=self.explain_plan)
        self.explain_plan_button.grid(row=1, column=1, sticky='ew', padx=(6, 0), pady=(6, 0))
        self.plan_tree.bind('<<TreeviewSelect>>', self.plan_selected)
        self.plan_tree.bind('<Double-1>', self.copy_plan_command)
        self.plan_rows = {}

        ttk.Label(tab, text='Commands', style='CardTitle.TLabel').pack(anchor='w', pady=(8, 2))
        holder = ttk.Frame(tab)
        holder.pack(fill='both', expand=True)
        self.cmd_canvas = tk.Canvas(holder, highlightthickness=1, highlightbackground='#dfe3ea',
                                    background='#ffffff', height=120)
        scroll = ttk.Scrollbar(holder, command=self.cmd_canvas.yview)
        self.cmd_canvas.configure(yscrollcommand=scroll.set)
        self.cmd_canvas.pack(side='left', fill='both', expand=True)
        scroll.pack(side='left', fill='y')
        self.cmd_list = tk.Frame(self.cmd_canvas, background='#ffffff')
        window = self.cmd_canvas.create_window((0, 0), window=self.cmd_list, anchor='nw')
        self.cmd_list.bind('<Configure>', lambda e: self.cmd_canvas.configure(
            scrollregion=self.cmd_canvas.bbox('all')))
        self.cmd_canvas.bind('<Configure>', lambda e: self.cmd_canvas.itemconfigure(window, width=e.width))
        self.cmd_canvas.bind('<MouseWheel>', self._wheel)
        self.cmd_list.bind('<MouseWheel>', self._wheel)

        combined = ttk.LabelFrame(tab, text='Update everything winget can, in one command', padding=(10, 6))
        combined.pack(fill='x', pady=(8, 0))
        row = ttk.Frame(combined)
        row.pack(fill='x')
        self.all_text = tk.Text(row, height=3, wrap='char', relief='flat', padx=6, pady=4,
                                font=('Consolas', 9), background='#f6f7f9', borderwidth=0)
        self.all_text.pack(side='left', fill='x', expand=True)
        self.all_text.configure(state='disabled')
        buttons = ttk.Frame(row)
        buttons.pack(side='left', padx=(8, 0), anchor='n')
        self.copy_all_button = ttk.Button(buttons, text='Copy all', command=self.copy_all)
        self.copy_all_button.pack(fill='x')
        self.run_all_button = ttk.Button(buttons, text='Run all as admin', command=self.run_all)
        self.run_all_button.pack(fill='x', pady=(6, 0))
        self.all_note = tk.StringVar()
        ttk.Label(combined, textvariable=self.all_note, style='Dim.TLabel', wraplength=760,
                  justify='left').pack(anchor='w', pady=(4, 0))

    def _build_findings(self):
        tab = ttk.Frame(self.tabs, padding=12)
        self.tabs.add(tab, text='Other findings')
        ttk.Label(tab, text='Antivirus detections, malware leads and settings worth changing. '
                            'Select a row to see what to do.', style='Dim.TLabel').pack(anchor='w', pady=(0, 6))
        self.find_tree = self._tree(tab, [('sev', 'Severity', 90, False), ('area', 'Area', 120, False),
                                          ('finding', 'Finding', 600, True)])
        self.find_detail = tk.Text(tab, height=7, wrap='word', relief='flat', padx=8, pady=6, font=FONT,
                                   background='#f6f7f9', borderwidth=0)
        self.find_detail.pack(fill='x', pady=(8, 0))
        self.find_detail.tag_configure('head', font=('Segoe UI Semibold', 10))
        self.find_detail.configure(state='disabled')
        row = ttk.Frame(tab)
        row.pack(fill='x', pady=(6, 0))
        self.run_find_button = ttk.Button(row, text='Run fix', state='disabled', command=self.run_finding)
        self.run_find_button.pack(side='left')
        self.open_find_button = ttk.Button(row, text='Open', state='disabled', command=self.open_finding)
        self.open_find_button.pack(side='left', padx=(6, 0))
        self.explain_find_button = ttk.Button(row, text='Explain (AI)', state='disabled',
                                              command=self.explain_finding)
        self.explain_find_button.pack(side='left', padx=(6, 0))
        self.find_tree.bind('<<TreeviewSelect>>', self.finding_selected)
        self.find_rows = {}
        self.find_actions = {}

    def _build_log(self):
        tab = ttk.Frame(self.tabs, padding=12)
        self.tabs.add(tab, text='Progress')
        frame = ttk.Frame(tab)
        frame.pack(fill='both', expand=True)
        self.log = tk.Text(frame, wrap='none', font=('Consolas', 10), relief='flat', padx=8, pady=6,
                           background='#ffffff', borderwidth=1, highlightthickness=1,
                           highlightbackground='#dfe3ea')
        scroll = ttk.Scrollbar(frame, command=self.log.yview)
        self.log.configure(yscrollcommand=scroll.set, state='disabled')
        self.log.pack(side='left', fill='both', expand=True)
        scroll.pack(side='left', fill='y')

    # --------------------------------------------------------------- helpers --
    @staticmethod
    def _set_text(widget, chunks):
        widget.configure(state='normal')
        widget.delete('1.0', 'end')
        for text, tag in chunks:
            widget.insert('end', text, tag or ())
        widget.configure(state='disabled')

    def refresh_database_label(self):
        count, last = database_status()
        if count:
            self.db_label.set('%s records on this PC, updated %s.' % ('{:,}'.format(count), last or 'never'))
        else:
            self.db_label.set('Not downloaded yet. The first check downloads about 250 MB '
                              'and takes a few minutes.')

    @staticmethod
    def _paths_for(json_path):
        stem = json_path[:-len('.json')]
        paths = {'json': json_path, 'html': stem + '.html'}
        script = os.path.join(os.path.dirname(json_path),
                              'fix-plan-%s.ps1' % os.path.basename(stem)[len('report-'):])
        if os.path.exists(script):
            paths['ps1'] = script
        return paths

    def pick_folder(self):
        folder = filedialog.askdirectory(initialdir=self.scan_path.get() or os.path.expanduser('~'))
        if folder:
            self.scan_path.set(os.path.normpath(folder))

    # ------------------------------------------------------------------- run --
    def run_check(self):
        if not any(v.get() for v in self.parts.values()):
            messagebox.showinfo('WinVulCheck', 'Choose at least one thing to check.')
            return
        argv = ['--out', REPORTS]
        argv += ['--skip=%s' % k for k, v in self.parts.items() if not v.get()]
        if self.scan.get():
            argv += ['--scan', self.scan.get()]
            if self.scan.get() == 'custom':
                path = self.scan_path.get().strip()
                if not os.path.exists(path):
                    messagebox.showerror('WinVulCheck', 'That folder does not exist:\n%s' % path)
                    return
                argv += ['--scan-path', path]
        if not self.update_db.get():
            argv.append('--no-network')
        if self.vt_key.get().strip():
            argv += ['--vt-key', self.vt_key.get().strip()]
        self.start(argv)

    def run_demo(self):
        self.start(['--demo', '--out', os.path.join(REPORTS, 'sample')])

    def start(self, argv):
        if self.running:
            return
        self.running = True
        for w in self.option_widgets + [self.run_button, self.demo_button]:
            w.configure(state='disabled')
        self._scan_changed()
        self._set_text(self.log, [])
        self.tabs.select(3)
        self.progress.configure(mode='indeterminate')
        self.progress.start(12)
        self.status.set('Checking...')
        threading.Thread(target=self.work, args=(argv,), daemon=True).start()

    def work(self, argv):
        import winvulnscan
        winvulnscan.say = lambda text='': self.events.put(('line', str(text)))
        try:
            args = winvulnscan.parse_args(argv)
            outcome = winvulnscan.execute(args)
            self.events.put(('done', outcome))
        except SystemExit:
            self.events.put(('error', 'The options were not accepted.'))
        except Exception as e:  # shown in the window instead of lost with no console
            self.events.put(('line', traceback.format_exc()))
            self.events.put(('error', str(e) or e.__class__.__name__))

    def pump(self):
        try:
            while True:
                kind, value = self.events.get_nowait()
                if kind == 'line':
                    self.log.configure(state='normal')
                    self.log.insert('end', value + '\n')
                    self.log.see('end')
                    self.log.configure(state='disabled')
                    if value.strip():
                        self.status.set(value.strip()[:120])
                else:
                    self.finish(kind, value)
        except queue.Empty:
            pass
        self.root.after(100, self.pump)

    def finish(self, kind, value):
        self.running = False
        self.progress.stop()
        # An indeterminate bar keeps drawing its moving block after stop().
        self.progress.configure(mode='determinate', value=0)
        for w in self.option_widgets + [self.run_button, self.demo_button]:
            w.configure(state='normal')
        self._scan_changed()
        self.refresh_database_label()
        if kind == 'error' or value is None:
            self.status.set('The check failed: %s' % (value or 'this PC cannot be checked'))
            messagebox.showerror('WinVulCheck', 'The check failed.\n\n%s\n\nThe Progress tab has details.'
                                 % (value or 'This PC cannot be checked.'))
            return
        self.show_result(value['result'], value['paths'])
        self.tabs.select(0)
        self.status.set('Done. Reports saved in %s' % os.path.dirname(value['paths']['html']))

    # ---------------------------------------------------------------- results --
    def show_result(self, result, paths):
        self.result, self.paths = result, paths
        meta = result.get('meta') or {}
        self.heading.set('%s, %s. Checked %s.%s' % (
            meta.get('host', ''), meta.get('os_label', ''), meta.get('generated', ''),
            '  ' + meta['mode_note'] if meta.get('mode_note') else ''))
        s = summarize(result)
        self._card('vuln', s.get('vuln'), lambda v: (
            str(v['total']), '%d critical, %d high in %d program(s)%s' % (
                v['critical'], v['high'], v['products'],
                '\n%d exploited in real attacks' % v['kev'] if v['kev'] else ''),
            'Critical' if v['critical'] or v['kev'] else 'High' if v['high'] else 'Low'))
        self._card('virus', s.get('virus'), lambda v: (
            'On' if v['on'] else 'Off', '%s\n%d detection(s) on record, %d unresolved' % (
                'real-time protection on' if v['realtime'] else 'real-time protection OFF',
                v['detections'], v['unresolved']),
            'Critical' if not v['on'] or v['unresolved'] else 'Low'))
        self._card('malware', s.get('malware'), lambda v: (
            str(v['leads']), 'lead(s) to review, %d serious' % v['serious'],
            'High' if v['serious'] else 'Medium' if v['leads'] else 'Low'))
        self._card('hardening', s.get('hardening'), lambda v: (
            str(v['fail']), 'to fix, %d more recommended, %d fine' % (v['warn'], v['pass']),
            'High' if v['fail'] else 'Low'))

        chunks = []
        for i, (sev, what, how) in enumerate(report.first_steps(result, limit=10), 1):
            chunks += [('%d. ' % i, None), ('%s  ' % sev, sev), (what + '\n', 'what')]
            if how:
                chunks.append((how + '\n', 'how'))
            chunks.append(('\n', None))
        self._set_text(self.todo, chunks or [('Nothing urgent was found.', None)])
        self.open_report.configure(state='normal' if os.path.exists(paths.get('html', '')) else 'disabled')
        self.open_script.configure(state='normal' if paths.get('ps1') else 'disabled')

        self.plan_tree.delete(*self.plan_tree.get_children())
        self.plan_rows = {}
        plan = (result.get('vulnerabilities') or {}).get('plan') or []
        groups = fix_matrix.plan_groups(plan)
        for title, entries in groups:
            self.plan_tree.insert('', 'end', tags=('group',), values=('%s (%d)' % (title, len(entries)),))
            for p in entries:
                iid = self.plan_tree.insert('', 'end', tags=(p['worst_severity'],), values=(
                    '    ' + p['product'], p['installed_version'], p['target_version'] or 'current release',
                    p['cve_count'], p['worst_severity'], p['kev_count'] or ''))
                self.plan_rows[iid] = p
        self._set_text(self.plan_detail, [('Select a program above.' if self.plan_rows
                                           else 'No known vulnerabilities in the installed versions.', None)])
        for b in (self.copy_one_button, self.run_one_button, self.open_one_button, self.explain_plan_button):
            b.configure(state='disabled')
        self.open_one_button.configure(text='Open')
        self._fill_commands(groups)

        self.plan = plan
        self.all_command = fix_matrix.combined_command(plan)
        self._set_text(self.all_text, [(self.all_command or 'Nothing to update with winget.', None)])
        for b in (self.copy_all_button, self.run_all_button, self.copy_all_summary):
            b.configure(state='normal' if self.all_command else 'disabled')
        count = len(fix_matrix.winget_steps(plan))
        rest = [p['product'] for p in plan if not p.get('winget_id') and p.get('confidence') != 'name']
        note = []
        if count:
            note.append('Updates %d program(s), one after another, with no questions. Paste it into PowerShell '
                        'or Command Prompt, or press "Run all as admin": in an administrator window there is no '
                        'permission prompt for each program. Programs that are open may be closed while they '
                        'update.' % count)
        if rest:
            note.append('Not covered, update by hand: %s.' % ', '.join(rest))
        self.all_note.set(' '.join(note))

        self.find_tree.delete(*self.find_tree.get_children())
        self.find_rows = {}
        self.find_actions = {}
        for sev, area, finding, detail, how, action in findings_rows(result):
            iid = self.find_tree.insert('', 'end', tags=(sev,), values=(sev, area, finding))
            self.find_rows[iid] = (finding, detail, how)
            self.find_actions[iid] = action
        if self.find_rows:
            empty = 'Select a finding above.'
        elif all(result.get(k) is None for k in ('virus', 'malware', 'hardening')):
            empty = 'Antivirus, malware and settings were not checked in this run.'
        else:
            empty = 'Nothing found.'
        self._set_text(self.find_detail, [(empty, None)])
        for b in (self.run_find_button, self.open_find_button, self.explain_find_button):
            b.configure(state='disabled')
        self.run_find_button.configure(text='Run fix')
        self.open_find_button.configure(text='Open')
        self.ai.show_unknown(result)

    def _card(self, key, data, fmt):
        big, small = self.cards[key]
        if data is None:
            big.configure(text='-', foreground='#5d6878')
            small.configure(text='not checked')
            return
        value, text, sev = fmt(data)
        big.configure(text=value, foreground=SEV_COLORS['Low'] if sev == 'Low' else SEV_COLORS[sev])
        small.configure(text=text)

    def plan_selected(self, _event=None):
        sel = self.plan_tree.selection()
        p = self.plan_rows.get(sel[0]) if sel else None
        if not p:
            return
        chunks = [('- %s\n' % s, None) for s in p.get('steps') or []]
        chunks.append(('CVEs: %s' % ', '.join(p.get('cves') or []), None))
        self._set_text(self.plan_detail, chunks)
        self.copy_one_button.configure(state='normal' if p.get('command') else 'disabled')
        self._show_action(actions.plan_action(p), self.run_one_button, self.open_one_button, 'Run in PowerShell')
        self.explain_plan_button.configure(state='normal')

    @staticmethod
    def _show_action(action, run_button, open_button, run_label):
        run_button.configure(state='normal' if action['run'] else 'disabled',
                             text=run_label + (' as admin' if action['run'] and action['admin'] else ''))
        open_button.configure(state='normal' if action['open'] else 'disabled',
                              text=action['open'][0] if action['open'] else 'Open')

    def run_action(self, title, action):
        """Show exactly what will run, then start it in a PowerShell window."""
        steps = action['run']
        if len(steps) == 1:
            lines = [steps[0][1]]
        else:  # one line each; the window prints every full command before running it
            lines = ['- %s: %s' % (label, command if len(command) < 70 else command[:67] + '...')
                     for label, command in steps[:12]]
        if len(steps) > 12:
            lines.append('... and %d more' % (len(steps) - 12))
        where = 'an administrator PowerShell window' if action['admin'] else 'a PowerShell window'
        text = 'This runs in %s:\n\n%s' % (where, '\n'.join(lines))
        if action.get('caution'):
            text += '\n\nNote: %s' % action['caution']
        text += '\n\nThe window stays open so you can read the result.'
        if not messagebox.askokcancel('Run: %s' % title, text, icon='warning'):
            return
        started, message = actions.run_in_powershell(title, steps, action['admin'])
        self.status.set('Started in a PowerShell window. When it finishes, press Run check to confirm.'
                        if started else message)

    def open_action(self, action):
        label = action['open'][0]
        started, message = actions.open_target(action['open'])
        if started:
            message = 'Opened %s.' % label[len('Open '):] if label.startswith('Open ') else '%s: done.' % label
        self.status.set(message)

    def _selected_plan(self):
        sel = self.plan_tree.selection()
        return self.plan_rows.get(sel[0]) if sel else None

    def run_plan(self):
        p = self._selected_plan()
        if p:
            self.run_action('Update %s' % p['product'], actions.plan_action(p))

    def open_plan(self):
        p = self._selected_plan()
        if p and actions.plan_action(p)['open']:
            self.open_action(actions.plan_action(p))

    def run_all(self):
        action = actions.run_all_action(getattr(self, 'plan', []))
        if action['run']:
            self.run_action('Update %d programs' % len(action['run']), action)

    def _selected_finding(self):
        sel = self.find_tree.selection()
        if not sel or sel[0] not in self.find_rows:
            return None, None
        return self.find_rows[sel[0]][0], self.find_actions[sel[0]]

    def run_finding(self):
        title, action = self._selected_finding()
        if action and action['run']:
            self.run_action(title, action)

    def open_finding(self):
        _title, action = self._selected_finding()
        if action and action['open']:
            self.open_action(action)

    def copy_plan_command(self, _event=None):
        sel = self.plan_tree.selection()
        p = self.plan_rows.get(sel[0]) if sel else None
        if p and p.get('command'):
            self.copy(p['command'], p['product'], self.copy_one_button)

    def copy_all(self):
        if self.all_command:
            self.copy(self.all_command, 'all winget updates', self.copy_all_button)

    def copy(self, text, what, button=None):
        self.root.clipboard_clear()
        self.root.clipboard_append(text)
        self.status.set('Copied the command for %s. Paste it into PowerShell or Command Prompt.' % what)
        if button is not None:
            label = button.cget('text')
            button.configure(text='Copied')
            self.root.after(1500, lambda: button.configure(text=label))

    def _wheel(self, event):
        self.cmd_canvas.yview_scroll(int(-event.delta / 120), 'units')

    def _fill_commands(self, groups):
        for child in self.cmd_list.winfo_children():
            child.destroy()
        self.cmd_list.columnconfigure(1, weight=1)
        row = 0
        for _title, entries in groups:
            for p in entries:
                if not p.get('command') or p.get('confidence') == 'name':
                    continue
                name = tk.Label(self.cmd_list, text=p['product'], anchor='w', background='#ffffff', font=FONT,
                                width=30)
                name.grid(row=row, column=0, sticky='w', padx=(8, 6), pady=3)
                var = tk.StringVar(value=p['command'])
                entry = ttk.Entry(self.cmd_list, textvariable=var, state='readonly', font=('Consolas', 9))
                entry.grid(row=row, column=1, sticky='ew', pady=3)
                entry.var = var  # the entry goes blank if its variable is garbage collected
                button = ttk.Button(self.cmd_list, text='Copy', width=8)
                button.configure(command=lambda c=p['command'], n=p['product'], b=button: self.copy(c, n, b))
                button.grid(row=row, column=2, padx=(8, 0), pady=3)
                action = actions.plan_action(p)
                if action['run']:
                    run = ttk.Button(self.cmd_list, text='Run', width=8,
                                     command=lambda a=action, n=p['product']: self.run_action('Update %s' % n, a))
                else:  # Windows itself: its "command" only opens Windows Update
                    run = ttk.Button(self.cmd_list, text='Open', width=8,
                                     command=lambda a=action: self.open_action(a))
                    run.configure(state='normal' if action['open'] else 'disabled')
                run.grid(row=row, column=3, padx=8, pady=3)
                for w in (name, entry, button, run):
                    w.bind('<MouseWheel>', self._wheel)
                row += 1
        if not row:
            tk.Label(self.cmd_list, text='No commands: every update here is done by hand.', background='#ffffff',
                     foreground='#5d6878', font=FONT).grid(row=0, column=0, sticky='w', padx=8, pady=6)
        self.cmd_canvas.yview_moveto(0)

    def finding_selected(self, _event=None):
        sel = self.find_tree.selection()
        row = self.find_rows.get(sel[0]) if sel else None
        if row:
            finding, detail, how = row
            self._set_text(self.find_detail, [(finding + '\n', 'head'), ((detail + '\n\n') if detail else '\n', None),
                                              (how, None)])
            self._show_action(self.find_actions[sel[0]], self.run_find_button, self.open_find_button, 'Run fix')
            self.explain_find_button.configure(state='normal')

    def explain_plan(self):
        sel = self.plan_tree.selection()
        p = self.plan_rows.get(sel[0]) if sel else None
        if p:
            vuln = (self.result or {}).get('vulnerabilities') or {}
            findings = (vuln.get('findings') or []) + (vuln.get('name_matches') or [])
            self.ai.explain(p['product'], ai.explain_plan_prompt(p, findings))

    def explain_finding(self):
        sel = self.find_tree.selection()
        row = self.find_rows.get(sel[0]) if sel else None
        if row:
            self.ai.explain(row[0], ai.explain_finding_prompt(*row))

    # ---------------------------------------------------------------- window --
    def restart_elevated(self):
        if self.running and not messagebox.askokcancel('WinVulCheck', 'A check is running. Stop it and restart?'):
            return
        exe = sys.executable
        if winutil.is_frozen():
            program, params = exe, ''
        else:
            windowed = os.path.join(os.path.dirname(exe), 'pythonw.exe')
            program = windowed if os.path.exists(windowed) else exe
            params = '"%s"' % os.path.join(HERE, 'WinVulCheck.pyw')
        rc = ctypes.windll.shell32.ShellExecuteW(None, 'runas', program, params, HERE, 1)
        if rc > 32:  # ShellExecute returns a value above 32 on success
            self.root.destroy()

    def on_close(self):
        if self.running and not messagebox.askokcancel(
                'WinVulCheck', 'A check is still running. Close anyway? A Defender scan already '
                               'started keeps running in the background.'):
            return
        self.ai.save_settings()
        self.root.destroy()


def main():
    if not winutil.is_windows():
        print('The WinVulCheck window runs on Windows. Use "python winvulnscan.py --demo" elsewhere.')
        return 1
    try:
        ctypes.windll.shcore.SetProcessDpiAwareness(1)  # sharp text on scaled displays
    except (AttributeError, OSError):
        pass
    root = tk.Tk()
    App(root)
    root.mainloop()
    return 0
