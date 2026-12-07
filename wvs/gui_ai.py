"""The window's "AI help" tab: model settings, mapping programs the product
map does not know, and the Explain pop-up the other tabs open.

Model requests run on a worker thread; results come back through a queue
that the tab drains on the Tk thread.
"""
import os
import queue
import re
import subprocess
import threading

import tkinter as tk
from tkinter import ttk

from . import ai, matcher, winutil
from .cve_fetcher import CveStore

PROVIDER_LABELS = (('local', 'Local model (LM Studio, Ollama)'),
                   ('openai', 'OpenAI-style API (OpenAI, OpenRouter, Groq, ...)'),
                   ('anthropic', 'Claude API (Anthropic)'))
DEFAULT_URLS = {'local': ai.LOCAL_SERVERS[0][1], 'openai': 'https://api.openai.com', 'anthropic': ''}
PRIVACY = {
    'local': 'Requests go only to the address above. With LM Studio or Ollama on this PC nothing leaves it.',
    'openai': 'Program names, versions, publishers and CVE text are sent to the address above. Your user '
              'folder and the PC name are removed first; nothing else from the PC is sent.',
    'anthropic': 'Program names, versions, publishers and CVE text are sent to the Claude API. Your user '
                 'folder and the PC name are removed first. Leave the key empty to use ANTHROPIC_API_KEY '
                 'or a profile from "ant auth login".',
}


class AiPanel:
    def __init__(self, app, data_dir, font):
        self.app, self.root, self.data_dir, self.font = app, app.root, data_dir, font
        self.events = queue.Queue()
        self.busy = False
        self.keys = {}
        self.suggestion = None
        self.unknown = {}
        self.settings = ai.load_settings(data_dir)
        self.shown = None
        self._build(app.tabs)
        self._load_provider(self.settings.get('provider') or 'local')
        self.root.after(150, self._pump)

    # ---------------------------------------------------------------- layout --
    def _build(self, tabs):
        tab = ttk.Frame(tabs, padding=12)
        tabs.add(tab, text='AI help')
        ttk.Label(tab, text='Optional. A model can map programs this tool does not know to the names their CVEs '
                            'are filed under and to a winget id, and explain findings in plain words. Each '
                            'suggestion is checked against the CVE database and winget, and nothing is saved '
                            'until you press Save.', style='Dim.TLabel', wraplength=820,
                  justify='left').pack(anchor='w')

        box = ttk.LabelFrame(tab, text='Model', padding=(10, 6))
        box.pack(fill='x', pady=(8, 0))
        self.provider = tk.StringVar()
        row = ttk.Frame(box)
        row.pack(fill='x')
        for key, label in PROVIDER_LABELS:
            ttk.Radiobutton(row, text=label, value=key, variable=self.provider,
                            command=self._provider_changed).pack(side='left', padx=(0, 14))
        grid = ttk.Frame(box)
        grid.pack(fill='x', pady=(6, 0))
        grid.columnconfigure(1, weight=1)
        ttk.Label(grid, text='Address').grid(row=0, column=0, sticky='w', padx=(0, 8))
        self.url = tk.StringVar()
        self.url_entry = ttk.Entry(grid, textvariable=self.url)
        self.url_entry.grid(row=0, column=1, sticky='ew')
        self.find_button = ttk.Button(grid, text='Find local servers', command=self.find_servers)
        self.find_button.grid(row=0, column=2, sticky='w', padx=(8, 0))
        ttk.Label(grid, text='API key').grid(row=1, column=0, sticky='w', pady=(6, 0))
        self.key = tk.StringVar()
        self.key_entry = ttk.Entry(grid, textvariable=self.key, show='•')
        self.key_entry.grid(row=1, column=1, sticky='ew', pady=(6, 0))
        self.remember = tk.BooleanVar(value=True)
        self.remember_box = ttk.Checkbutton(grid, text='Remember (encrypted for this Windows user)',
                                            variable=self.remember)
        self.remember_box.grid(row=1, column=2, sticky='w', padx=(8, 0), pady=(6, 0))
        ttk.Label(grid, text='Model').grid(row=2, column=0, sticky='w', pady=(6, 0))
        self.model = tk.StringVar()
        self.model_box = ttk.Combobox(grid, textvariable=self.model)
        self.model_box.grid(row=2, column=1, sticky='ew', pady=(6, 0))
        buttons = ttk.Frame(grid)
        buttons.grid(row=2, column=2, sticky='w', padx=(8, 0), pady=(6, 0))
        ttk.Button(buttons, text='Load models', command=self.load_models).pack(side='left')
        ttk.Button(buttons, text='Test', command=self.test).pack(side='left', padx=(6, 0))
        self.privacy = tk.StringVar()
        ttk.Label(box, textvariable=self.privacy, style='Dim.TLabel', wraplength=820,
                  justify='left').pack(anchor='w', pady=(6, 0))

        ttk.Label(tab, text='Programs the product map does not know',
                  style='CardTitle.TLabel').pack(anchor='w', pady=(10, 2))
        self.tree = self.app._tree(tab, [('program', 'Program', 330, True), ('version', 'Version', 110, False),
                                         ('publisher', 'Publisher', 220, False),
                                         ('records', 'CVE records by name', 150, False)], height=6)
        self.tree.tag_configure('saved', foreground='#3f6212')
        self.tree.tag_configure('named', foreground='#946200')
        self.tree.bind('<<TreeviewSelect>>', lambda e: self.save_button.configure(state='disabled'))
        row = ttk.Frame(tab)
        row.pack(fill='x', pady=(6, 0))
        self.suggest_button = ttk.Button(row, text='Suggest mapping', command=self.suggest)
        self.suggest_button.pack(side='left')
        self.save_button = ttk.Button(row, text='Save mapping', state='disabled', command=self.save)
        self.save_button.pack(side='left', padx=8)
        ttk.Button(row, text='Open saved mappings', command=self.open_saved).pack(side='left')
        self.out = tk.Text(tab, height=7, wrap='word', relief='flat', padx=8, pady=6, font=self.font,
                           background='#f6f7f9', borderwidth=0)
        self.out.pack(fill='x', pady=(8, 0))
        self.out.tag_configure('head', font=(self.font[0] + ' Semibold', self.font[1]))
        self._write([('Select a program, then press Suggest mapping. Orange rows already match CVE '
                      'records by name only; green rows have a saved mapping.', None)])

    def _write(self, chunks):
        self.app._set_text(self.out, chunks)

    # -------------------------------------------------------------- settings --
    def _store_current(self):
        p = self.shown
        if not p:
            return
        conf = self.settings.setdefault(p, {})
        conf['url'] = self.url.get().strip()
        conf['model'] = self.model.get().strip()
        conf['remember'] = bool(self.remember.get())
        key = self.key.get().strip()
        self.keys[p] = key
        conf.pop('key', None)
        if key and self.remember.get() and p != 'local':
            try:
                conf['key'] = ai.protect_key(key)
            except OSError:
                pass

    def _load_provider(self, p):
        if p not in ai.PROVIDERS:
            p = 'local'
        self.provider.set(p)
        self.shown = p
        conf = self.settings.get(p) or {}
        self.url.set(conf.get('url') or DEFAULT_URLS[p])
        self.model.set(conf.get('model') or (ai.DEFAULT_CLAUDE_MODEL if p == 'anthropic' else ''))
        key = self.keys.get(p, '')
        if not key and conf.get('key'):
            try:
                key = ai.unprotect_key(conf['key'])
            except (OSError, ValueError):
                key = ''
        self.key.set(key)
        self.remember.set(conf.get('remember', True))
        self.url_entry.configure(state='disabled' if p == 'anthropic' else 'normal')
        self.find_button.configure(state='normal' if p == 'local' else 'disabled')
        self.key_entry.configure(state='disabled' if p == 'local' else 'normal')
        self.remember_box.configure(state='disabled' if p == 'local' else 'normal')
        models = conf.get('models') or ([ai.DEFAULT_CLAUDE_MODEL] if p == 'anthropic' else [])
        self.model_box['values'] = models
        self.privacy.set(PRIVACY[p])

    def _provider_changed(self):
        self._store_current()
        self._load_provider(self.provider.get())
        self.save_settings()

    def save_settings(self):
        self._store_current()
        self.settings['provider'] = self.shown
        try:
            ai.save_settings(self.data_dir, self.settings)
        except OSError:
            pass

    # ------------------------------------------------------------ background --
    def run(self, label, fn, done, needs_client=True, on_progress=None):
        """Run fn(client) on a worker thread, then done(value, error) on the Tk thread.
        on_progress(text) also gets the model's progress, besides the status bar."""
        if self.busy:
            done(None, 'The model is still working on the last request.')
            return
        args = None
        if needs_client:
            self.save_settings()
            args = (self.shown, self.url.get(), self.model.get(), self.key.get().strip())
        self.busy = True
        self.app.status.set(label)

        def work():
            try:
                # Built here, not on the Tk thread: importing the anthropic
                # package can take many seconds.
                client = ai.make_client(*args) if args else None
                if client is not None:
                    client.progress = lambda text: self.events.put(
                        ('progress', on_progress, '%s (%s)' % (label, text)))
                self.events.put(('done', done, fn(client), None))
            except ai.ModelError as e:
                self.events.put(('done', done, None, str(e)))
            except Exception as e:  # shown in the window rather than lost
                self.events.put(('done', done, None, '%s: %s' % (e.__class__.__name__, e)))

        threading.Thread(target=work, daemon=True).start()

    def _pump(self):
        try:
            while True:
                event = self.events.get_nowait()
                if event[0] == 'progress':
                    _kind, hook, text = event
                    if self.busy:
                        self.app.status.set(text)
                        if hook:
                            hook(text)
                    continue
                _kind, done, value, error = event
                self.busy = False
                done(value, error)
        except queue.Empty:
            pass
        self.root.after(150, self._pump)

    # --------------------------------------------------------------- actions --
    def find_servers(self):
        def done(found, error):
            if error or not found:
                self.app.status.set(error or 'No LM Studio or Ollama server answered. Start one with a model '
                                             'loaded, then try again.')
                return
            name, url, models = found[0]
            self.url.set(url)
            self.model_box['values'] = models
            self.settings.setdefault('local', {})['models'] = models
            if models and self.model.get() not in models:
                self.model.set(models[0])
            self.save_settings()
            self.app.status.set('Found %s.' % ', '.join('%s (%d model(s))' % (n, len(m)) for n, _, m in found))

        self.run('Looking for LM Studio and Ollama...', lambda _c: ai.find_local_servers(), done,
                 needs_client=False)

    def load_models(self):
        def done(models, error):
            if error:
                self.app.status.set(error)
                return
            self.model_box['values'] = models
            self.settings.setdefault(self.shown, {})['models'] = models
            if models and not self.model.get():
                self.model.set(models[0])
            self.save_settings()
            self.app.status.set('%d model(s) available.' % len(models))

        self.run('Asking for the list of models...', lambda c: c.models(), done)

    def test(self):
        def done(answer, error):
            self.app.status.set(error or 'The model answered: %s' % answer[:80])

        self.run('Sending a test request...', lambda c: c.ask('Reply with one word.', 'Say OK.'), done)

    def show_unknown(self, result):
        self.tree.delete(*self.tree.get_children())
        self.unknown = {}
        rows = ((result or {}).get('vulnerabilities') or {}).get('coverage') or []
        saved = []
        for raw in matcher.load_user_products(self._products_path()):
            try:
                saved.append(re.compile(raw['match']))
            except (KeyError, TypeError, re.error):
                continue
        rows = [r for r in rows if r.get('status') in ('name-matched', 'no-data')
                and re.match(r'v?\d', r.get('version') or '')]
        rows.sort(key=lambda r: (r['status'] != 'name-matched', -(r.get('records') or 0), r['name'].lower()))
        for r in rows:
            is_saved = any(p.search(r['name'].lower().strip()) for p in saved)
            tag = 'saved' if is_saved else 'named' if r['status'] == 'name-matched' else ''
            records = '%d' % r['records'] if r.get('records') else ''
            iid = self.tree.insert('', 'end', tags=(tag,), values=(
                r['name'], r['version'], r.get('publisher') or '', records + ('  saved' if is_saved else '')))
            self.unknown[iid] = {'name': r['name'], 'version': r['version'], 'publisher': r.get('publisher') or ''}

    def _products_path(self):
        return os.path.join(self.data_dir, matcher.USER_PRODUCTS_FILE)

    def suggest(self):
        sel = self.tree.selection()
        item = self.unknown.get(sel[0]) if sel else None
        if not item:
            self.app.status.set('Select a program first.')
            return
        iid = sel[0]
        db = os.path.join(self.data_dir, 'cvedb.sqlite')

        def fn(client):
            if not os.path.exists(db):
                raise ai.ModelError('There is no CVE database yet. Run a check first.')
            store = CveStore(db)
            try:
                return ai.suggest_mapping(client, store, item)
            finally:
                store.close()

        def done(s, error):
            self.suggest_button.configure(state='normal')
            if error:
                self._write([('Could not get a suggestion: ', 'head'), (error, None)])
                self.app.status.set(error)
                return
            self.suggestion = dict(s, iid=iid)
            self._show_suggestion(s)
            self.save_button.configure(state='normal' if s.get('entry') else 'disabled')
            self.app.status.set('Suggestion ready.' if s.get('entry') else 'Nothing to save for this program.')

        self.suggest_button.configure(state='disabled')
        self._write([('Asking %s about %s...' % (self.model.get() or 'the model', item['name']), None)])
        self.run('Asking the model about %s...' % item['name'], fn, done)

    def _show_suggestion(self, s):
        chunks = [('%s %s' % (s['program'], s['version']), 'head'),
                  ('  (%s)\n' % (s['publisher'] or 'no publisher'), None),
                  ('Asked %s, offering %d CVE name(s) from the database.\n' % (s['model'], s['candidates']), None)]
        if s['names']:
            chunks.append(('CVE names: %s\n' % ', '.join(s['names']), None))
        else:
            chunks.append(('No offered CVE name fits this program.\n', None))
        if s['rejected_names']:
            chunks.append(('Left out, not among the offered names: %s\n' % ', '.join(s['rejected_names']), None))
        if s['winget']:
            chunks.append(('winget: %s (winget calls it "%s")\n' % (s['winget'], s['winget_name']), None))
        elif s['winget_note']:
            chunks.append(('winget: %s\n' % s['winget_note'], None))
        if s['reason']:
            chunks.append(('Model\'s reason: %s\n' % s['reason'], None))
        chunks.append(('\nPress Save mapping to use this from the next check.' if s.get('entry')
                       else '\nNothing to save.', 'head'))
        self._write(chunks)

    def save(self):
        s = self.suggestion
        if not s or not s.get('entry'):
            return
        try:
            matcher.save_user_product(self._products_path(), s['entry'])
        except OSError as e:
            self.app.status.set('Could not save: %s' % e)
            return
        if self.tree.exists(s['iid']):
            self.tree.item(s['iid'], tags=('saved',))
            values = list(self.tree.item(s['iid'], 'values'))
            values[3] = (str(values[3]).replace('  saved', '') + '  saved').strip()
            self.tree.item(s['iid'], values=values)
        self.save_button.configure(state='disabled')
        self.app.status.set('Saved the mapping for %s. Run the check again to use it.' % s['program'])

    def open_saved(self):
        path = self._products_path()
        if not os.path.exists(path):
            self.app.status.set('No mappings saved yet.')
            return
        subprocess.Popen([os.path.join(winutil.system_root(), 'notepad.exe'), path])

    # ------------------------------------------------------------ explaining --
    def explain(self, title, prompt):
        win = tk.Toplevel(self.root)
        win.title('Explain: %s' % title[:70])
        win.geometry('680x440')
        win.transient(self.root)
        text = tk.Text(win, wrap='word', relief='flat', padx=12, pady=10, font=self.font)
        text.pack(fill='both', expand=True)
        bar = ttk.Frame(win, padding=8)
        bar.pack(fill='x')
        ttk.Label(bar, text='Written by a language model from the facts in this report. Check before acting.',
                  style='Dim.TLabel').pack(side='left')
        ttk.Button(bar, text='Close', command=win.destroy).pack(side='right')

        def put(value):
            text.configure(state='normal')
            text.delete('1.0', 'end')
            text.insert('end', value)
            text.configure(state='disabled')

        put('Asking %s...' % (self.model.get() or 'the model'))
        waiting = [True]

        def progress(text):
            if waiting[0] and win.winfo_exists():
                put(text)

        def done(answer, error):
            waiting[0] = False
            if win.winfo_exists():
                put(answer if answer else 'Could not get an explanation: %s\n\nSet up a model on the AI help '
                                          'tab.' % error)
            self.app.status.set('Explanation ready.' if answer else (error or ''))

        self.run('Asking the model to explain...', lambda c: c.ask(ai.EXPLAIN_SYSTEM, prompt), done,
                 on_progress=progress)
