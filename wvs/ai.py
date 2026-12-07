"""Optional help from a language model.

Two jobs:
  * map a program the product map does not know to the names its CVE records
    are filed under, plus its winget id, so later checks can match it by
    version and offer an update command
  * explain a finding in plain words

Three kinds of provider:
  local      LM Studio or Ollama on this PC (OpenAI-style API, no key)
  openai     a hosted OpenAI-style API (OpenAI, OpenRouter, Groq, ...), with a key
  anthropic  Claude, through the official anthropic package

The model never decides a version or a command. A CVE name it picks is kept
only if it is one of the names offered to it from the local CVE database, a
winget id only if winget knows the package, and nothing is saved until the
person approves it in the window.
"""
import base64
import ctypes
import json
import os
import platform
import re
import subprocess
import time
import urllib.error
import urllib.request
from datetime import datetime

from . import winutil
from .cve_fetcher import norm
from .matcher import _COMPANY_WORDS, clean_name

LOCAL_SERVERS = (('LM Studio', 'http://127.0.0.1:1234'), ('Ollama', 'http://127.0.0.1:11434'))
PROVIDERS = ('local', 'openai', 'anthropic')
DEFAULT_CLAUDE_MODEL = 'claude-opus-5-5'
SETTINGS_FILE = 'ai_settings.json'
NO_CLAUDE_CREDENTIALS = ('No Claude credentials: paste an API key, set ANTHROPIC_API_KEY, '
                         'or run "ant auth login".')

# Words too common in CVE product names to narrow a search.
_SEARCH_STOP = _COMPANY_WORDS | {
    'microsoft', 'windows', 'update', 'updater', 'tools', 'tool', 'driver', 'drivers', 'runtime',
    'service', 'services', 'client', 'server', 'manager', 'setup', 'installer', 'helper', 'plugin',
    'edition', 'launcher', 'components', 'package', 'version', 'free', 'portable'}
_WINGET_ID = re.compile(r'^[A-Za-z0-9][A-Za-z0-9.+\-_]*$')
# Claude models that accept output_config.effort, and those that take the
# server-side refusal fallback.
_EFFORT_MODELS = re.compile(r'^claude-(fable|mythos|opus-5|opus-4-[678]|sonnet-5|sonnet-4-6|haiku-5)')
_FALLBACK_MODELS = {'claude-fable-5-2', 'claude-fable-5-1', 'claude-opus-5-5', 'claude-opus-5',
                    'claude-sonnet-5-5'}


class ModelError(Exception):
    """A model request failed; the message is meant for the person."""


def _strip_thinking(text):
    # Reasoning models served by LM Studio and Ollama put their reasoning in
    # <think> tags inside the answer.
    text = re.sub(r'<think>.*?</think>', '', text or '', flags=re.S)
    if '</think>' in text:
        text = text.split('</think>', 1)[1]
    return text.strip()


def extract_json(text):
    """The first JSON object in a model's answer (fenced or bare)."""
    text = _strip_thinking(text)
    start = text.find('{')
    end = text.rfind('}')
    if start < 0 or end <= start:
        raise ModelError('The model did not answer with JSON. Try again or pick another model.')
    try:
        return json.loads(text[start:end + 1])
    except ValueError:
        raise ModelError('The model answered with broken JSON. Try again or pick another model.')


def redact(text):
    """Leave the user folder and the computer name out of text sent away."""
    home = os.path.expanduser('~')
    if home and len(home) > 3:
        text = re.sub(re.escape(home), '%USERPROFILE%', text or '', flags=re.I)
    node = platform.node()
    if node and len(node) > 2:
        text = re.sub(r'\b%s\b' % re.escape(node), 'this PC', text, flags=re.I)
    return text


# ------------------------------------------------------------------ clients --
class OpenAIStyleClient:
    """LM Studio, Ollama and hosted APIs that speak OpenAI's chat format."""

    def __init__(self, base_url, model='', api_key='', timeout=300):
        base = (base_url or '').strip().rstrip('/')
        if base.endswith('/v1'):
            base = base[:-3]
        if not re.match(r'^https?://', base):
            raise ModelError('The address must start with http:// or https://.')
        self.base, self.model, self.api_key, self.timeout = base, (model or '').strip(), api_key, timeout
        self.progress = None  # called with a short text while an answer streams in
        local = re.match(r'^https?://(127\.0\.0\.1|localhost|\[::1\])(:|/|$)', base)
        # A system proxy must not catch requests meant for this PC.
        self._open = urllib.request.build_opener(urllib.request.ProxyHandler({}) if local else
                                                 urllib.request.ProxyHandler()).open

    @property
    def label(self):
        return '%s at %s' % (self.model or 'no model', self.base)

    def _send(self, path, body=None, timeout=None):
        headers = {'Content-Type': 'application/json'}
        if self.api_key:
            headers['Authorization'] = 'Bearer ' + self.api_key
        data = json.dumps(body).encode('utf-8') if body is not None else None
        req = urllib.request.Request(self.base + path, data=data, headers=headers,
                                     method='POST' if data is not None else 'GET')
        try:
            return self._open(req, timeout=timeout or self.timeout)
        except urllib.error.HTTPError as e:
            try:
                detail = e.read()[:400].decode('utf-8', 'replace')
            finally:
                e.close()
            if e.code in (401, 403):
                raise ModelError('%s refused the request (HTTP %d): check the API key.' % (self.base, e.code))
            raise ModelError('%s answered HTTP %d: %s' % (self.base, e.code, detail))
        except (urllib.error.URLError, OSError) as e:
            raise ModelError('Could not reach %s (%s). Is the server running?'
                             % (self.base, getattr(e, 'reason', e)))

    def _call(self, path, body=None, timeout=None):
        try:
            with self._send(path, body, timeout) as r:
                return json.loads(r.read().decode('utf-8'))
        except OSError as e:
            raise ModelError('%s stopped answering (%s).' % (self.base, e))
        except ValueError:
            raise ModelError('%s did not answer with JSON.' % self.base)

    def _chat(self, body):
        """The answer text of a chat request sent with "stream": true."""
        # Streamed, because a local model can think for minutes before the
        # first word of its answer; the socket timeout then only has to cover
        # the gap between two tokens.
        with self._send('/v1/chat/completions', body) as r:
            try:
                if 'text/event-stream' not in (r.headers.get('Content-Type') or ''):
                    data = json.loads(r.read().decode('utf-8'))  # a server that ignores "stream"
                    return data['choices'][0]['message'].get('content') or ''
                parts, thinking, last = [], 0, 0.0
                for raw in r:
                    line = raw.decode('utf-8', 'replace').strip()
                    if not line.startswith('data:'):
                        continue
                    line = line[5:].strip()
                    if line == '[DONE]':
                        break
                    try:
                        chunk = json.loads(line)
                    except ValueError:
                        continue
                    if chunk.get('error'):
                        err = chunk['error']
                        raise ModelError('%s: %s' % (self.base, err.get('message') if isinstance(err, dict) else err))
                    for choice in chunk.get('choices') or []:
                        delta = choice.get('delta') or {}
                        if delta.get('content'):
                            parts.append(delta['content'])
                        elif delta.get('reasoning_content') or delta.get('reasoning'):
                            thinking += 1
                    if self.progress and time.time() - last >= 1:
                        last = time.time()
                        self.progress('writing the answer, %d tokens' % len(parts) if parts
                                      else 'reasoning, %d tokens' % thinking)
                return ''.join(parts)
            except OSError as e:
                raise ModelError('%s stopped answering (%s).' % (self.base, e))
            except (ValueError, KeyError, IndexError, TypeError, AttributeError):
                raise ModelError('Unexpected answer from %s.' % self.base)

    def models(self):
        data = self._call('/v1/models', timeout=10)
        # LM Studio lists its embedding models too; they cannot answer.
        return sorted({m.get('id') for m in data.get('data') or []
                       if m.get('id') and 'embed' not in m['id'].lower()})

    def ask(self, system, user, max_tokens=8000):
        if not self.model:
            raise ModelError('Choose a model first.')
        body = {'model': self.model, 'stream': True, 'temperature': 0.1, 'max_tokens': max_tokens,
                'messages': [{'role': 'system', 'content': system}, {'role': 'user', 'content': user}]}
        try:
            text = self._chat(body)
        except ModelError as e:
            # Newer OpenAI models take max_completion_tokens and no temperature.
            if 'max_tokens' not in str(e) and 'temperature' not in str(e):
                raise
            body.pop('temperature')
            body['max_completion_tokens'] = body.pop('max_tokens')
            text = self._chat(body)
        text = _strip_thinking(text)
        if not text:
            raise ModelError('The model returned an empty answer. A reasoning model may have run out of '
                             'room; try again or pick another model.')
        return text


class AnthropicClient:
    """Claude through the official SDK. With no key given, the SDK finds its own
    credentials: ANTHROPIC_API_KEY, or a profile from "ant auth login"."""

    def __init__(self, model='', api_key='', timeout=300):
        try:
            import anthropic
        except ImportError:
            raise ModelError('The Claude option needs the anthropic package: pip install anthropic')
        self._sdk = anthropic
        self.model = (model or DEFAULT_CLAUDE_MODEL).strip()
        self.progress = None
        try:
            self.client = (anthropic.Anthropic(api_key=api_key, timeout=timeout) if api_key
                           else anthropic.Anthropic(timeout=timeout))
        except anthropic.AnthropicError as e:
            raise self._translate(e)

    @property
    def label(self):
        return '%s (Anthropic)' % self.model

    def _translate(self, e):
        a = self._sdk
        if isinstance(e, a.AuthenticationError):
            return ModelError('The Claude API rejected the key.')
        if isinstance(e, a.PermissionDeniedError):
            return ModelError('This key may not use %s.' % self.model)
        if isinstance(e, a.NotFoundError):
            return ModelError('Model %s was not found.' % self.model)
        if isinstance(e, a.RateLimitError):
            return ModelError('Rate limited by the Claude API. Try again in a minute.')
        if isinstance(e, a.BadRequestError):
            return ModelError('The Claude API refused the request: %s' % e.message)
        if isinstance(e, a.APIStatusError):
            return ModelError('Claude API error %s: %s' % (e.status_code, e.message))
        if isinstance(e, a.APIConnectionError):
            return ModelError('Could not reach the Claude API. Check the network.')
        if isinstance(e, getattr(a, 'CredentialsError', ())):
            return ModelError(NO_CLAUDE_CREDENTIALS)
        return ModelError(str(e) or e.__class__.__name__)

    def _call(self, fn):
        try:
            return fn()
        except self._sdk.AnthropicError as e:
            raise self._translate(e)
        except TypeError as e:
            # With no key, token or profile the SDK raises a plain TypeError
            # when it builds the request, not one of its own errors.
            if 'authentication' not in str(e):
                raise
            raise ModelError(NO_CLAUDE_CREDENTIALS)

    def models(self):
        return self._call(lambda: [m.id for m in self.client.models.list()])

    def ask(self, system, user, max_tokens=16000):
        beta, kw = claude_request(self.model, system, user, max_tokens)
        api = self.client.beta.messages if beta else self.client.messages
        response = self._call(lambda: api.create(**kw))
        if response.stop_reason == 'refusal':
            details = getattr(response, 'stop_details', None)
            raise ModelError('Claude declined this request (%s).'
                             % (getattr(details, 'category', None) or 'no reason given'))
        text = ''.join(b.text for b in response.content if b.type == 'text').strip()
        if not text:
            raise ModelError('Claude returned no text (stop reason: %s).' % response.stop_reason)
        return text


def claude_request(model, system, user, max_tokens=16000):
    """(use the beta endpoint, keyword arguments) for one Claude request."""
    kw = {'model': model, 'max_tokens': max_tokens, 'system': system,
          'messages': [{'role': 'user', 'content': user}]}
    if _EFFORT_MODELS.match(model):
        kw['output_config'] = {'effort': 'medium'}
    if model in _FALLBACK_MODELS:
        # A security tool's text can trip a safety classifier; the fallback
        # re-runs a declined request on another model inside the same call.
        kw['betas'] = ['server-side-fallback-2026-07-01']
        kw['fallbacks'] = 'default'
        return True, kw
    return False, kw


def make_client(provider, url='', model='', api_key=''):
    if provider == 'anthropic':
        return AnthropicClient(model, api_key)
    if provider == 'openai':
        if not api_key:
            raise ModelError('A hosted API needs its API key.')
        return OpenAIStyleClient(url, model, api_key)
    return OpenAIStyleClient(url or LOCAL_SERVERS[0][1], model)


def find_local_servers():
    """[(name, url, models)] for the local servers that answer."""
    found = []
    for name, url in LOCAL_SERVERS:
        try:
            found.append((name, url, OpenAIStyleClient(url, timeout=3).models()))
        except ModelError:
            continue
    return found


# ------------------------------------------------------------- key storage --
class _Blob(ctypes.Structure):
    _fields_ = [('cbData', ctypes.c_uint32), ('pbData', ctypes.POINTER(ctypes.c_char))]


def _dpapi(data, encrypt):
    crypt32, kernel32 = ctypes.windll.crypt32, ctypes.windll.kernel32
    fn = crypt32.CryptProtectData if encrypt else crypt32.CryptUnprotectData
    fn.argtypes = [ctypes.POINTER(_Blob), ctypes.c_wchar_p, ctypes.POINTER(_Blob), ctypes.c_void_p,
                   ctypes.c_void_p, ctypes.c_uint32, ctypes.POINTER(_Blob)]
    kernel32.LocalFree.argtypes = [ctypes.c_void_p]
    buf = ctypes.create_string_buffer(data, len(data))
    blob_in = _Blob(len(data), ctypes.cast(buf, ctypes.POINTER(ctypes.c_char)))
    blob_out = _Blob()
    # 0x1 = CRYPTPROTECT_UI_FORBIDDEN
    if not fn(ctypes.byref(blob_in), 'WinVulCheck' if encrypt else None, None, None, None, 0x1,
              ctypes.byref(blob_out)):
        raise OSError('Windows could not %s the key.' % ('encrypt' if encrypt else 'decrypt'))
    try:
        return ctypes.string_at(blob_out.pbData, blob_out.cbData)
    finally:
        kernel32.LocalFree(ctypes.cast(blob_out.pbData, ctypes.c_void_p))


def protect_key(key):
    """The key encrypted with Windows DPAPI: only this Windows user on this PC can read it back."""
    return base64.b64encode(_dpapi(key.encode('utf-8'), True)).decode('ascii')


def unprotect_key(blob):
    return _dpapi(base64.b64decode(blob), False).decode('utf-8')


def load_settings(data_dir):
    try:
        with open(os.path.join(data_dir, SETTINGS_FILE), 'r', encoding='utf-8') as f:
            settings = json.load(f)
    except (OSError, ValueError):
        settings = {}
    settings.setdefault('provider', 'local')
    for p in PROVIDERS:
        settings.setdefault(p, {})
    return settings


def save_settings(data_dir, settings):
    os.makedirs(data_dir, exist_ok=True)
    with open(os.path.join(data_dir, SETTINGS_FILE), 'w', encoding='utf-8') as f:
        json.dump(settings, f, indent=1)


# ------------------------------------------------------- product mapping ----
def search_words(item):
    """Words to look for among the CVE database's product names."""
    name = clean_name(item.get('name')).lower()
    words = re.findall(r'[a-z0-9]+', name)
    pub = re.findall(r'[a-z0-9]+', (item.get('publisher') or '').lower())
    out = []
    joined = norm(name)
    if len(joined) >= 4:
        out.append(joined)
    for w in words + pub:
        if len(w) >= 4 and not w.isdigit() and w not in _SEARCH_STOP and w not in out:
            out.append(w)
    return out[:6]


def candidate_names(store, item, per_word=25, limit=60):
    """{vendor:product key: record count} the model may choose from."""
    # Words come most specific first (the whole name, then its words, then the
    # publisher's), so names that match the program itself are kept when a
    # common word like "mail" brings in many others.
    found = {}
    for w in search_words(item):
        for key, n in sorted(store.search_keys([w], per_word).items(), key=lambda kv: -kv[1]):
            if len(found) >= limit:
                return found
            if len(key) <= 80:  # a few records carry a whole sentence as the product name
                found.setdefault(key, n)
    return found


def winget_lookup(package_id, timeout=60):
    """(found, the package's display name) from "winget show"."""
    try:
        p = subprocess.run(['winget', 'show', '--id', package_id, '--exact', '--source', 'winget',
                            '--accept-source-agreements', '--disable-interactivity'],
                           stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                           timeout=timeout, creationflags=winutil.NO_WINDOW)
    except (OSError, subprocess.SubprocessError):
        return False, ''
    out = p.stdout.decode('utf-8', 'replace')
    m = re.search(r'Found (.+?) \[([^\]]+)\]', out)
    if p.returncode != 0 or not m or m.group(2).lower() != package_id.lower():
        return False, ''
    return True, m.group(1).strip()


MAP_SYSTEM = ('You match Windows programs to the names their CVE records are filed under and to winget '
              'package ids. Reply with one JSON object and nothing else.')


def map_prompt(item, candidates):
    lines = ['Program: %s' % item.get('name'), 'Publisher: %s' % (item.get('publisher') or 'unknown'),
             'Installed version: %s' % (item.get('version') or 'unknown'), '',
             'The local CVE database files records under these vendor:product names '
             '(record count in brackets):']
    lines += ['- %s (%d)' % (k, n) for k, n in candidates.items()]
    lines += ['',
              'Answer with:',
              '"names": the names from the list that are this exact program. Not a plugin for it, not '
              'another product of the same vendor, not an unrelated product with a similar name. Copy '
              'them exactly as listed. Use [] when none fits.',
              '"winget_id": the winget package id of this program, or "" when you are not sure.',
              '"reason": one short sentence.',
              '{"names": [], "winget_id": "", "reason": ""}']
    return redact('\n'.join(lines))


def suggest_mapping(client, store, item, lookup=winget_lookup):
    """Ask the model, then keep only what checks out. Returns a suggestion
    dict for the window; 'entry' is what would be saved, or None."""
    candidates = candidate_names(store, item)
    result = {'program': item.get('name') or '', 'version': item.get('version') or '',
              'publisher': item.get('publisher') or '', 'candidates': len(candidates),
              'names': [], 'rejected_names': [], 'winget': '', 'winget_name': '',
              'winget_note': '', 'reason': '', 'model': client.label, 'entry': None}
    if not candidates:
        result['reason'] = 'The CVE database has no product names that share a word with this program.'
        return result
    answer = extract_json(client.ask(MAP_SYSTEM, map_prompt(item, candidates)))
    picked = answer.get('names') or []
    if isinstance(picked, str):
        picked = [picked]
    for name in picked:
        key = str(name).strip().lower()
        (result['names'] if key in candidates else result['rejected_names']).append(key)
    result['names'] = sorted(set(result['names']))
    result['reason'] = str(answer.get('reason') or '')[:300]
    wid = str(answer.get('winget_id') or '').strip()
    if wid:
        if not _WINGET_ID.match(wid):
            result['winget_note'] = '"%s" is not a valid winget id; left out.' % wid[:60]
        else:
            ok, shown = lookup(wid)
            if ok:
                result['winget'], result['winget_name'] = wid, shown
            else:
                result['winget_note'] = 'winget does not know "%s"; left out.' % wid
    if result['names']:
        base = clean_name(result['program']).lower() or result['program'].lower()
        result['entry'] = {
            'match': '^' + re.escape(base) + r'(?![a-z0-9])',
            'names': [k.split(':', 1) for k in result['names']],
            'winget': result['winget'], 'update': '', 'line': 1,
            'program': result['program'],
            'source': 'suggested by %s, approved %s' % (client.label, datetime.now().strftime('%Y-%m-%d')),
        }
    return result


# ------------------------------------------------------------ explanations --
EXPLAIN_SYSTEM = ('You explain findings from a Windows security check to the owner of the PC, who is not a '
                  'security specialist. Use only the facts given. Do not invent version numbers, CVE details '
                  'or commands. Plain text, no headings or tables, under 180 words.')


def explain_plan_prompt(entry, findings):
    by_id = {f.get('cve_id'): f for f in findings or []}
    lines = ['Program: %s, installed version %s' % (entry.get('product'), entry.get('installed_version')),
             'Update to: %s' % (entry.get('target_version') or 'the current release'),
             'Open CVEs: %d, worst severity %s, %d exploited in real attacks (CISA list)' % (
                 entry.get('cve_count') or 0, entry.get('worst_severity'), entry.get('kev_count') or 0),
             'Fix the check suggests: %s' % (entry.get('command') or '; '.join(entry.get('steps') or [])), '',
             'The most serious CVEs:']
    for cve_id in (entry.get('cves') or [])[:8]:
        f = by_id.get(cve_id) or {}
        lines.append('- %s, %s%s: %s' % (cve_id, f.get('severity') or 'unknown severity',
                                         ', exploited' if f.get('kev') else '',
                                         (f.get('description') or '')[:300]))
    lines += ['', 'What is the risk, how urgent is it, and what should I do?']
    return redact('\n'.join(lines))


def explain_finding_prompt(finding, detail, how):
    return redact('Finding: %s\nDetail: %s\nWhat the check suggests: %s\n\n'
                  'What does this mean, how worried should I be, and what should I do?'
                  % (finding, detail or 'none', how or 'none'))
