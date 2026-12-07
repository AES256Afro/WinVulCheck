"""CVE collection: NVD JSON 2.0 data feeds into a local SQLite store.

The yearly feeds are the single source. Each record can carry two kinds of
applicability data and the store keeps both:

  * NVD "configurations": CPE match criteria with version ranges. NVD adds
    these by hand, and since 2024 it has done so for under half of new CVEs.
  * CVE Program "affected": the vendor's own product and version ranges,
    present on almost every record from the day it is published.
"""
import codecs
import gzip
import hashlib
import json
import os
import re
import sqlite3
import time
import zlib
from datetime import datetime

from . import netutil
from .versioncmp import parse_cpe

FEED_URL = 'https://nvd.nist.gov/feeds/json/cve/2.0/nvdcve-2.0-%s'
FIRST_YEAR = 2002          # the 2002 feed also holds CVE-1999 to CVE-2001
MODIFIED_FEED_DAYS = 8     # the "modified" feed covers the last eight days
MIN_SYNC_INTERVAL = 6 * 3600

_NORM = re.compile(r'[^a-z0-9]')


def norm(text):
    return _NORM.sub('', (text or '').lower())


def name_key(vendor, product):
    """Index key for a vendor/product name: lowercase alphanumerics only.

    NVD writes 'notepad-plus-plus:notepad\\+\\+' and the vendor writes
    'Notepad++ Project | Notepad++'; reducing both to letters and digits lets
    one product map entry list a readable name for each.
    """
    return norm(vendor) + ':' + norm(product)


# ------------------------------------------------------------------ trim -----
_SEVERITIES = {'critical': 'Critical', 'high': 'High', 'medium': 'Medium',
               'low': 'Low', 'none': 'None'}
_METRIC_ORDER = ('cvssMetricV31', 'cvssMetricV30', 'cvssMetricV40', 'cvssMetricV2')
_REF_RANK = {'Vendor Advisory': 0, 'Patch': 1, 'Release Notes': 2, 'Mitigation': 3}
_NO_NAME = {'', 'na', 'unknown', 'unspecified', 'none'}
_HEX40 = re.compile(r'^[0-9a-f]{40}$')
MAX_AFFECTED = 80
MAX_VERSIONS = 16
# Vendor "affected" entries from these two are Linux kernel and distribution
# package listings (about a fifth of all records). They cannot match software
# installed on Windows, so records that name nothing else are not stored.
_SKIP_AFFECTED_VENDORS = {'linux', 'redhat'}


def _pick_cvss(metrics):
    best = None
    for rank, key in enumerate(_METRIC_ORDER):
        for m in metrics.get(key) or []:
            data = m.get('cvssData') or {}
            # NVD's own score ("Primary") outranks a vendor-supplied one.
            order = (0 if m.get('type') == 'Primary' else 1, rank)
            if data.get('baseScore') is None or (best and best[0] <= order):
                continue
            sev = (data.get('baseSeverity') or m.get('baseSeverity') or '').lower()
            best = (order, {'score': data.get('baseScore'),
                            'severity': _SEVERITIES.get(sev, 'Unknown'),
                            'vector': data.get('vectorString') or '',
                            'version': str(data.get('version') or '')})
    return best[1] if best else None


def _trim_configs(configurations):
    out = []
    for conf in configurations or []:
        nodes = []
        for node in conf.get('nodes') or []:
            matches = []
            for m in node.get('cpeMatch') or []:
                t = {'cpe': m.get('criteria') or '', 'vuln': bool(m.get('vulnerable', True))}
                for short, name in (('si', 'versionStartIncluding'), ('se', 'versionStartExcluding'),
                                    ('ei', 'versionEndIncluding'), ('ee', 'versionEndExcluding')):
                    if m.get(name):
                        t[short] = m[name]
                matches.append(t)
            if matches:
                nodes.append({'op': node.get('operator') or 'OR',
                              'neg': bool(node.get('negate')), 'match': matches})
        if nodes:
            out.append({'op': conf.get('operator') or 'OR',
                        'neg': bool(conf.get('negate')), 'nodes': nodes})
    return out


def _trim_affected(affected):
    out, seen = [], set()
    for block in affected or []:
        for d in block.get('affectedData') or []:
            vendor = (d.get('vendor') or '').strip()
            product = (d.get('product') or '').strip()
            if norm(product) in _NO_NAME or norm(vendor) in _SKIP_AFFECTED_VENDORS:
                continue
            versions = []
            for v in d.get('versions') or []:
                if (v.get('versionType') or '').lower() == 'git':
                    continue
                ver = str(v.get('version') or '').strip()
                if _HEX40.match(ver.lower()) or len(ver) > 80:
                    continue
                t = {'v': ver, 'status': (v.get('status') or 'affected').lower()}
                if v.get('lessThan') is not None:
                    t['lt'] = str(v['lessThan']).strip()
                elif v.get('lessThanOrEqual') is not None:
                    t['le'] = str(v['lessThanOrEqual']).strip()
                versions.append(t)
                if len(versions) >= MAX_VERSIONS:
                    break
            default = (d.get('defaultStatus') or '').lower()
            if not versions and default != 'affected':
                continue
            entry = {'vendor': vendor, 'product': product, 'versions': versions}
            if default:
                entry['default'] = default
            if d.get('platforms'):
                entry['platforms'] = [str(p) for p in d['platforms'][:8]]
            fingerprint = json.dumps(entry, sort_keys=True)
            if fingerprint in seen:
                continue
            seen.add(fingerprint)
            out.append(entry)
            if len(out) >= MAX_AFFECTED:
                return out
    return out


def _names_windows_software(configs):
    """True when a vulnerable criterion is an application or a Microsoft OS.

    Firmware, hardware and other operating systems make up about a fifth of
    the configured records and can never match a Windows inventory.
    """
    for conf in configs:
        for node in conf['nodes']:
            for m in node['match']:
                if m['vuln']:
                    cpe = parse_cpe(m['cpe'])
                    if cpe and (cpe['part'] == 'a' or
                                (cpe['part'] == 'o' and cpe['vendor'] == 'microsoft')):
                        return True
    return False


def trim_cve(raw):
    """Reduce a raw NVD record to what matching and reporting need.

    Returns None for a record with no id, and {'id':..., 'drop': True} for one
    that is rejected or has nothing to match against, so that a copy stored
    earlier gets removed.
    """
    c = raw.get('cve') or raw
    cid = c.get('id')
    if not cid:
        return None
    modified = c.get('lastModified') or ''
    if (c.get('vulnStatus') or '').lower() == 'rejected':
        return {'id': cid, 'modified': modified, 'drop': True}
    configs = _trim_configs(c.get('configurations'))
    # NVD's configurations are the reviewed data: when a record has them the
    # vendor ranges are not kept, and matching never mixes the two.
    affected = [] if configs else _trim_affected(c.get('affected'))
    if (configs and not _names_windows_software(configs)) or not (configs or affected):
        return {'id': cid, 'modified': modified, 'drop': True}

    desc = ''
    for d in c.get('descriptions') or []:
        if d.get('lang') == 'en':
            desc = d.get('value') or ''
            break
    refs = []
    for r in c.get('references') or []:
        url = r.get('url') or ''
        if url.startswith('http'):
            tags = r.get('tags') or []
            refs.append((min([_REF_RANK.get(t, 9) for t in tags] or [9]), url, tags))
    refs.sort(key=lambda r: r[0])
    out = {
        'id': cid,
        'published': (c.get('published') or '')[:10],
        'modified': modified,
        'desc': ' '.join(desc.split())[:240],
        'cvss': _pick_cvss(c.get('metrics') or {}),
        'refs': [[url, ','.join(tags)] for _rank, url, tags in refs[:3]],
    }
    if configs:
        out['configs'] = configs
    if affected:
        out['affected'] = affected
    if c.get('cisaExploitAdd'):
        out['kev'] = {'added': c.get('cisaExploitAdd'), 'due': c.get('cisaActionDue') or '',
                      'action': c.get('cisaRequiredAction') or ''}
    return out


def keys_of(cve):
    """Index keys: every product the record names as vulnerable or affected."""
    keys = set()
    for conf in cve.get('configs') or []:
        for node in conf['nodes']:
            for m in node['match']:
                if m.get('vuln', True):
                    cpe = parse_cpe(m['cpe'])
                    if cpe:
                        keys.add(name_key(cpe['vendor'], cpe['product']))
    for entry in cve.get('affected') or []:
        keys.add(name_key(entry['vendor'], entry['product']))
    return keys


# ----------------------------------------------------------------- stores ----
class MemoryStore:
    """A CVE store over a plain list. Used for the bundled demo data and tests."""

    def __init__(self, cves):
        self.by_key = {}
        self.total = 0
        for cve in cves:
            if not cve or cve.get('drop'):
                continue
            self.total += 1
            for key in keys_of(cve):
                self.by_key.setdefault(key, []).append(cve)

    def candidates(self, keys):
        found = {}
        for key in keys:
            for cve in self.by_key.get(key, ()):
                found[cve['id']] = cve
        return list(found.values())

    def search_keys(self, words, per_word=25):
        """{key: record count} for product keys that contain any of the words."""
        found = {}
        for w in words:
            hits = sorted(((k, len(v)) for k, v in self.by_key.items() if w in k.replace(':', '')),
                          key=lambda kv: -kv[1])
            found.update(hits[:per_word])
        return found

    def count(self):
        return self.total

    def last_sync(self):
        return 0

    def close(self):
        pass


class CveStore:
    """Local CVE database (SQLite), indexed by product name key."""

    def __init__(self, path):
        d = os.path.dirname(os.path.abspath(path))
        os.makedirs(d, exist_ok=True)
        self.path = path
        self.db = sqlite3.connect(path)
        self.db.executescript(
            "PRAGMA journal_mode=WAL; PRAGMA synchronous=NORMAL; PRAGMA cache_size=-64000;"
            "CREATE TABLE IF NOT EXISTS cves("
            " n INTEGER PRIMARY KEY, id TEXT UNIQUE, modified TEXT, keys TEXT, data BLOB);"
            "CREATE TABLE IF NOT EXISTS idx("
            " key TEXT, n INTEGER, PRIMARY KEY(key, n)) WITHOUT ROWID;"
            "CREATE TABLE IF NOT EXISTS sources("
            " name TEXT PRIMARY KEY, sha256 TEXT, checked_at REAL, records INTEGER);")

    def put(self, cve):
        """Insert, replace or remove one trimmed record. Returns what happened."""
        row = self.db.execute('SELECT n, modified, keys FROM cves WHERE id=?',
                              (cve['id'],)).fetchone()
        n = row[0] if row else None
        old_keys = set(row[2].split('\n')) - {''} if row else set()
        if cve.get('drop'):
            if not row:
                return 'skipped'
            self.db.execute('DELETE FROM cves WHERE n=?', (n,))
            self.db.executemany('DELETE FROM idx WHERE key=? AND n=?', [(k, n) for k in old_keys])
            return 'removed'
        if row and row[1] == cve.get('modified'):
            return 'same'
        keys = keys_of(cve)
        blob = zlib.compress(json.dumps(cve, separators=(',', ':')).encode('utf-8'), 6)
        fields = (cve.get('modified') or '', '\n'.join(sorted(keys)), blob)
        if row:
            self.db.execute('UPDATE cves SET modified=?, keys=?, data=? WHERE n=?', fields + (n,))
        else:
            n = self.db.execute('INSERT INTO cves(modified, keys, data, id) VALUES(?,?,?,?)',
                                fields + (cve['id'],)).lastrowid
        self.db.executemany('DELETE FROM idx WHERE key=? AND n=?', [(k, n) for k in old_keys - keys])
        self.db.executemany('INSERT OR IGNORE INTO idx(key, n) VALUES(?,?)',
                            [(k, n) for k in keys - old_keys])
        return 'changed' if row else 'new'

    def candidates(self, keys):
        """All records that name any of the given product keys."""
        keys, found = sorted(set(keys)), {}
        for i in range(0, len(keys), 400):
            part = keys[i:i + 400]
            sql = ('SELECT c.n, c.data FROM idx JOIN cves c ON c.n = idx.n'
                   ' WHERE idx.key IN (%s)' % ','.join('?' * len(part)))
            for n, blob in self.db.execute(sql, part):
                if n not in found:
                    found[n] = json.loads(zlib.decompress(blob).decode('utf-8'))
        return list(found.values())

    def search_keys(self, words, per_word=25):
        """{key: record count} for product keys that contain any of the words."""
        found = {}
        for w in words:
            rows = self.db.execute("SELECT key, COUNT(*) FROM idx WHERE REPLACE(key, ':', '') LIKE ? GROUP BY key "
                                   'ORDER BY COUNT(*) DESC LIMIT ?', ('%' + w + '%', per_word))
            found.update(rows)
        return found

    def count(self):
        return self.db.execute('SELECT COUNT(*) FROM cves').fetchone()[0]

    def sources(self):
        return {name: {'sha256': sha, 'checked_at': at or 0, 'records': n or 0}
                for name, sha, at, n in self.db.execute(
                    'SELECT name, sha256, checked_at, records FROM sources')}

    def set_source(self, name, sha256, records):
        self.db.execute('INSERT OR REPLACE INTO sources(name, sha256, checked_at, records)'
                        ' VALUES(?,?,?,?)', (name, sha256, time.time(), records))

    def last_sync(self):
        row = self.db.execute('SELECT MAX(checked_at) FROM sources').fetchone()
        return row[0] or 0

    def commit(self):
        self.db.commit()

    def rollback(self):
        self.db.rollback()

    def close(self):
        self.db.close()


# ------------------------------------------------------------------ feeds ----
def _text_chunks(path, digest):
    decoder = codecs.getincrementaldecoder('utf-8')()
    with gzip.open(path, 'rb') as f:
        while True:
            block = f.read(1 << 20)
            if not block:
                break
            digest.update(block)
            yield decoder.decode(block)
    tail = decoder.decode(b'', final=True)
    if tail:
        yield tail


def iter_feed_items(chunks):
    """Yield the objects of a feed's "vulnerabilities" array from text chunks.

    A yearly feed is up to 600 MB of JSON; json.load would need several GB of
    memory for it, so the array is decoded one element at a time.
    """
    decoder = json.JSONDecoder()
    buf, started, done = '', False, False
    for chunk in chunks:
        if done:
            continue  # keep draining so the caller's checksum sees every byte
        buf += chunk
        if not started:
            i = buf.find('"vulnerabilities"')
            j = buf.find('[', i) if i >= 0 else -1
            if j < 0:
                continue
            buf, started = buf[j + 1:], True
        pos, n = 0, len(buf)
        while True:
            while pos < n and buf[pos] in ' \t\r\n,':
                pos += 1
            if pos >= n:
                break
            if buf[pos] == ']':
                done = True
                break
            try:
                obj, pos = decoder.raw_decode(buf, pos)
            except ValueError:
                break  # element is cut off at the chunk edge: read more
            yield obj
        buf = buf[pos:]


def parse_meta(text):
    meta = {}
    for line in text.splitlines():
        if ':' in line:
            k, v = line.split(':', 1)
            meta[k.strip()] = v.strip()
    return meta


class FeedSync:
    """Keeps a CveStore in step with the NVD yearly and "modified" feeds."""

    def __init__(self, store, work_dir, log=None):
        self.store = store
        self.work_dir = work_dir
        self.log = log or (lambda msg: None)

    def sync(self, since_year=FIRST_YEAR, force=False):
        """Bring the store up to date. Returns a summary dict."""
        now = time.time()
        years = [str(y) for y in range(max(since_year, FIRST_YEAR), datetime.now().year + 1)]
        have = self.store.sources()
        missing = [y for y in years if y not in have]
        summary = {'feeds': 0, 'new': 0, 'changed': 0, 'removed': 0}
        if not force and not missing and now - self.store.last_sync() < MIN_SYNC_INTERVAL:
            summary['skipped'] = 'synced less than %d hours ago' % (MIN_SYNC_INTERVAL // 3600)
            return summary
        oldest_check = min([have[y]['checked_at'] for y in years if y in have] or [0])
        # Inside the window of the "modified" feed that one small file carries
        # every change, so the yearly files need no second look.
        if force or missing or now - oldest_check > (MODIFIED_FEED_DAYS - 1) * 86400:
            for year in years:
                self._sync_feed(year, have.get(year), force, summary)
        self._sync_feed('modified', have.get('modified'), force, summary)
        return summary

    def _sync_feed(self, name, known, force, summary):
        meta = parse_meta(netutil.http_get_text(FEED_URL % name + '.meta', timeout=60))
        sha = (meta.get('sha256') or '').upper()
        if not sha:
            raise RuntimeError('feed %s: metadata has no checksum' % name)
        if known and known['sha256'] == sha and not force:
            self.store.set_source(name, sha, known['records'])
            self.store.commit()
            return
        os.makedirs(self.work_dir, exist_ok=True)
        path = os.path.join(self.work_dir, 'nvdcve-2.0-%s.json.gz' % name)
        size_mb = int(meta.get('gzSize') or 0) / 1048576.0
        self.log('  feed %s: downloading %.1f MB' % (name, size_mb))
        try:
            netutil.http_download(FEED_URL % name + '.json.gz', path, timeout=180)
            counts = self.import_file(path, sha)
        finally:
            try:
                os.remove(path)
            except OSError:
                pass
        self.store.set_source(name, sha, counts['records'])
        self.store.commit()
        summary['feeds'] += 1
        for k in ('new', 'changed', 'removed'):
            summary[k] += counts[k]
        self.log('  feed %s: %d records, %d new, %d changed, %d removed'
                 % (name, counts['records'], counts['new'], counts['changed'], counts['removed']))

    def import_file(self, path, expected_sha256=None):
        """Import one feed file in a single transaction.

        The published checksum is of the uncompressed JSON. A mismatch rolls
        the import back, so a truncated or altered download changes nothing.
        """
        digest = hashlib.sha256()
        counts = {'records': 0, 'new': 0, 'changed': 0, 'removed': 0, 'same': 0, 'skipped': 0}
        try:
            for item in iter_feed_items(_text_chunks(path, digest)):
                cve = trim_cve(item)
                if cve is None:
                    continue
                counts['records'] += 1
                counts[self.store.put(cve)] += 1
            if expected_sha256 and digest.hexdigest().upper() != expected_sha256.upper():
                raise RuntimeError('checksum mismatch for %s' % os.path.basename(path))
        except Exception:
            self.store.rollback()
            raise
        return counts


def load_demo_cves():
    """The small real-data sample that ships with the tool for --demo."""
    path = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'demo_cves.json')
    with open(path, 'r', encoding='utf-8') as f:
        return json.load(f)
