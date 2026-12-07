"""Minimal HTTP client (stdlib only)."""
import gzip
import json
import urllib.error
import urllib.parse
import urllib.request

UA = 'WinVulCheck/1.0'


class HttpError(Exception):
    """An HTTP error status. `message` carries the server's own explanation."""

    def __init__(self, code, message=''):
        Exception.__init__(self, 'HTTP %s%s' % (code, (': ' + message) if message else ''))
        self.code = code
        self.message = message


def _open(url, params, headers, timeout):
    if params:
        url = url + '?' + urllib.parse.urlencode(params)
    h = {'User-Agent': UA}
    if headers:
        h.update(headers)
    req = urllib.request.Request(url, headers=h)
    try:
        return urllib.request.urlopen(req, timeout=timeout)
    except urllib.error.HTTPError as e:
        # NVD explains a rejected request in a "message" response header.
        raise HttpError(e.code, e.headers.get('message') or e.reason or '')


def http_get_bytes(url, params=None, headers=None, timeout=60):
    h = {'Accept-Encoding': 'gzip'}
    if headers:
        h.update(headers)
    with _open(url, params, h, timeout) as r:
        body = r.read()
        if (r.headers.get('Content-Encoding') or '').lower() == 'gzip':
            body = gzip.decompress(body)
        return body


def http_get_json(url, params=None, headers=None, timeout=60):
    h = {'Accept': 'application/json'}
    if headers:
        h.update(headers)
    return json.loads(http_get_bytes(url, params, h, timeout).decode('utf-8'))


def http_get_text(url, params=None, headers=None, timeout=60):
    return http_get_bytes(url, params, headers, timeout).decode('utf-8', 'replace')


def http_download(url, dest, timeout=120, progress=None):
    """Stream a URL to a file. `progress(done_bytes, total_bytes)` is optional."""
    with _open(url, None, None, timeout) as r, open(dest, 'wb') as f:
        total = int(r.headers.get('Content-Length') or 0)
        done = 0
        while True:
            chunk = r.read(1 << 18)
            if not chunk:
                break
            f.write(chunk)
            done += len(chunk)
            if progress:
                progress(done, total)
    return dest
