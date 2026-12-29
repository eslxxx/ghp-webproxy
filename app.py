#!/usr/bin/env python3
"""A small self-written web proxy.

- URL bar: /  ->  /go?url=...  ->  /p/<target-url>
- Target URLs are kept in the path, so relative links and ES module imports
  resolve to the proxy automatically.
- Cookies are kept server-side per browser session (requests.Session), so
  login forms and CSRF tokens work without exposing target cookies to JS.
- HTML/CSS links are rewritten; a small shim rewrites fetch/XHR/form/click
  URLs at runtime.
"""

import ipaddress
import json
import os
import re
import secrets
import socket
import threading
import time
import urllib.parse

import requests
from bs4 import BeautifulSoup
from flask import (
    Flask, Response, abort, jsonify, redirect, render_template, request,
    session, stream_with_context,
)
from werkzeug.exceptions import HTTPException
from werkzeug.middleware.proxy_fix import ProxyFix

SECRET_KEY = os.environ.get("SECRET_KEY") or secrets.token_hex(32)
COOKIE_SECURE = os.environ.get("COOKIE_SECURE", "1") != "0"
ALLOW_PRIVATE_TARGETS = os.environ.get("ALLOW_PRIVATE_TARGETS", "0") == "1"
HOST = os.environ.get("HOST", "127.0.0.1")
PORT = int(os.environ.get("PORT", "8090"))
DEFAULT_UA = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36"
)
MAX_REWRITE = 8 * 1024 * 1024

app = Flask(__name__)
app.secret_key = SECRET_KEY
app.config.update(
    SESSION_COOKIE_NAME="wp_sid",
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    SESSION_COOKIE_SECURE=COOKIE_SECURE,
    PERMANENT_SESSION_LIFETIME=60 * 60 * 24 * 7,
)
app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1, x_host=1)

_sessions = {}
_sessions_lock = threading.Lock()


def _cleanup_sessions():
    now = time.time()
    with _sessions_lock:
        for sid in list(_sessions.keys()):
            if now - _sessions[sid]["ts"] > 24 * 3600:
                _sessions.pop(sid, None)
        if len(_sessions) > 500:
            oldest = sorted(_sessions.items(), key=lambda kv: kv[1]["ts"])[: len(_sessions) - 500]
            for sid, _ in oldest:
                _sessions.pop(sid, None)


def http_session():
    sid = session.get("sid")
    if not sid:
        sid = secrets.token_urlsafe(24)
        session["sid"] = sid
        session.permanent = True
    with _sessions_lock:
        item = _sessions.get(sid)
        if item is None:
            item = {"s": requests.Session(), "ts": time.time()}
            _sessions[sid] = item
        item["ts"] = time.time()
        return item["s"]


def host_is_public(host):
    host = (host or "").strip().lower()
    if not host or host == "localhost" or host.endswith(".localhost") or host.endswith(".local"):
        return False
    if ALLOW_PRIVATE_TARGETS:
        try:
            literal = ipaddress.ip_address(host.strip("[]"))
            if literal.is_private or literal.is_loopback or literal.is_link_local:
                return False
        except ValueError:
            pass
        return True
    try:
        infos = socket.getaddrinfo(host, None)
    except OSError:
        return False
    if not infos:
        return False
    for info in infos:
        try:
            ip = ipaddress.ip_address(info[4][0])
        except ValueError:
            return False
        if not ip.is_global or ip.is_multicast:
            return False
    return True


def collapse_proxy_prefix(target):
    for _ in range(3):
        m = re.match(r"^(https?://[^/]+)/p/(https?://.+)$", target)
        if not m:
            break
        target = m.group(2)
    return target


def normalize_target(raw):
    raw = (raw or "").strip()
    if not raw:
        return None
    if not re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", raw):
        raw = "https://" + raw
    raw = collapse_proxy_prefix(raw)
    try:
        u = urllib.parse.urlsplit(raw)
    except ValueError:
        return None
    if u.scheme not in ("http", "https") or not u.hostname:
        return None
    # drop fragment; keep path/query as-is
    return urllib.parse.urlunsplit((u.scheme, u.netloc, u.path or "/", u.query, ""))


def proxy_url(target):
    u = urllib.parse.urlsplit(target)
    fragment = u.fragment
    base = urllib.parse.urlunsplit((u.scheme, u.netloc, u.path or "/", "", ""))
    out = "/p/" + urllib.parse.quote(base, safe=":/@!$&'()*+,;~-._%[]")
    if u.query:
        out += "?" + urllib.parse.quote(u.query, safe="=&%+/?:@!$'()*,;~-._")
    if fragment:
        out += "#" + fragment
    return out


def raw_uri():
    uri = request.environ.get("RAW_URI") or request.environ.get("REQUEST_URI")
    if not uri:
        uri = request.full_path
        if uri.endswith("?") and not request.query_string:
            uri = uri[:-1]
    return uri


def target_from_request():
    uri = raw_uri()
    path = uri.split("?", 1)[0]
    if not path.startswith("/p/"):
        return None
    target = path[3:]
    if "?" in uri:
        target += "?" + uri.split("?", 1)[1]
    if not (target.startswith("http://") or target.startswith("https://")):
        cand = urllib.parse.unquote(target)
        if cand.startswith(("http://", "https://")):
            target = cand
    return target


HOP_HEADERS = {
    "connection", "keep-alive", "proxy-authenticate", "proxy-authorization",
    "te", "trailer", "transfer-encoding", "upgrade", "content-length", "host",
    "cookie", "origin", "referer", "accept-encoding",
    "cf-connecting-ip", "cf-ray", "cf-visitor", "cf-ipcountry", "cdn-loop",
    "x-forwarded-for", "x-forwarded-proto", "x-forwarded-host",
}


def upstream_headers(target, method):
    headers = {}
    for k, v in request.headers.items():
        lk = k.lower()
        if lk in HOP_HEADERS:
            continue
        if lk.startswith("sec-") or lk.startswith("cf-") or lk.startswith("x-forwarded-"):
            continue
        headers[k] = v
    headers["User-Agent"] = request.headers.get("User-Agent") or DEFAULT_UA
    headers["Accept-Encoding"] = "identity"
    headers["Referer"] = target
    if method not in ("GET", "HEAD", "OPTIONS"):
        u = urllib.parse.urlsplit(target)
        headers["Origin"] = f"{u.scheme}://{u.netloc}"
    return headers


def fetch(sess, method, target, data, max_redirects=8):
    url = target
    for _ in range(max_redirects + 1):
        u = urllib.parse.urlsplit(url)
        if u.scheme not in ("http", "https") or not host_is_public(u.hostname):
            abort(403, "不允许访问内网或本机地址")
        headers = upstream_headers(url, method)
        try:
            resp = sess.request(
                method, url, headers=headers, data=data, stream=True,
                allow_redirects=False, timeout=(10, 300),
            )
        except requests.RequestException:
            abort(502, "请求目标网站失败")
        if resp.status_code in (301, 302, 303, 307, 308) and resp.headers.get("Location"):
            loc = urllib.parse.urljoin(url, resp.headers["Location"]).split("#", 1)[0]
            resp.close()
            if resp.status_code == 303 or (resp.status_code in (301, 302) and method == "POST"):
                method = "GET"
                data = None
            url = loc
            continue
        return resp, url
    abort(508, "重定向次数过多")


def proxify_value(base, value):
    v = (value or "").strip()
    if not v or v.startswith(("#", "javascript:", "mailto:", "tel:", "data:", "blob:", "about:")):
        return value
    if not v.startswith(("http://", "https://", "//", "/")):
        return value
    try:
        absolute = urllib.parse.urljoin(base, v)
    except ValueError:
        return value
    if urllib.parse.urlsplit(absolute).scheme in ("http", "https"):
        return proxy_url(absolute)
    return value


CSS_URL_RE = re.compile(r"url\(\s*(['\"]?)(.*?)\1\s*\)", re.I | re.S)
CSS_IMPORT_RE = re.compile(r"@import\s+(['\"])(.*?)\1", re.I)


def rewrite_css(text, base):
    def repl_url(m):
        new = proxify_value(base, m.group(2))
        return f"url({m.group(1)}{new}{m.group(1)})"

    text = CSS_URL_RE.sub(repl_url, text)

    def repl_import(m):
        new = proxify_value(base, m.group(2))
        return f"@import {m.group(1)}{new}{m.group(1)}"

    return CSS_IMPORT_RE.sub(repl_import, text)


def rewrite_srcset(base, value):
    parts = []
    for candidate in value.split(","):
        s = candidate.strip()
        if not s:
            continue
        bits = s.split(None, 1)
        url = proxify_value(base, bits[0])
        parts.append(url + ((" " + bits[1]) if len(bits) > 1 else ""))
    return ", ".join(parts)


def rewrite_meta_refresh(content, base):
    m = re.search(r"(url\s*=\s*)(['\"]?)([^;'\"]+)\2", content, re.I)
    if not m:
        return content
    new = proxify_value(base, m.group(3).strip())
    return content[: m.start(3)] + new + content[m.end(3):]


URL_ATTRS = (
    "href", "src", "action", "poster", "data", "codebase", "cite", "longdesc",
    "profile", "manifest", "formaction", "background", "xlink:href",
)

SHIM_JS = r"""
(function () {
  var TARGET = __TARGET__;
  var ORIGIN = location.origin;
  var PREFIX = ORIGIN + '/p/';
  function proxify(u) {
    try {
      if (u === undefined || u === null) return u;
      u = String(u);
      if (!u || u.charAt(0) === '#' || /^(data|blob|javascript|mailto|tel|about):/i.test(u)) return u;
      if (u.indexOf(PREFIX) === 0) return u;
      if (u.indexOf('/p/') === 0) return u;
      var abs = new URL(u, TARGET).href;
      if (abs.indexOf(PREFIX) === 0) return abs;
      if (abs.indexOf('http://') !== 0 && abs.indexOf('https://') !== 0) return u;
      var hash = '';
      var hi = abs.indexOf('#');
      if (hi !== -1) { hash = abs.slice(hi); abs = abs.slice(0, hi); }
      return PREFIX + abs + hash;
    } catch (e) { return u; }
  }
  var _fetch = window.fetch;
  if (_fetch) {
    window.fetch = function (input, init) {
      try {
        if (typeof input === 'string' || input instanceof URL) {
          input = proxify(String(input));
        } else if (input && input.url) {
          input = new Request(proxify(input.url), input);
        }
      } catch (e) {}
      return _fetch.call(this, input, init);
    };
  }
  var _open = XMLHttpRequest.prototype.open;
  XMLHttpRequest.prototype.open = function (method, url) {
    try { arguments[1] = proxify(url); } catch (e) {}
    return _open.apply(this, arguments);
  };
  if (navigator.sendBeacon) {
    var _beacon = navigator.sendBeacon;
    navigator.sendBeacon = function (url, data) {
      try { url = proxify(url); } catch (e) {}
      return _beacon.call(this, url, data);
    };
  }
  if (window.open) {
    var _openWin = window.open;
    window.open = function (url) {
      try { if (url) url = proxify(url); } catch (e) {}
      return _openWin.apply(this, arguments);
    };
  }
  if (window.EventSource) {
    var _EventSource = window.EventSource;
    window.EventSource = function (url, conf) {
      try { url = proxify(url); } catch (e) {}
      return new _EventSource(url, conf);
    };
  }
  document.addEventListener('click', function (e) {
    var a = e.target && e.target.closest ? e.target.closest('a[href]') : null;
    if (!a) return;
    var href = a.getAttribute('href');
    if (!href || href.charAt(0) === '#' || /^(javascript|data|mailto|tel):/i.test(href)) return;
    if (href.indexOf('/p/') === 0) return;
    try {
      var abs = new URL(href, TARGET).href;
      if (abs.indexOf(PREFIX) === 0) return;
      if (abs.indexOf('http://') === 0 || abs.indexOf('https://') === 0) {
        e.preventDefault();
        location.href = proxify(abs);
      }
    } catch (err) {}
  }, true);
  document.addEventListener('submit', function (e) {
    var f = e.target;
    if (!f || !f.tagName || f.tagName !== 'FORM') return;
    var act = f.getAttribute('action');
    if (!act) return;
    if (act.indexOf('/p/') === 0) return;
    try {
      var abs = new URL(act, TARGET).href;
      if (abs.indexOf(PREFIX) === 0) return;
      if (abs.indexOf('http://') === 0 || abs.indexOf('https://') === 0) {
        f.setAttribute('action', PREFIX + abs);
      }
    } catch (err) {}
  }, true);
})();
"""


def decode_content(resp, content):
    enc = resp.encoding
    if not enc:
        m = re.search(r"charset=([\w-]+)", resp.headers.get("Content-Type", ""), re.I)
        enc = m.group(1) if m else resp.apparent_encoding or "utf-8"
    try:
        return content.decode(enc, errors="replace")
    except (LookupError, UnicodeDecodeError):
        return content.decode("utf-8", errors="replace")


def rewrite_html(text, base):
    soup = BeautifulSoup(text, "html.parser")

    for base_tag in soup.find_all("base"):
        if base_tag.has_attr("href"):
            base_tag["href"] = proxify_value(base, base_tag["href"])

    for meta in soup.find_all("meta"):
        if meta.get("charset"):
            meta["charset"] = "utf-8"
        he = (meta.get("http-equiv") or "").lower()
        if he == "content-type":
            meta["content"] = "text/html; charset=utf-8"
        elif he == "content-security-policy":
            meta.decompose()
            continue
        elif he == "refresh" and meta.get("content"):
            meta["content"] = rewrite_meta_refresh(meta["content"], base)

    for tag in soup.find_all(True):
        for attr in URL_ATTRS:
            if tag.has_attr(attr):
                tag[attr] = proxify_value(base, tag[attr])
        if tag.has_attr("srcset"):
            tag["srcset"] = rewrite_srcset(base, tag["srcset"])
        if tag.has_attr("style"):
            tag["style"] = rewrite_css(tag["style"], base)
        for attr in ("integrity", "crossorigin"):
            if tag.has_attr(attr):
                del tag[attr]
        if tag.name == "style" and tag.string:
            tag.string.replace_with(rewrite_css(str(tag.string), base))

    head = soup.find("head")
    if head is None:
        head = soup.new_tag("head")
        if soup.html is not None:
            soup.html.insert(0, head)
        else:
            soup.insert(0, head)

    if not head.find("meta", attrs={"charset": True}):
        meta = soup.new_tag("meta")
        meta["charset"] = "utf-8"
        head.insert(0, meta)

    script = soup.new_tag("script")
    script.string = SHIM_JS.replace("__TARGET__", json.dumps(base))
    head.insert(0, script)
    return str(soup)


def response_headers(resp, content_type=None, content_length=None):
    out = {}
    for k in (
        "Content-Type", "Content-Disposition", "Last-Modified", "ETag",
        "Cache-Control", "Expires", "Accept-Ranges", "Content-Range",
        "Content-Language",
    ):
        if k in resp.headers:
            out[k] = resp.headers[k]
    if "Content-Encoding" in resp.headers:
        out.pop("Content-Length", None)
    elif "Content-Length" in resp.headers:
        out["Content-Length"] = resp.headers["Content-Length"]
    if content_type is not None:
        out["Content-Type"] = content_type
    if content_length is not None:
        out["Content-Length"] = str(content_length)
    return out


def stream_response(resp, headers):
    def generate():
        try:
            for chunk in resp.iter_content(64 * 1024):
                if chunk:
                    yield chunk
        finally:
            resp.close()

    return Response(stream_with_context(generate()), status=resp.status_code, headers=headers)


@app.context_processor
def inject_globals():
    return {}


@app.route("/")
def index():
    return render_template("home.html")


@app.route("/go")
def go():
    target = normalize_target(request.args.get("url", ""))
    if not target:
        abort(400, "请输入有效的 http/https 网址")
    if not host_is_public(urllib.parse.urlsplit(target).hostname):
        abort(403, "不允许访问内网或本机地址")
    return redirect(proxy_url(target))


@app.route("/healthz")
def healthz():
    return {"ok": True}


@app.route("/__debug/dns")
def debug_dns():
    host = request.args.get("host", "github.com")
    try:
        infos = socket.getaddrinfo(host, None)
        out = [
            {"family": str(i[0]), "type": str(i[1]), "sockaddr": str(i[4])}
            for i in infos
        ]
    except Exception as e:
        out = {"error": repr(e)}
    return jsonify({
        "host": host,
        "infos": out,
        "allow_private_targets": ALLOW_PRIVATE_TARGETS,
        "proxy_env_keys": sorted(k for k in os.environ if "proxy" in k.lower()),
    })


@app.route("/__debug/check")
def debug_check():
    results = {}
    for url in ("https://github.com/", "https://example.com/"):
        try:
            r = requests.get(url, timeout=15)
            results[url] = {"status": r.status_code, "length": len(r.content)}
        except Exception as e:
            results[url] = {"error": repr(e)}
    return jsonify(results)


@app.route("/p/<path:ignored>", methods=["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"])
def proxy(ignored):
    target = target_from_request()
    norm = normalize_target(target)
    if not norm:
        abort(400, "无效的代理地址")
    u = urllib.parse.urlsplit(norm)
    if not host_is_public(u.hostname):
        abort(403, "不允许访问内网或本机地址")

    sess = http_session()
    method = request.method
    data = request.get_data(cache=False) if method in ("POST", "PUT", "PATCH", "DELETE") else None
    resp, final_url = fetch(sess, method, norm, data)

    ct = (resp.headers.get("Content-Type") or "").lower()
    if method == "HEAD" or resp.status_code in (204, 304) or resp.status_code == 206 or "text/event-stream" in ct:
        headers = response_headers(resp)
        if method == "HEAD":
            resp.close()
            return Response(b"", status=resp.status_code, headers=headers)
        return stream_response(resp, headers)

    if (ct.startswith("text/html") or ct.startswith("application/xhtml+xml")) and resp.status_code != 206:
        content = resp.content
        if len(content) <= MAX_REWRITE:
            text = decode_content(resp, content)
            body = rewrite_html(text, final_url).encode("utf-8")
            headers = response_headers(resp, "text/html; charset=utf-8", len(body))
            status = resp.status_code
            resp.close()
            return Response(body, status=status, headers=headers)
        return stream_response(resp, response_headers(resp))

    if ct.startswith("text/css") and resp.status_code != 206:
        content = resp.content
        if len(content) <= MAX_REWRITE:
            text = decode_content(resp, content)
            body = rewrite_css(text, final_url).encode("utf-8")
            headers = response_headers(resp, "text/css; charset=utf-8", len(body))
            status = resp.status_code
            resp.close()
            return Response(body, status=status, headers=headers)
        return stream_response(resp, response_headers(resp))

    return stream_response(resp, response_headers(resp))


@app.route("/<path:rest>")
def direct(rest):
    uri = raw_uri()
    path = uri.split("?", 1)[0]
    if path.startswith("/http://") or path.startswith("/https://"):
        target = path[1:]
        if "?" in uri:
            target += "?" + uri.split("?", 1)[1]
        return redirect(proxy_url(target))
    abort(404)


@app.errorhandler(Exception)
def handle_error(e):
    if isinstance(e, HTTPException):
        return render_template("error.html", code=e.code, message=e.description), e.code
    app.logger.exception("Unhandled error")
    return render_template("error.html", code=500, message="服务器内部错误"), 500


if __name__ == "__main__":
    app.run(host=HOST, port=PORT, threaded=True)
