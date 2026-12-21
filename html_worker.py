"""One bounded, cookie-free HTTPS read. No scripts, subresources, proxies or credentials."""

import sys, socket, ssl, http.client, ipaddress, json, re
from pathlib import Path
from urllib.parse import urljoin, urlsplit, quote, unquote, parse_qsl

if __name__ == "__main__":
    sys.path.insert(0, str(Path(__file__).resolve().parent))
from html_features import page_features


class Skip(Exception):
    pass


def public_target(host, path, query):
    if (
        not re.fullmatch(r"[a-z0-9.-]{1,253}", host)
        or "." not in host
        or host.endswith(
            (
                ".local",
                ".internal",
                ".localhost",
                ".invalid",
                ".test",
                ".example",
                ".onion",
            )
        )
    ):
        raise Skip("non-public name")
    try:
        ipaddress.ip_address(host)
    except ValueError:
        pass
    else:
        raise Skip("IP literal")
    if (
        not path.startswith("/")
        or path.startswith("//")
        or len(path) > 1024
        or re.search(r"[\x00-\x20\\?#]", path)
    ):
        raise Skip("unsupported path")
    decoded = unquote(unquote(path))
    if re.search(
        r"(?i)(?:logout|signout|sign-out|unsubscribe|reset|activate|delete|remove|confirm|callback|oauth|redeem|token|magic[-_]?link|invite|verify|password|payment|checkout|@|;|[\\%]|[a-z0-9_-]{36,})",
        decoded,
    ):
        raise Skip("potentially private or action link")
    if any(
        not (
            k.lower().startswith("utm_")
            or k.lower() in ("trk", "fbclid", "gclid", "ref_src")
        )
        for k, v in parse_qsl(query, keep_blank_values=True)
    ):
        raise Skip("query parameters may contain private or page-specific data")
    return quote(path, safe="/%:@-._~!$&'()*+,=")


def public_ip(host):
    ips = [
        ipaddress.ip_address(row[4][0])
        for row in socket.getaddrinfo(host, 443, socket.AF_INET, socket.SOCK_STREAM)
    ]
    if not ips or any(
        not a.is_global
        or a.is_multicast
        or a.is_reserved
        or a in ipaddress.ip_network("168.63.129.16/32")
        for a in ips
    ):
        raise Skip("destination not eligible")
    return str(ips[0])


class PinnedHTTPS(http.client.HTTPSConnection):
    def connect(self):
        ip = public_ip(self.host)
        raw = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            raw.settimeout(4)
            raw.connect((ip, 443))
            self.sock = self._context.wrap_socket(raw, server_hostname=self.host)
        except Exception:
            raw.close()
            raise


def read_page(host, path, query):
    for hop in range(3):
        target = public_target(host, path, query)
        c = PinnedHTTPS(host, 443, timeout=4, context=ssl.create_default_context())
        try:
            c.request(
                "GET",
                target,
                headers={
                    "User-Agent": "PhishGuardAI/2.4 (public HTML review)",
                    "Accept": "text/html",
                    "Accept-Encoding": "identity",
                    "Connection": "close",
                },
            )
            r = c.getresponse()
            if r.status in (301, 302, 303, 307, 308):
                loc = r.getheader("Location")
                if not loc or "\\" in loc:
                    raise Skip("unsupported redirect")
                u = urlsplit(urljoin("https://" + host + target, loc))
                if (
                    u.scheme != "https"
                    or u.hostname != host
                    or u.username is not None
                    or u.port not in (None, 443)
                ):
                    raise Skip("redirect changed destination")
                path, query = u.path or "/", u.query
                continue
            if r.status != 200:
                raise Skip("site did not return a public page")
            if (
                r.headers.get_content_type() != "text/html"
                or r.getheader("Content-Encoding", "identity").lower() != "identity"
            ):
                raise Skip("unsupported response type")
            if r.length is not None and r.length > 500000:
                raise Skip("page exceeds 500 KB")
            raw = r.read(500001)
            if len(raw) > 500000:
                raise Skip("page exceeds 500 KB")
            if re.search(
                rb"(?i)captcha-delivery|cf-chl-|<title[^>]*>\s*(?:just a moment|access denied|verify you are human|security check|attention required)",
                raw,
            ):
                raise Skip("access challenge")
            features = page_features(raw)
            if len(raw) < 500 or sum(features[7:10]) == 0 and features[6] == 0:
                raise Skip("too little static content")
            return dict(features=features, redirects=hop)
        finally:
            c.close()
    raise Skip("redirect limit")


if __name__ == "__main__":
    try:
        if sys.platform.startswith("linux"):
            import resource

            resource.setrlimit(resource.RLIMIT_AS, (160 * 1024**2, 160 * 1024**2))
            resource.setrlimit(resource.RLIMIT_CPU, (3, 3))
        result = read_page(*json.load(sys.stdin))
    except Skip as e:
        result = {"reason": str(e)}
    except ssl.SSLError:
        result = {"reason": "TLS verification failed"}
    except Exception:
        result = {"reason": "page inaccessible or incomplete"}
    print(json.dumps(result))
