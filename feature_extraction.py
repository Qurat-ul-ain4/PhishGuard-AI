import re, tldextract
from functools import lru_cache

psl = tldextract.TLDExtract(
    suffix_list_urls=(), include_psl_private_domains=True, cache_dir=None
)


@lru_cache(4096)
def root(h):
    return psl(h).top_domain_under_public_suffix or h


def features(h):
    r = root(h)
    return [
        len(r),
        r.count("-"),
        sum(c.isdigit() for c in r),
        len(set(r)),
        h.count(".") - r.count("."),
        int("xn--" in h),
        int(bool(re.search(r"login|secure|verify|password|wallet", h))),
        len(h),
    ]


from collections import Counter
from math import log2


def lexical(h):
    label = root(h).split(".")[0]
    suffix = h.rsplit(".", 1)[-1]
    n = max(len(label), 1)
    counts = Counter(label)
    runs = re.findall(r"[a-z]+|[0-9]+", label)
    return features(h) + [
        n,
        len(suffix),
        len(h.split(".")[0]),
        len(counts) / n,
        -sum((f / n) * log2(f / n) for f in counts.values()),
        max(counts.values(), default=0) / n,
        len(runs),
        max(map(len, runs), default=0),
        sum(ch in "aeiou" for ch in label) / n,
        max(map(len, re.findall("[bcdfghjklmnpqrstvwxyz]+", label)), default=0),
        max(map(len, re.findall("[0-9]+", label)), default=0),
        int(label[:1].isdigit()),
        int(label[-1:].isdigit()),
        int(bool(re.fullmatch("[0-9a-f]{8,}", label))),
        int(psl(h).is_private),
        int(len(suffix) == 2),
        *[
            int(suffix == t)
            for t in [
                "com",
                "net",
                "org",
                "edu",
                "gov",
                "info",
                "xyz",
                "top",
                "online",
                "site",
                "live",
                "app",
                "shop",
                "io",
                "ru",
                "cn",
                "uk",
                "de",
                "br",
                "in",
            ]
        ],
    ]


def bounded_host(h):
    # Boundary tokens preserve prefixes and suffixes without using paths.
    return "^" + h + "$"
