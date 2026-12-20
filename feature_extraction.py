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
