"""One fixed score for paired hostname and page evidence."""


def combine(host_score, page_score):
    return 0.30 * host_score + 0.70 * page_score
