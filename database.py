"""Session-only records. Never persist pasted links or cross session boundaries."""


def record(history, result):
    history.insert(0, dict(domain=result["domain"], verdict=result["label"]))
    del history[25:]
