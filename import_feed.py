"""Import an authorized OpenPhish text or verified PhishTank CSV snapshot locally."""

import csv, hashlib, json, sys
from pathlib import Path
from datetime import datetime, timezone

path = Path(sys.argv[1])
with path.open(encoding="utf-8-sig") as f:
    urls = (
        (
            row["url"]
            for row in csv.DictReader(f)
            if row.get("verified") == "yes" and row.get("online") == "yes"
        )
        if path.suffix.lower() == ".csv"
        else f
    )
    hashes = sorted(
        {
            hashlib.sha256(x.strip().encode()).hexdigest()
            for x in urls
            if x.strip().startswith(("https://", "http://"))
        }
    )
if not hashes:
    raise ValueError("No qualifying URLs")
Path("models/feed.json").write_text(
    json.dumps(dict(date=datetime.now(timezone.utc).date().isoformat(), hashes=hashes))
)
