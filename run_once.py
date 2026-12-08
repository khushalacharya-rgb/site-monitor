"""One check run, for GitHub Actions. The workflow saves/restores state.json and history.csv
between runs. Also handles the once-a-day report (first run after 9:02 AM IST)."""
import datetime
import os
from pathlib import Path

BASE = Path(__file__).parent
os.chdir(BASE)

import check_sites  # noqa: E402

IST = datetime.timezone(datetime.timedelta(hours=5, minutes=30))
DAILY_AT = (9, 2)
DAILY_FILE = BASE / "daily_sent.txt"


def daily_due():
    t = datetime.datetime.now(IST)
    today = t.date().isoformat()
    sent = DAILY_FILE.read_text().strip() if DAILY_FILE.exists() else ""
    return (t.hour, t.minute) >= DAILY_AT and sent != today, today


if __name__ == "__main__":
    due, today = daily_due()
    os.environ["SUMMARY"] = "1" if due else "0"
    check_sites.main()
    if due:
        DAILY_FILE.write_text(today)