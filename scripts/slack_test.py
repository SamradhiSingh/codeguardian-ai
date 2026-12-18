"""Check the Slack connection: sends one test message to the channel of SLACK_WEBHOOK_URL.

  python scripts/slack_test.py

Prints OK or FAILED with a hint. The webhook URL itself is never printed.
"""
import asyncio
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

try:
    from dotenv import load_dotenv

    load_dotenv(Path(__file__).resolve().parents[1] / ".env")
except ImportError:
    pass

from common import notify  # noqa: E402
from common.config import get_settings  # noqa: E402
from common.log import get_logger  # noqa: E402

get_logger("slack_test")
url = get_settings().slack_webhook_url
if not url:
    sys.exit("FAILED: SLACK_WEBHOOK_URL is empty. Add it to .env (Slack app -> Incoming Webhooks -> copy the URL).")
if not url.startswith("https://hooks.slack.com/"):
    sys.exit("FAILED: SLACK_WEBHOOK_URL should start with https://hooks.slack.com/services/ - copy it again from Slack.")
print("Sending a test message to Slack (webhook: set)...")
ok = asyncio.run(notify.send("test", ":wave: CodeGuardian is connected",
                             "This is a test message. From now on CodeGuardian posts here when a scan fails, "
                             "a pull request is blocked, or critical problems are found.",
                             {"Sent by": "scripts/slack_test.py", "Events": get_settings().slack_notify}))
if ok:
    print("OK - check your Slack channel.")
else:
    sys.exit("FAILED - Slack did not accept the message. 404/403 = wrong or deleted webhook URL (create it again); "
             "no status = no internet connection. Details are in the logs (logs/*.jsonl, metric slack_notification).")
