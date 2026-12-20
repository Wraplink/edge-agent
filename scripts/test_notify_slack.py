"""Exercise pull request notifications without sending any network traffic."""
import json
import os
import unittest
from unittest.mock import mock_open, patch

import notify_slack


class PullRequestNotifications(unittest.TestCase):
    def test_lifecycle(self):
        for action, merged, expected in (
            ("opened", False, "opened"),
            ("reopened", False, "reopened"),
            ("ready_for_review", False, "ready_for_review"),
            ("closed", False, "closed"),
            ("closed", True, "merged"),
            ("synchronize", False, None),
        ):
            event = {"action": action, "pull_request": {
                "number": 7, "title": "example", "merged": merged,
            }}
            env = {"GITHUB_EVENT_NAME": "pull_request", "GITHUB_EVENT_PATH": "event",
                   "GITHUB_REPOSITORY": "example/repo",
                   "SLACK_WEBHOOK_URL": "https://example.invalid/"}
            with self.subTest(action=action, merged=merged), patch.dict(os.environ, env), \
                    patch("builtins.open", mock_open(read_data=json.dumps(event))), \
                    patch("urllib.request.urlopen") as send:
                send.return_value.__enter__.return_value.status = 200
                self.assertEqual(notify_slack.main(), 0)
                if expected is None:
                    send.assert_not_called()
                else:
                    send.assert_called_once()
                    message = json.loads(send.call_args.args[0].data)["text"]
                    self.assertIn(f"PR {expected} · example/repo: #7 example", message)


if __name__ == "__main__":
    unittest.main()
