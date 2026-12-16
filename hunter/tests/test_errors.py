import unittest

from hunter.errors import Domain, ErrorCode, from_tool_status
from telemetry.tools import Status


class ErrorMapTest(unittest.TestCase):
    def test_all_statuses_map(self):
        expected = {
            Status.INVALID: (ErrorCode.TOOL_INVALID_REQUEST, False),
            Status.DENIED: (ErrorCode.TOOL_DENIED, False),
            Status.BUDGET: (ErrorCode.TOOL_BUDGET_EXHAUSTED, False),
            Status.TIMEOUT: (ErrorCode.TOOL_TIMEOUT, True),
            Status.UNAVAILABLE: (ErrorCode.TOOL_UNAVAILABLE, True),
            Status.INTEGRITY: (ErrorCode.TOOL_INTEGRITY, False),
            Status.CLOSED: (ErrorCode.TOOL_CLOSED, False),
        }
        for status, (code, retryable) in expected.items():
            err = from_tool_status(status)
            self.assertEqual(err.domain, Domain.TOOL)
            self.assertEqual(err.code, code)
            self.assertIs(err.retryable, retryable)


if __name__ == "__main__":
    unittest.main()
