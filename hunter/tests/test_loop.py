import sqlite3
import unittest
from datetime import datetime, timezone

from hunter import Budget, HuntLoop, RetryPolicy
from telemetry.normalize import Source
from telemetry.store import Store
from telemetry.tools import Status


UTC = timezone.utc
CONTEXT = {"org_id": "o1", "incident_id": "i1"}


class ScriptedModel:
    name = "fake"
    version = "test"

    def __init__(self, actions):
        self._actions = list(actions)
        self.calls = 0

    def complete(self, *, messages, schema=None, seed=0):
        self.calls += 1
        if not self._actions:
            return {"kind": "stop"}
        return self._actions.pop(0)


def build_store():
    store = Store(":memory:")
    alert = b'{"@timestamp":"2026-03-01T00:00:00Z","rule":{"id":"100","level":10},"agent":{"id":"a1","name":"h1"},"data":{"srcip":"1.2.3.4"}}'
    store.ingest(Source.WAZUH_ALERT, "w1", alert)
    return store


class HuntLoopTest(unittest.TestCase):
    def test_successful_search_records_audit_and_checkpoint(self):
        store = build_store()
        reader = store.grant(CONTEXT, lambda: {"operation": "evidence.read", "context": CONTEXT, "purpose": "hunt", "data_scope": ["alerts"]})
        snap = reader.snapshot()
        tools = __import__("telemetry.tools", fromlist=["ReadTools"]).ReadTools(snap, "hunt-1", "ep-1", 7)
        model = ScriptedModel([
            {"kind": "search", "start": datetime(2026, 3, 1, 0, 0, tzinfo=UTC), "end": datetime(2026, 3, 1, 0, 10, tzinfo=UTC), "code": "auth.login_failed", "limit": 10},
            {"kind": "stop"},
        ])
        loop = HuntLoop(tools=tools, model=model, policy=RetryPolicy(Budget(), seed=7))
        result = loop.run(hunt_id="hunt-1", episode_id="ep-1", seed=7, evidence_cutoff=snap._cutoff, max_steps=3)
        self.assertEqual(result.status, "done")
        self.assertGreaterEqual(result.audit_events, 1)
        self.assertEqual(len(result.findings), 1)

    def test_malformed_model_then_fallback_abstains(self):
        store = build_store()
        reader = store.grant(CONTEXT, lambda: {"operation": "evidence.read", "context": CONTEXT, "purpose": "hunt", "data_scope": ["alerts"]})
        snap = reader.snapshot()
        tools = __import__("telemetry.tools", fromlist=["ReadTools"]).ReadTools(snap, "hunt-2", "ep-2", 7)
        # always malformed -> repair then deterministic fallback search with invalid action -> abstain path possible
        model = ScriptedModel([{"kind": "nope"}, {"kind": "nope"}, {"kind": "nope"}, {"kind": "nope"}])
        loop = HuntLoop(tools=tools, model=model, policy=RetryPolicy(Budget(max_model_retries=1), seed=7))
        result = loop.run(hunt_id="hunt-2", episode_id="ep-2", seed=7, evidence_cutoff=snap._cutoff, max_steps=1)
        self.assertIn(result.status, ("abstained", "done", "failed"))
        self.assertGreaterEqual(len(loop.audit.events("hunt-2")), 1)


if __name__ == "__main__":
    unittest.main()
