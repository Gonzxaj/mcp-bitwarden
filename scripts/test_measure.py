"""Regresión de la paginación sin servidor ni datos reales."""
import io
import json
import unittest
from unittest.mock import Mock, patch

from measure import list_domains


def page(ids, cursor=None):
    result = {"items": [{"id": i} for i in ids], "next_cursor": cursor}
    response = io.BytesIO(json.dumps({"result": {"structuredContent": result}}).encode())
    response.status = 200
    return response


class Pagination(unittest.TestCase):
    def setUp(self):
        transport = patch("measure.http.client.HTTPConnection")
        self.conn = transport.start().return_value
        self.addCleanup(transport.stop)
        self.memory = Mock()
        self.memory.read_text.side_effect = ["2097152", "1048576"]

    def run_listing(self, *pages):
        self.conn.getresponse.side_effect = pages
        return list_domains(8787, "CANARY-MCPTOKEN-test", 2, self.memory)

    def test_cursor_and_memory(self):
        _, peak = self.run_listing(page(["a"], "next"), page(["b"]))
        self.assertEqual(peak, 2)
        first, second = self.conn.request.call_args_list
        self.assertEqual(json.loads(first.args[2])["params"]["arguments"], {"limit": 200})
        self.assertEqual(json.loads(second.args[2])["params"]["arguments"]["cursor"], "next")
        self.conn.close.assert_called_once()

    def test_duplicate(self):
        with self.assertRaisesRegex(RuntimeError, "duplicate"):
            self.run_listing(page(["a"], "next"), page(["a"]))

    def test_incomplete(self):
        with self.assertRaisesRegex(RuntimeError, "incomplete"):
            self.run_listing(page(["a"]))

    def test_empty_page_with_cursor(self):
        with self.assertRaisesRegex(RuntimeError, "pagination"):
            self.run_listing(page([], "next"))


if __name__ == "__main__":
    unittest.main()
