"""RMS Restricted companies on the client desk. Functions pulled out with ast, no AWS.
Run: python3 tests/test_restricted.py"""
import ast
import html
import io
import json
import os
import re
import time
import unittest

SRC = os.path.join(os.path.dirname(__file__), "..", "lambda_function.py")
NEEDED = {"RESTRICTED_FIELD", "RESTRICTED_OPTION", "RESTRICTED_KEY", "RESTRICTED_TEXT", "_restricted_cache",
          "is_restricted", "render_demand_board", "render_auction", "render_watchlist_builder", "tracked_companies"}
nodes = []
for n in ast.parse(open(SRC).read()).body:
    names = ({n.name} if isinstance(n, ast.FunctionDef) else
             {t.id for t in getattr(n, "targets", []) if isinstance(t, ast.Name)})
    if names & NEEDED:
        nodes.append(n)
CODE = compile(ast.Module(body=nodes, type_ignores=[]), SRC, "exec")


def load(rows=({"id": 5, "name": "BadCo"},), **extra):
    class S3:
        def get_object(self, Bucket, Key):
            if rows is None:
                raise OSError("down")
            return {"Body": io.BytesIO(json.dumps({"companies": list(rows)}).encode())}
    ns = {"json": json, "time": time, "html": html, "re": re, "COMPANIES_BUCKET": "b", "print": lambda *a: None,
          "boto3": type("B", (), {"client": staticmethod(lambda *_a, **_k: S3())}),
          "html_response": lambda body, **k: body}
    ns.update(extra)
    exec(CODE, ns)
    return ns


class Restricted(unittest.TestCase):
    def test_rule(self):
        f = load()["is_restricted"]
        self.assertTrue(f(" badco "))
        self.assertFalse(f("Acme") or f("") or f(None))
        ns = load(rows=None)
        self.assertFalse(ns["is_restricted"]("BadCo"))       # unreadable never breaks a page
        ns["_restricted_cache"]["flagged"] = frozenset({"badco"})
        self.assertTrue(ns["is_restricted"]("BadCo"))

    def test_demand_board(self):
        rows = [{"company": c, "buyers": 3, "sellers": 1} for c in ("BadCo", "Acme")]
        page = load(_fetch_demand_data=lambda: {"rows": rows})["render_demand_board"]("1", False)
        self.assertIn("Acme", page)
        self.assertNotIn("BadCo", page)

    def test_auction_page_stops_before_bids(self):
        ns = load(_load_auctions=lambda: {"a1": {"company": "BadCo", "floor": 99}})   # bids loader absent
        page = ns["render_auction"]("a1", "1", False)
        self.assertIn(ns["RESTRICTED_TEXT"], page)
        self.assertNotIn("99", page)

    def test_builder_keeps_existing_interest(self):
        opts = {"id_to_name": {1: "BadCo", 2: "Acme"}}
        ns = load(get_jwt=lambda: "j", load_security_maps=lambda j: {"buy": opts, "sell": opts},
                  call_pipeline_api=lambda *a, **k: {"status": 200, "data": {"custom_fields": {"B": [1]}}},
                  cf_id_list=lambda v: v or [], BUY_INTEREST_FIELD="B", SELL_INTEREST_FIELD="S",
                  BROADCAST_FIELD="N", BROADCAST_YES=1, company_catalysts=lambda: {},
                  _company_id_by_name=lambda: {}, WL_STRUCTURES=["Fund"], WL_FEES=["None"], WL_SCRIPT="")
        page = ns["render_watchlist_builder"]("1")
        buy = re.search(r'<input type="checkbox" name="keep_buy" value="1"([^>]*)>', page).group(1)
        sell = re.search(r'<input type="checkbox" name="keep_sell" value="1"([^>]*)>', page).group(1)
        self.assertEqual((buy, sell), (" checked", " disabled"))
        self.assertIn("BadCo (restricted)", page)


if __name__ == "__main__":
    unittest.main()
