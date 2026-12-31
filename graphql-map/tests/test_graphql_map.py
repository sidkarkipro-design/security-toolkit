import contextlib
import copy
import http.server
import io
import json
import os
import sys
import tempfile
import threading
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, ".."))
import graphql_map as gm  # noqa: E402

EXAMPLE = os.path.join(HERE, "..", "examples", "shop.json")
with open(EXAMPLE, encoding="utf-8") as handle:
    TEXT = handle.read()


def run(*argv):
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        code = gm.main(list(argv))
    return code, out.getvalue(), err.getvalue()


class LoadTests(unittest.TestCase):
    def test_accepts_both_wrappers(self):
        self.assertEqual(gm.load(json.dumps(json.loads(TEXT)["data"])).roots, gm.load(TEXT).roots)

    def test_bad_input(self):
        for text in ("type Query { a: Int }", "[]", "{}", '{"data": null}', '{"__schema": {}}',
                     '{"__schema": {"types": [], "queryType": {"name": "Query"}}}'):
            with self.subTest(text), self.assertRaises(gm.SchemaError):
                gm.load(text)

    def test_server_error_is_shown(self):
        with self.assertRaisesRegex(gm.SchemaError, "introspection is disabled"):
            gm.load('{"errors": [{"message": "introspection is disabled"}]}')

    def test_rejects_names_with_escape_codes(self):
        data = copy.deepcopy(json.loads(TEXT))
        data["data"]["__schema"]["types"][0]["name"] = "a\x1b[2J"
        with self.assertRaisesRegex(gm.SchemaError, "invalid name"):
            gm.load(json.dumps(data))


class TriageTests(unittest.TestCase):
    def setUp(self):
        self.schema = gm.load(TEXT)
        self.rows = {r["name"]: r for r in gm.triage(self.schema)}

    def test_words(self):
        self.assertEqual(gm.words("userIDs"), ["user", "ids"])
        self.assertEqual(gm.words("avatarURL"), ["avatar", "url"])
        self.assertEqual(gm.words("reset_token"), ["reset", "token"])

    def test_nested_input_hints(self):
        self.assertEqual(self.rows["updateProfile"]["hints"], {
            "IDOR": ["userId"], "MASS-ASSIGN": ["input.role"], "SSRF": ["input.avatarUrl"]})

    def test_riskiest_first(self):
        self.assertEqual(gm.triage(self.schema)[0]["name"], "updateProfile")

    def test_enum_and_cursor_are_not_hints(self):
        self.assertEqual(self.rows["orders"]["hints"], {})

    def test_flags(self):
        self.assertEqual(self.rows["adminUsers"]["flags"], ["admin"])
        self.assertEqual(self.rows["oldInvoice"]["flags"], ["deprecated"])

    def test_secret_fields_skip_booleans_and_page_tokens(self):
        self.assertEqual(gm.secret_fields(self.schema), [{"field": "User.resetToken", "path": "me.resetToken"}])


class PathTests(unittest.TestCase):
    def setUp(self):
        self.schema = gm.load(TEXT)

    def paths(self, target, depth=5, limit=50):
        found, more = gm.paths_to(self.schema, target, depth, limit)
        return [f["path"] for f in found], more

    def test_all_paths_to_invoice(self):
        paths, more = self.paths("Invoice", depth=3)
        self.assertEqual(sorted(paths), sorted([
            "oldInvoice", "order.invoice", "node.Invoice", "search.Invoice", "orders.nodes.invoice",
            "me.orders.invoice", "adminUsers.orders.invoice", "node.Order.invoice", "search.Order.invoice"]))
        self.assertFalse(more)

    def test_required_arguments_only(self):
        found, _ = gm.paths_to(self.schema, "User", 2, 50)
        needs = {f["path"]: f["needs"] for f in found}
        self.assertEqual(needs["order.customer"], ["order(id: ID!)"])
        self.assertEqual(needs["adminUsers"], [])

    def test_depth_and_limit(self):
        self.assertEqual(self.paths("User", depth=1), (["me", "adminUsers"], False))
        self.assertEqual(self.paths("User", limit=1), (["me"], True))

    def test_unknown_or_scalar_type(self):
        for name in ("Nope", "String", "ProfileInput"):
            with self.subTest(name), self.assertRaises(gm.SchemaError):
                self.paths(name)


class QueryTests(unittest.TestCase):
    def build(self, path, depth=1, all_args=False):
        query, variables = gm.Builder(gm.load(TEXT), depth, all_args).build(path)
        return " ".join(query.split()), variables

    def test_nested_path(self):
        self.assertEqual(self.build("order.invoice"), (
            "query OrderInvoice($id: ID!) { order(id: $id) { invoice { id number pdfUrl } } }", {"id": "1"}))

    def test_leaf_and_fragment(self):
        self.assertEqual(self.build("node.Order.customer.email")[0],
                         "query NodeOrderCustomerEmail($id: ID!) { node(id: $id) { ... on Order "
                         "{ customer { email } } } }")

    def test_scalar_mutation(self):
        self.assertEqual(self.build("mutation.login"), (
            "mutation Login($email: String!, $password: String!) { login(email: $email, password: $password) }",
            {"email": "test", "password": "test"}))

    def test_union_aliases_repeated_fields(self):
        query = self.build("search")[0]
        self.assertIn("... on Review { Review_id: id number }", query)
        self.assertIn("... on Invoice { Invoice_id: id Invoice_number: number pdfUrl }", query)

    def test_optional_arguments(self):
        self.assertEqual(self.build("updateProfile")[1], {"userId": "1", "input": {}})
        self.assertEqual(self.build("updateProfile", all_args=True)[1]["input"]["role"], "USER")
        self.assertEqual(self.build("orders")[1], {})
        self.assertEqual(self.build("orders", all_args=True)[1], {"sort": "NEWEST", "after": "1", "first": 1})

    def test_unknown_path(self):
        for path in ("nope", "order.nope", "", "node.Review", "me.email.x"):
            with self.subTest(path), self.assertRaises(gm.SchemaError):
                self.build(path)


class Handler(http.server.BaseHTTPRequestHandler):
    def do_POST(self):
        body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        self.server.seen.append((self.path, self.headers.get("Authorization"), body))
        status, answer = {"/graphql": (200, TEXT), "/off": (400, '{"errors": [{"message": "not allowed"}]}'),
                          "/moved": (302, "")}.get(self.path, (404, "nope"))
        self.send_response(status)
        if status == 302:
            self.send_header("Location", "/graphql")
        self.end_headers()
        self.wfile.write(answer.encode())

    def log_message(self, *args):
        pass


class FetchTests(unittest.TestCase):
    def setUp(self):
        self.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.server.seen = []
        self.base = f"http://127.0.0.1:{self.server.server_port}"
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.addCleanup(self.server.server_close)
        self.addCleanup(self.server.shutdown)

    def test_fetch_sends_one_request_and_saves(self):
        with tempfile.TemporaryDirectory() as folder:
            target = os.path.join(folder, "schema.json")
            code, out, _ = run(self.base + "/graphql", "-H", "Authorization: Bearer x", "--save", target)
            self.assertEqual(code, 0)
            self.assertIn("updateProfile", out)
            self.assertEqual(run(target)[1], out)
        self.assertEqual(len(self.server.seen), 1)
        self.assertEqual(self.server.seen[0][1], "Bearer x")
        self.assertIn("__schema", self.server.seen[0][2]["query"])

    def test_failures(self):
        for path, message in (("/off", "not allowed"), ("/x", "HTTP 404"), ("/moved", "redirected to")):
            with self.subTest(path):
                code, _, err = run(self.base + path)
                self.assertEqual(code, 2)
                self.assertIn(message, err)
        self.assertEqual(len(self.server.seen), 3)


class CliTests(unittest.TestCase):
    def test_json_modes(self):
        self.assertEqual(len(json.loads(run(EXAMPLE, "--json")[1])["operations"]), 9)
        self.assertFalse(json.loads(run(EXAMPLE, "--paths-to", "User", "--json")[1])["truncated"])
        self.assertIn("query Me", json.loads(run(EXAMPLE, "--query", "me", "--json")[1])["query"])

    def test_tag_filter(self):
        rows = json.loads(run(EXAMPLE, "--tag", "ssrf", "--json")[1])["operations"]
        self.assertEqual([r["name"] for r in rows], ["updateProfile"])

    def test_errors_exit_2(self):
        self.assertEqual(run("missing.json")[0], 2)
        self.assertEqual(run(EXAMPLE, "--query", "nope")[0], 2)


if __name__ == "__main__":
    unittest.main()
