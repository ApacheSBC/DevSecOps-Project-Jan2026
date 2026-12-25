import base64
import secrets
import unittest

from werkzeug.security import generate_password_hash

from app import create_app


class ReferenceTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.admin_value = secrets.token_urlsafe(24)
        cls.reader_value = secrets.token_urlsafe(24)
        cls.config = {
            "TESTING": True,
            "ADMIN_HASH": generate_password_hash(cls.admin_value),
            "READER_HASH": generate_password_hash(cls.reader_value),
        }

    def setUp(self):
        self.client = create_app(self.config).test_client()

    @staticmethod
    def auth(name, value):
        encoded = base64.b64encode(f"{name}:{value}".encode()).decode()
        return {"Authorization": f"Basic {encoded}"}

    def test_public_reference(self):
        self.assertEqual(self.client.get("/").status_code, 200)

    def test_reflection_is_json_not_html(self):
        response = self.client.get("/greet", query_string={"name": "<b>demo</b>"})
        self.assertEqual(response.mimetype, "application/json")
        self.assertEqual(response.headers["X-Content-Type-Options"], "nosniff")
        self.assertIn("default-src 'none'", response.headers["Content-Security-Policy"])

    def test_greet_length(self):
        self.assertEqual(self.client.get("/greet", query_string={"name": "x" * 81}).status_code, 400)

    def test_admin_requires_authentication(self):
        self.assertEqual(self.client.get("/admin").status_code, 401)

    def test_wrong_credential(self):
        self.assertEqual(self.client.get("/admin", headers=self.auth("admin", secrets.token_urlsafe(24))).status_code, 401)

    def test_reader_cannot_access_admin_or_users(self):
        headers = self.auth("reader", self.reader_value)
        for path in ("/admin", "/get_user/1"):
            self.assertEqual(self.client.get(path, headers=headers).status_code, 403)

    def test_admin_authorized(self):
        headers = self.auth("admin", self.admin_value)
        self.assertEqual(self.client.get("/admin", headers=headers).status_code, 200)
        self.assertEqual(self.client.get("/get_user/1", headers=headers).json["id"], 1)
        self.assertEqual(self.client.get("/get_user/999", headers=headers).status_code, 404)

    def test_no_default_credentials(self):
        client = create_app({"TESTING": True, "ADMIN_HASH": "", "READER_HASH": ""}).test_client()
        self.assertEqual(client.get("/admin", headers=self.auth("admin", self.admin_value)).status_code, 401)

    def test_parse_json_only(self):
        headers = self.auth("reader", self.reader_value)
        self.assertEqual(self.client.post("/parse", headers=headers, json={"name": "demo"}).status_code, 200)
        self.assertEqual(self.client.post("/parse", headers=headers, data=b"not JSON").status_code, 415)

    def test_reject_bad_schema(self):
        headers = self.auth("reader", self.reader_value)
        for payload in ({"name": 1}, {"name": "demo", "extra": 1}, ["demo"]):
            self.assertEqual(self.client.post("/parse", headers=headers, json=payload).status_code, 400)

    def test_request_body_limit(self):
        response = self.client.post("/parse", headers=self.auth("reader", self.reader_value), json={"name": "x" * 5000})
        self.assertEqual(response.status_code, 413)

    def test_unsafe_routes_removed(self):
        for path in ("/deserialize", "/parse_xml", "/delete_user/1", "/vulnerable_library", "/login", "/store_password/demo"):
            self.assertEqual(self.client.get(path).status_code, 404)

    def test_logging_does_not_expose_credential(self):
        app = create_app(self.config)
        with self.assertLogs(app.logger, level="INFO") as logs:
            app.test_client().get("/admin", headers=self.auth("admin", self.admin_value))
        self.assertNotIn(self.admin_value, "\n".join(logs.output))


if __name__ == "__main__":
    unittest.main()
