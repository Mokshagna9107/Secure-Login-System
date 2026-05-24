import os
import tempfile
import unittest

from app import create_app, hash_password, hotp, query_one


class AuthTests(unittest.TestCase):
    def setUp(self):
        self.db_fd, self.db_path = tempfile.mkstemp()
        self.app = create_app(
            {
                "TESTING": True,
                "DATABASE": self.db_path,
                "SECRET_KEY": "test-secret",
                "WTF_CSRF_ENABLED": False,
            }
        )
        self.client = self.app.test_client()

    def tearDown(self):
        os.close(self.db_fd)
        os.unlink(self.db_path)

    def csrf(self, path):
        response = self.client.get(path)
        text = response.get_data(as_text=True)
        marker = 'name="csrf_token" value="'
        start = text.index(marker) + len(marker)
        return text[start : text.index('"', start)]

    def register(self, username="alice", email="alice@example.com", password="Password12345"):
        token = self.csrf("/register")
        return self.client.post(
            "/register",
            data={
                "csrf_token": token,
                "username": username,
                "email": email,
                "password": password,
                "confirm_password": password,
            },
            follow_redirects=True,
        )

    def login(self, identifier="alice", password="Password12345", follow_redirects=True):
        token = self.csrf("/login")
        return self.client.post(
            "/login",
            data={"csrf_token": token, "identifier": identifier, "password": password},
            follow_redirects=follow_redirects,
        )

    def test_register_hashes_password(self):
        self.register()

        with self.app.app_context():
            user = query_one("SELECT * FROM users WHERE username = ?", ("alice",))

        self.assertIsNotNone(user)
        self.assertNotEqual(user["password_hash"], "Password12345")
        self.assertTrue(user["password_hash"].startswith("$2b$"))

    def test_login_and_logout_session_flow(self):
        self.register()
        response = self.login()
        self.assertIn("Welcome, alice", response.get_data(as_text=True))

        token = self.csrf("/dashboard")
        response = self.client.post("/logout", data={"csrf_token": token}, follow_redirects=True)
        self.assertIn("You have been signed out.", response.get_data(as_text=True))

    def test_sql_injection_login_attempt_does_not_bypass_auth(self):
        self.register()
        response = self.login(identifier="' OR 1=1 --", password="anything")
        self.assertIn("Invalid username, email, or password.", response.get_data(as_text=True))

    def test_invalid_registration_is_rejected(self):
        response = self.register(username="x", email="not-email", password="short")
        text = response.get_data(as_text=True)
        self.assertIn("Username must be 3-30 characters", text)
        self.assertIn("Password must be at least 12 characters.", text)

    def test_two_factor_requires_totp_after_password(self):
        self.register()

        with self.app.app_context():
            secret = "JBSWY3DPEHPK3PXP"
            from app import execute

            execute(
                "UPDATE users SET totp_secret = ?, totp_enabled = 1 WHERE username = ?",
                (secret, "alice"),
            )

        response = self.login(follow_redirects=False)
        self.assertEqual(response.status_code, 302)
        self.assertIn("/verify-2fa", response.headers["Location"])

        with self.client.session_transaction() as sess:
            csrf_token = sess["csrf_token"]

        response = self.client.post(
            "/verify-2fa",
            data={"csrf_token": csrf_token, "code": hotp(secret, int(__import__("time").time() // 30))},
            follow_redirects=True,
        )
        self.assertIn("Welcome, alice", response.get_data(as_text=True))

    def test_csrf_token_required_for_post(self):
        response = self.client.post(
            "/register",
            data={
                "username": "alice",
                "email": "alice@example.com",
                "password": "Password12345",
                "confirm_password": "Password12345",
            },
            follow_redirects=True,
        )
        self.assertIn("Your form expired. Please try again.", response.get_data(as_text=True))


if __name__ == "__main__":
    unittest.main()
