
import unittest
from unittest.mock import patch

from app import app, login_attempts, LOGIN_MAX_ATTEMPTS


class TestAuthentication(unittest.TestCase):

    def setUp(self):
        app.config["TESTING"] = True
        app.config["WTF_CSRF_ENABLED"] = False

        self.client = app.test_client()

        login_attempts.clear()

    def tearDown(self):
        login_attempts.clear()

    @patch("app.check_password_hash", return_value=True)
    def test_successful_login(self, mock_password_check):
        response = self.client.post(
            "/login",
            data={
                "username": "admin",
                "password": "correct-password"
            }
        )

        self.assertEqual(response.status_code, 302)

        with self.client.session_transaction() as session:
            self.assertTrue(session.get("admin_logged_in"))

    @patch("app.check_password_hash", return_value=False)
    def test_invalid_login_is_rejected(self, mock_password_check):
        response = self.client.post(
            "/login",
            data={
                "username": "admin",
                "password": "wrong-password"
            }
        )

        self.assertEqual(response.status_code, 401)

        with self.client.session_transaction() as session:
            self.assertFalse(session.get("admin_logged_in"))

    @patch("app.check_password_hash", return_value=False)
    def test_five_failed_attempts_trigger_lockout(
        self,
        mock_password_check
    ):
        for _ in range(LOGIN_MAX_ATTEMPTS):
            response = self.client.post(
                "/login",
                data={
                    "username": "admin",
                    "password": "wrong-password"
                }
            )

            self.assertEqual(response.status_code, 401)

        response = self.client.post(
            "/login",
            data={
                "username": "admin",
                "password": "wrong-password"
            }
        )

        self.assertEqual(response.status_code, 429)

        self.assertEqual(
            mock_password_check.call_count,
            LOGIN_MAX_ATTEMPTS
        )

    @patch("app.check_password_hash", return_value=True)
    def test_successful_login_clears_failed_attempts(
        self,
        mock_password_check
    ):
        ip_address = "127.0.0.1"
        login_attempts[ip_address] = [1, 2, 3]

        response = self.client.post(
            "/login",
            environ_base={"REMOTE_ADDR": ip_address},
            data={
                "username": "admin",
                "password": "correct-password"
            }
        )

        self.assertEqual(response.status_code, 302)
        self.assertNotIn(ip_address, login_attempts)


if __name__ == "__main__":
    unittest.main()
