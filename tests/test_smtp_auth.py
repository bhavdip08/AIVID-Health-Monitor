"""SMTP authentication choice: username and password, Microsoft 365 (OAuth) or none."""
from __future__ import annotations

import copy
import smtplib
import time
import unittest
from unittest.mock import MagicMock, patch

import httpx

from aivid_health import mail
from aivid_health.config import DEFAULT_SETTINGS, validate_settings
from aivid_health.engine import Engine, smtp_secret
from aivid_health.mail import MailError, deliver, m365_token
from aivid_health.presentation import normalize_settings
from aivid_health.web import create_app
from test_core import Fixture

TENANT = "contoso.onmicrosoft.com"
CLIENT = "11111111-2222-3333-4444-555555555555"


def settings(**smtp):
    value = copy.deepcopy(DEFAULT_SETTINGS)
    value["smtp"].update(enabled=True, host="smtp.example.com", sender="alerts@example.com",
                         recipients=["ops@example.com"], **smtp)
    return value


class Response:
    def __init__(self, status, body):
        self.status_code, self.body = status, body

    def json(self):
        return self.body


class SettingsTests(unittest.TestCase):
    def test_settings_saved_before_the_choice_keep_working(self):
        old = copy.deepcopy(DEFAULT_SETTINGS)
        for key in ("auth", "oauth_tenant", "oauth_client_id", "oauth_secret_encrypted"):
            del old["smtp"][key]
        with_user = copy.deepcopy(old); with_user["smtp"]["username"] = "relay-user"
        self.assertEqual(normalize_settings(with_user)["smtp"]["auth"], "password")
        self.assertEqual(normalize_settings(old)["smtp"]["auth"], "none")
        self.assertEqual(normalize_settings(old)["smtp"]["oauth_secret_encrypted"], "")
        self.assertNotIn("auth", old["smtp"])            # the stored record is not rewritten on read
        validate_settings(old)

    def test_password_needs_username_password_and_tls(self):
        with self.assertRaisesRegex(ValueError, "Username and password"):
            validate_settings(settings(auth="password", username="relay-user"))
        validate_settings(settings(auth="password", username="relay-user", password_encrypted="x"))
        with self.assertRaisesRegex(ValueError, "TLS"):
            validate_settings(settings(auth="password", username="u", password_encrypted="x", security="plain"))

    def test_none_allows_a_plain_relay_and_drops_the_username(self):
        value = validate_settings(settings(auth="none", username="left-over", security="plain", port=25))
        self.assertEqual(value["smtp"]["username"], "")

    def test_microsoft_365_fields_are_checked(self):
        good = dict(auth="oauth_m365", username="alerts@contoso.com", oauth_tenant=TENANT,
                    oauth_client_id=CLIENT, oauth_secret_encrypted="x")
        validate_settings(settings(**good))
        for change, message in ((dict(oauth_secret_encrypted=""), "required"),
                                (dict(oauth_client_id="not-a-guid"), "GUID"),
                                (dict(oauth_tenant="bad tenant/"), "tenant"),
                                (dict(username="alerts"), "mailbox"),
                                (dict(security="plain"), "TLS")):
            with self.assertRaisesRegex(ValueError, message):
                validate_settings(settings(**{**good, **change}))
        with self.assertRaisesRegex(ValueError, "Authentication must be"):
            validate_settings(settings(auth="kerberos"))

    def test_engine_uses_the_secret_for_the_chosen_sign_in(self):
        smtp = {"auth": "oauth_m365", "password_encrypted": "p", "oauth_secret_encrypted": "s"}
        self.assertEqual(smtp_secret(smtp), "s")
        self.assertEqual(smtp_secret({**smtp, "auth": "password"}), "p")


class TokenTests(unittest.TestCase):
    def setUp(self):
        mail._tokens.clear()

    def test_token_request_and_cache(self):
        calls = []
        def post(url, data):
            calls.append((url, data))
            return Response(200, {"access_token": "token-1", "expires_in": 3599})
        self.assertEqual(m365_token(TENANT, CLIENT, "secret", post=post), "token-1")
        self.assertEqual(m365_token(TENANT, CLIENT, "secret", post=post), "token-1")
        self.assertEqual(len(calls), 1)
        url, data = calls[0]
        self.assertEqual(url, f"https://login.microsoftonline.com/{TENANT}/oauth2/v2.0/token")
        self.assertEqual(data["scope"], "https://outlook.office365.com/.default")
        self.assertEqual(data["grant_type"], "client_credentials")
        m365_token(TENANT, CLIENT, "rotated-secret", post=post)      # a new secret is not served from cache
        self.assertEqual(len(calls), 2)

    def test_expired_token_is_renewed(self):
        responses = iter([Response(200, {"access_token": "a", "expires_in": 0}), Response(200, {"access_token": "b"})])
        post = lambda url, data: next(responses)
        self.assertEqual(m365_token(TENANT, CLIENT, "s", post=post), "a")
        with patch("aivid_health.mail.time.time", return_value=time.time() + 120):
            self.assertEqual(m365_token(TENANT, CLIENT, "s", post=post), "b")

    def test_error_reports_the_code_but_never_the_secret(self):
        body = {"error": "invalid_client", "error_description": "AADSTS7000215: Invalid client secret provided for top-secret-value."}
        with self.assertRaises(MailError) as error:
            m365_token(TENANT, CLIENT, "top-secret-value", post=lambda u, d: Response(401, body))
        self.assertEqual(str(error.exception), "Microsoft 365 sign-in failed: invalid_client (AADSTS7000215)")
        self.assertFalse(error.exception.uncertain)

    def test_unreachable_token_service(self):
        def post(url, data):
            raise httpx.ConnectError("no route")
        with self.assertRaisesRegex(MailError, "could not be reached"):
            m365_token(TENANT, CLIENT, "s", post=post)


class DeliveryTests(unittest.TestCase):
    def event(self):
        return Engine.new_event({"id": "server2", "name": "server2"}, "availability", "open", "critical", "down")

    def client(self):
        c = MagicMock()
        c.mail.return_value = (250, b"ok"); c.rcpt.return_value = (250, b"ok"); c.data.return_value = (250, b"ok")
        c.auth.return_value = (235, b"ok")
        return c

    def send(self, client, **smtp):
        with patch("aivid_health.mail.smtplib.SMTP", return_value=client):
            return deliver(self.event(), settings(**smtp)["smtp"], "the-secret", "server1")

    def test_password_logs_in(self):
        c = self.client()
        self.send(c, auth="password", username="relay-user")
        c.login.assert_called_once_with("relay-user", "the-secret")
        c.auth.assert_not_called()

    def test_none_does_not_sign_in(self):
        c = self.client()
        self.assertEqual(self.send(c, auth="none", security="plain")["status"], "sent")
        c.login.assert_not_called(); c.auth.assert_not_called()
        c.starttls.assert_not_called()

    def test_microsoft_365_uses_xoauth2_after_starttls(self):
        c = self.client()
        with patch("aivid_health.mail.m365_token", return_value="tok") as token:
            self.send(c, auth="oauth_m365", username="alerts@contoso.com", oauth_tenant=TENANT, oauth_client_id=CLIENT)
        token.assert_called_once_with(TENANT, CLIENT, "the-secret")
        c.starttls.assert_called_once()
        c.login.assert_not_called()
        mechanism, answer = c.auth.call_args.args
        self.assertEqual(mechanism, "XOAUTH2")
        self.assertEqual(answer(), "user=alerts@contoso.com\x01auth=Bearer tok\x01\x01")
        self.assertEqual(answer(b'{"status":"401"}'), "")          # error challenge gets an empty reply
        names = [call[0] for call in c.method_calls]
        self.assertLess(names.index("starttls"), names.index("auth"))
        self.assertLess(names.index("auth"), names.index("mail"))

    def test_rejected_sign_in_is_retryable_with_a_hint(self):
        c = self.client()
        c.auth.side_effect = smtplib.SMTPAuthenticationError(535, b"5.7.3 Authentication unsuccessful")
        with patch("aivid_health.mail.m365_token", return_value="tok"), self.assertRaises(MailError) as error:
            self.send(c, auth="oauth_m365", username="alerts@contoso.com", oauth_tenant=TENANT, oauth_client_id=CLIENT)
        self.assertFalse(error.exception.uncertain)
        self.assertIn("code 535", str(error.exception))
        self.assertIn("SMTP.SendAsApp", str(error.exception))
        c.mail.assert_not_called()


class ApiTests(Fixture, unittest.IsolatedAsyncioTestCase):
    def setUp(self): self.setup()
    async def asyncTearDown(self):
        await self.engine.close()
        self.teardown()

    async def test_secrets_are_write_only_and_kept_when_blank(self):
        e = self.engine
        e.leader, e.deadline, e.epoch = "server1", time.monotonic() + 60, 1
        app = create_app(config=self.config, store=self.store, engine=e, start_engine=False)
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="https://127.0.0.1:18001") as client:
            initial = (self.config.path.parent / "credentials.txt").read_text().split("Initial password: ")[1].splitlines()[0]
            r = await client.post("/api/login", json={"username": "admin", "password": initial})
            await client.post("/api/password", json={"current": initial, "new": "BetterPasswordHere123"},
                              headers={"x-csrf-token": r.json()["csrf"]})
            r = await client.post("/api/login", json={"username": "admin", "password": "BetterPasswordHere123"})
            headers = {"x-csrf-token": r.json()["csrf"]}
            saved = {}
            async def capture(record):
                saved["record"] = copy.deepcopy(record)
                return True
            with patch.object(e, "replicate", side_effect=capture), \
                 patch.object(type(e), "settings", lambda self: normalize_settings(saved["record"]["settings"]) if saved else normalize_settings(copy.deepcopy(DEFAULT_SETTINGS))):
                value = (await client.get("/api/settings")).json()
                self.assertNotIn("oauth_secret_encrypted", value["smtp"])
                self.assertFalse(value["smtp"]["oauth_secret_set"])
                value["smtp"].update(enabled=True, host="smtp.office365.com", sender="alerts@contoso.com",
                                     recipients=["ops@contoso.com"], auth="oauth_m365", username="alerts@contoso.com",
                                     oauth_tenant=TENANT, oauth_client_id=CLIENT, oauth_secret="client-secret-value")
                r = await client.post("/api/settings", json=value, headers=headers)
                self.assertEqual(r.status_code, 200, r.text)
                stored = saved["record"]["settings"]["smtp"]
                self.assertNotIn("client-secret-value", str(stored))
                self.assertEqual(self.config.decrypt(stored["oauth_secret_encrypted"]), "client-secret-value")
                first = stored["oauth_secret_encrypted"]
                value = (await client.get("/api/settings")).json()
                self.assertTrue(value["smtp"]["oauth_secret_set"])
                self.assertNotIn("client-secret-value", str(value))
                value["smtp"]["oauth_secret"] = ""                      # blank keeps the saved secret
                r = await client.post("/api/settings", json=value, headers=headers)
                self.assertEqual(r.status_code, 200, r.text)
                self.assertEqual(saved["record"]["settings"]["smtp"]["oauth_secret_encrypted"], first)


if __name__ == "__main__":
    unittest.main()
