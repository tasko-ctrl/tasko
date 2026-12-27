"""Smoke tests for the core Tasko flows.

They run against a throwaway SQLite database in a temp folder, so the real
``tasko_data`` folder is never touched.
"""

import base64
import datetime
import hashlib  # noqa: E402
import io
import os
import sqlite3
import sys
import tempfile
import time
from urllib.parse import urlencode

from PIL import Image

DATA_DIR = tempfile.mkdtemp(prefix="tasko_test_")
os.environ["DATA_DIR"] = DATA_DIR
os.environ["SECRET_KEY"] = "test-secret-key-0123456789"
os.environ.pop("GEMINI_API_KEY", None)
os.environ.pop("TWILIO_ACCOUNT_SID", None)
os.environ.pop("TWILIO_AUTH_TOKEN", None)
os.environ.pop("TWILIO_VERIFY_SERVICE_SID", None)
os.environ.pop("BREVO_API_KEY", None)
# The Flow tests talk to a fake PayU: credentials come from here, never from source.
os.environ["FLOW_PAYMENT_PROVIDER"] = "payu"
os.environ["PAYU_MERCHANT_KEY"] = "test-merchant-key"
os.environ["PAYU_MERCHANT_SALT"] = "test-merchant-salt-0123456789abc"
os.environ["PAYU_ENV"] = "test"
os.environ["PUBLIC_BASE_URL"] = "https://tasko.test"
os.environ["ADMIN_DEVICE_SECRET"] = "test-admin-device-secret-123"
os.environ["TASKO_BACKUP_DISABLED"] = "1"
os.environ.pop("EMAIL_FROM", None)

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import pytest  # noqa: E402

import Tasko  # noqa: E402


@pytest.fixture()
def client():
    Tasko.app.config.update(TESTING=True)
    with Tasko.app.test_client() as test_client:
        yield test_client


# Every test "receives" its verification e-mails here instead of Brevo: SENT[email] = last code.
SENT = {}
SENT_RESET = {}  # password-reset codes


@pytest.fixture(autouse=True)
def fake_email(monkeypatch):
    SENT.clear()
    Tasko.clear_rate_limits()  # the sign-up rate limit would otherwise trip after ~15 sign-ups
    monkeypatch.setattr(Tasko, "EMAIL_ENABLED", True)

    def fake_send(email, code):
        SENT[email] = code
        return True

    monkeypatch.setattr(Tasko, "send_verification_email", fake_send)
    SENT_RESET.clear()
    monkeypatch.setattr(Tasko, "send_reset_email", lambda email, code: SENT_RESET.__setitem__(email, code) or True)


def start_signup(client, name, email, role="CEO", company_name="Acme", company_id="",
                 password="correct-horse-battery", company_size=None):
    payload = {
        "name": name,
        "email": email,
        "password": password,
        "role": role,
        "company_name": company_name,
        "company_id": company_id,
    }
    if company_size is not None:
        payload["company_size"] = company_size
    return client.post("/api/signup", json=payload)


def verify_email(client, email, code, token):
    return client.post("/api/email/verify", json={"email": email, "code": code, "verify_token": token})


def signup(client, name, email, role="CEO", company_name="Acme", company_id="", company_size=None):
    """Full sign-up: fill the form, then type the 6-digit code that was e-mailed."""
    response = start_signup(client, name, email, role, company_name, company_id, company_size=company_size)
    assert response.status_code == 200, response.get_json()
    started = response.get_json()
    assert started["verify_required"] is True
    verified = verify_email(client, email, SENT[email.lower()], started["verify_token"])
    assert verified.status_code == 200, verified.get_json()
    return verified.get_json()


def auth(token):
    return {"Authorization": f"Bearer {token}"}


def unlock_admin(client):
    response = client.post("/admin/unlock", data={"token": Tasko.ADMIN_DEVICE_SECRET})
    assert response.status_code == 302, response.data
    return response


PAYU_TEST_KEY = "test-merchant-key"
PAYU_TEST_SALT = "test-merchant-salt-0123456789abc"


def payu_reverse_hash(fields, salt=PAYU_TEST_SALT):
    """The exact reverse hash PayU sends with a surl/furl reply or a webhook."""
    parts = [salt, fields.get("status", "")]
    parts.extend(["", "", "", "", ""])
    parts.extend([
        fields.get("udf5", ""), fields.get("udf4", ""), fields.get("udf3", ""),
        fields.get("udf2", ""), fields.get("udf1", ""), fields.get("email", ""),
        fields.get("firstname", ""), fields.get("productinfo", ""), fields.get("amount", ""),
        fields.get("txnid", ""), fields.get("key", ""),
    ])
    if fields.get("additional_charges"):
        parts.insert(0, fields["additional_charges"])
    return hashlib.sha512("|".join(parts).encode("utf-8")).hexdigest()


def payu_reply(checkout, status="success", amount=None, key=None, salt=None):
    """Build a PayU-style reply for a checkout created by /api/flow/checkout."""
    params = checkout["params"]
    fields = {
        "key": key if key is not None else params["key"],
        "txnid": checkout["txnid"],
        "amount": amount if amount is not None else params["amount"],
        "productinfo": params["productinfo"],
        "firstname": params["firstname"],
        "email": params["email"],
        "udf1": params.get("udf1", ""),
        "udf2": params.get("udf2", ""),
        "udf3": params.get("udf3", ""),
        "udf4": params.get("udf4", ""),
        "udf5": params.get("udf5", ""),
        "status": status,
        "mihpayid": "payu-" + checkout["txnid"],
        "mode": "UPI",
    }
    fields["hash"] = payu_reverse_hash(fields, salt if salt is not None else PAYU_TEST_SALT)
    return fields


def deliver_payu(client, checkout, status="success", amount=None, path="/api/payu/webhook",
                 key=None, salt=None):
    fields = payu_reply(checkout, status=status, amount=amount, key=key, salt=salt)
    return client.post(path, data=fields)


def start_flow_checkout(client, token, billing_mode="individual", headcount_tier="1-50", **extra):
    body = {"billing_mode": billing_mode, "headcount_tier": headcount_tier}
    body.update(extra)
    return client.post("/api/flow/checkout", headers=auth(token), json=body)


def enable_flow(client, token, billing_mode="individual", headcount_tier="1-50", **extra):
    """Create a checkout, deliver a valid PayU success reply, and return the new status.

    Defaults to a personal 1-50 Flow subscription; pricing tests pass an explicit plan.
    """
    if billing_mode == "individual" and "company_size" not in extra:
        extra["company_size"] = 50
    started = start_flow_checkout(client, token, billing_mode, headcount_tier, **extra)
    assert started.status_code == 200, started.get_json()
    checkout = started.get_json()["checkout"]
    delivered = deliver_payu(client, checkout)
    assert delivered.status_code == 200, delivered.data
    status = client.get("/api/flow/status", headers=auth(token))
    assert status.status_code == 200, status.get_json()
    return status.get_json()


def test_healthz(client):
    response = client.get("/healthz")
    assert response.status_code == 200
    assert response.get_json() == {"ok": True, "database": "ok"}


def test_landing_and_app_pages(client):
    assert client.get("/").status_code == 200
    assert client.get("/app").status_code == 200
    assert client.get("/api/does-not-exist").status_code == 404
    landing = client.get("/").get_data(as_text=True)
    for marker in ("id=\"tour\"", "/static/landing/dashboard.png", "id=\"ai-proof\"",
                   "id=\"pricing\"", "id=\"stories\"", "id=\"leadership\"", "/demo", "Free vs Flow",
                   "Everything in Free, plus:", "50/day up to 50 people",
                   "Platform notes for the technically curious", "Channels, DMs and file sharing are Flow-only",
                   "Task comments and People Ops", "Upload a photo. Get a clear verdict.",
                   "What the AI checks", "What stays human", "Flow · up to 50 people",
                   "₹149", "₹7,999", "Each person pays for their own Flow",
                   "New Year 2027", "Make Your Workspace Ready for the New Year",                   "Meet the Founders", "Bhavik Jindal", "Tarun Jindal",
                   "₹199", "₹8,599", "reference prices"):
        assert marker in landing, marker
    assert '<html lang="en" data-theme="newyear">' in landing
    assert ':root[data-theme="newyear"]' in landing
    assert ':root:not([data-theme="newyear"]) .xmas-banner' in landing
    assert 'background: linear-gradient(135deg, #0B1F3A, #12305B);' in landing
    assert 'id="product-preview"' in landing
    assert 'id="previewFrame"' in landing
    assert landing.count('data-preview=') == 4
    assert landing.count('data-panel=') == 4
    assert 'href="/downloads/windows"' in landing
    assert "Download for Windows" in landing
    assert "Because Tasko is a new desktop app, Windows may show an 'Unknown publisher' SmartScreen prompt." in landing
    assert "Click More info" in landing
    assert "Version 0.1.0 · x64 · 2.01 MB" in landing
    installer = client.get("/downloads/windows")
    assert installer.status_code == 200
    assert installer.mimetype == "application/vnd.microsoft.portable-executable"
    assert "attachment" in installer.headers.get("Content-Disposition", "")
    assert "Tasko-Workspace-0.1.0-x64-setup.exe" in installer.headers.get("Content-Disposition", "")
    assert len(installer.data) == 2107324
    assert hashlib.sha256(installer.data).hexdigest() == (
        "a3c28f596d8c51c9c8feb87f2cd88c5fed50586dfd2aa2c3942157389eb1c5ea")
    assert 'href="/static/downloads/Tasko-Workspace-android-universal.apk"' in landing
    assert "34.98 MB" in landing
    assert "Signed with v2/v3 APK Signature Scheme" in landing
    assert 'data-copy="0c545298978ee6225be712171fc4f1a02093cac6526951b660cf0ef9ecbbb742"' in landing
    android_apk = client.get("/static/downloads/Tasko-Workspace-android-universal.apk")
    assert android_apk.status_code == 200
    assert android_apk.mimetype == "application/vnd.android.package-archive"
    assert "attachment" in android_apk.headers.get("Content-Disposition", "")
    assert "Tasko-Workspace-android-universal.apk" in android_apk.headers.get("Content-Disposition", "")
    assert len(android_apk.data) == 36678428
    assert hashlib.sha256(android_apk.data).hexdigest() == (
        "0c545298978ee6225be712171fc4f1a02093cac6526951b660cf0ef9ecbbb742")
    assert landing.count('class="download-button is-disabled" disabled aria-disabled="true">Coming Soon</button>') == 2
    assert "macOS installer is not available yet." in landing
    assert "App Store release is not available yet." in landing
    assert "Installer coming soon" not in landing
    assert "App Store coming soon" not in landing
    assert "PWA available for macOS, iOS, Android, and Windows" in landing
    assert "native apps available for Android and Windows" in landing
    app_page = client.get("/app").get_data(as_text=True)
    assert 'name="viewport"' in app_page
    assert "*, *::before, *::after { box-sizing: border-box; }" in app_page
    for marker in ('id="dashboardStats"', 'id="dashboardRecent"', "renderDashboardStats",
                   "permissionSummary", "createTaskBusy", "proofBusyTasks",
                   "Needs review", 'id="launchScreen"', "launch-done", "Opening your workspace",
                   'id="flowChristmasBanner"', "TASKO_CHRISTMAS_OFFER", "christmasPriceHtml",
                   "New Year 2027"):
        assert marker in app_page, marker
    assert 'id="workflowBuilderCard"' in app_page
    assert 'id="scheduledOpList"' in app_page
    assert 'id="schedulingSection"' not in app_page
    assert 'id="navScheduling"' not in app_page
    assert app_page.index('id="workflowBuilderCard"') < app_page.index('id="approvalsSection"')
    assert '<html lang="en" data-theme="newyear">' in app_page
    assert '--champagne-ink: #EAB308;' in app_page
    assert '--accent: #14532D;' in app_page
    assert '.card.is-tilting' not in app_page
    assert 'const tiltSelector = ".task-card, .flow-tier, .notif-item, .dash-stat";' in app_page
    assert 'Main-app performance: decorative paint loops stay off' in app_page
    assert '.pulsing-dot,\n        .flow-hero,' in app_page
    assert 'runWithViewTransition' in app_page
    assert 'view-transition-name: app-main' in app_page
    assert 'statCountFrames' in app_page
    demo = client.get("/demo")
    assert demo.status_code == 200
    assert "Interactive demo" in demo.get_data(as_text=True)
    assert "AI proof verification" in demo.get_data(as_text=True)
    shot = client.get("/static/landing/dashboard.png")
    assert shot.status_code == 200
    assert shot.mimetype == "image/png"
    # The app ships PayU's hosted-checkout form and no local simulation control.
    page = client.get("/app").get_data(as_text=True)
    assert "startFlowCheckout" in page
    assert "Simulate successful payment" not in page
    # PayU's cross-origin form POST must survive the CSP.
    csp = client.get("/app").headers["Content-Security-Policy"]
    assert "form-action *" in csp
    # The Flow pricing UI carries the new 3-tier labels.
    assert "1-50 people" in page
    assert "51-100 people" in page
    assert "Contact us" in page
    assert "Do you have over 100 employees in your workspace?" in page
    assert "taskofeedback@gmail.com" in page
    assert 'id="motionToggle"' in page
    assert "Reduced motion" in page


def test_seo_foundations_robots_sitemap_and_structured_data(client):
    import json
    import re

    landing = client.get("/").get_data(as_text=True)
    assert '<link rel="canonical" href="https://tasko.test/">' in landing
    assert '<meta name="robots" content="index, follow, max-image-preview:large' in landing
    assert '<meta property="og:image" content="https://tasko.test/static/landing/tasko-social-preview.png">' in landing
    assert '<meta name="twitter:card" content="summary_large_image">' in landing
    assert 'id="faq"' in landing
    assert 'id="faq-heading"' in landing
    blocks = re.findall(r'<script type="application/ld\+json">(.*?)</script>', landing, re.S)
    assert len(blocks) == 1
    graph = json.loads(blocks[0])["@graph"]
    types = {item["@type"] for item in graph}
    assert {"Organization", "WebSite", "SoftwareApplication", "FAQPage"} <= types
    faq = next(item for item in graph if item["@type"] == "FAQPage")
    assert len(faq["mainEntity"]) == 5
    assert faq["mainEntity"][0]["name"] == "What is Tasko Workspace?"
    assert "Tasko Workspace" in graph[0]["name"]
    assert "AI proof verification" in next(
        item for item in graph if item["@type"] == "SoftwareApplication")["featureList"]
    assert client.get("/static/landing/tasko-social-preview.png").status_code == 200

    robots = client.get("/robots.txt")
    assert robots.status_code == 200
    assert robots.mimetype == "text/plain"
    robots_text = robots.get_data(as_text=True)
    assert "Allow: /" in robots_text
    assert "Disallow: /api/" in robots_text
    assert "Disallow: /admin/" in robots_text
    assert "Sitemap: https://tasko.test/sitemap.xml" in robots_text

    sitemap = client.get("/sitemap.xml")
    assert sitemap.status_code == 200
    assert sitemap.mimetype == "application/xml"
    sitemap_text = sitemap.get_data(as_text=True)
    assert "<loc>https://tasko.test/</loc>" in sitemap_text
    assert "<loc>https://tasko.test/demo</loc>" in sitemap_text
    assert "<loc>https://tasko.test/app</loc>" not in sitemap_text
    assert '<meta name="robots" content="noindex, nofollow">' in client.get("/app").get_data(as_text=True)
    demo = client.get("/demo").get_data(as_text=True)
    assert '<link rel="canonical" href="https://tasko.test/demo">' in demo
    assert '<meta name="description" content="Explore Tasko Workspace' in demo


def test_ceo_can_create_workspace_and_task(client):
    data = signup(client, "Alice", "alice@acme.test")
    assert data["user"]["role"] == "CEO"
    assert data["user"]["status"] == "Approved"
    assert len(str(data["user"]["company_id"])) == 10

    token = data["token"]
    created = client.post("/api/tasks", headers=auth(token), json={
        "title": "Open the store",
        "description": "Photograph the open shutter and the till.",
        "assigned_to": "Alice",
        "deadline": "2026-12-01T09:00",
        "priority": "High",
    })
    assert created.status_code == 200, created.get_json()

    dashboard = client.get("/api/data", headers=auth(token)).get_json()
    assert len(dashboard["tasks"]) == 1
    task = dashboard["tasks"][0]
    assert task["title"] == "Open the store"
    assert task["description"].startswith("Photograph")
    assert task["status"] == "Pending"

    edited = client.post("/api/tasks/update", headers=auth(token), json={
        "task_id": task["id"],
        "title": "Open the store (edited)",
        "description": "Updated instructions",
        "assigned_to": "Alice",
        "deadline": "",
        "priority": "Medium",
    })
    assert edited.status_code == 200

    moved = client.post("/api/tasks/update-status", headers=auth(token), json={
        "task_id": task["id"], "status": "Completed",
    })
    assert moved.status_code == 200

    deleted = client.post("/api/tasks/delete", headers=auth(token), json={"task_id": task["id"]})
    assert deleted.status_code == 200
    assert client.get("/api/data", headers=auth(token)).get_json()["tasks"] == []


def test_pending_employee_is_blocked_until_approved(client):
    ceo = signup(client, "Bob", "bob@globex.test", company_name="Globex")
    company_id = str(ceo["user"]["company_id"])

    employee = signup(client, "Eve", "eve@globex.test", role="Employee", company_id=company_id)
    assert employee["user"]["status"] == "Pending"
    assert client.get("/api/data", headers=auth(employee["token"])).status_code == 403

    pending = client.get("/api/admin/pending-users", headers=auth(ceo["token"])).get_json()
    assert [u["email"] for u in pending["pending_users"]] == ["eve@globex.test"]

    approved = client.post("/api/admin/approve-user", headers=auth(ceo["token"]), json={
        "email": "eve@globex.test",
        "stance": "Operations",
        "permissions": ["view_logs"],
    })
    assert approved.status_code == 200
    assert client.get("/api/data", headers=auth(employee["token"])).status_code == 200


def test_history_pagination_and_csv_export(client):
    ceo = signup(client, "Hist", "hist@flow.test", company_name="History Co")
    client.post("/api/tasks", headers=auth(ceo["token"]), json={
        "title": "History task", "assigned_to": "Hist",
    })
    page = client.get("/api/history?limit=1", headers=auth(ceo["token"]))
    assert page.status_code == 200
    body = page.get_json()
    assert len(body["history"]) == 1
    assert "History task" in body["history"][0]["action"] or body["history"][0]["id"] > 0
    exported = client.get("/api/history/export", headers=auth(ceo["token"]))
    assert exported.status_code == 200
    assert exported.mimetype == "text/csv"
    assert "Time,Action" in exported.get_data(as_text=True)


def test_payu_config_rejects_malformed_or_swapped_credentials(monkeypatch):
    monkeypatch.setattr(Tasko, "PAYU_MERCHANT_KEY", "testkey")
    monkeypatch.setattr(Tasko, "PAYU_MERCHANT_SALT", "x" * 32)
    assert Tasko.payu_config_error() is None
    monkeypatch.setattr(Tasko, "PAYU_MERCHANT_SALT", "x" * 32 + "\n")
    assert "spaces or line breaks" in Tasko.payu_config_error()
    monkeypatch.setattr(Tasko, "PAYU_MERCHANT_SALT", "testkey")
    assert "identical" in Tasko.payu_config_error()
    monkeypatch.setattr(Tasko, "PAYU_MERCHANT_SALT", "short")
    assert "unexpected length" in Tasko.payu_config_error()
    monkeypatch.setattr(Tasko, "PAYU_MERCHANT_KEY", "x" * 32)
    monkeypatch.setattr(Tasko, "PAYU_MERCHANT_SALT", "y" * 32)
    assert Tasko.payu_config_error() is None  # 32-char key can be legitimate for some accounts


def test_public_base_url_normalization():
    for raw in (
        "https:https://taskoworkspace.com/app",
        "https://taskoworkspace.com/app",
        "taskoworkspace.com/app",
        "https://taskoworkspace.com/",
    ):
        assert Tasko.normalize_public_base_url(raw) == "https://taskoworkspace.com"
    assert Tasko.normalize_public_base_url("http://127.0.0.1:5099/app") == "http://127.0.0.1:5099"
    assert Tasko.normalize_public_base_url("") == ""


def test_www_redirects_to_apex_and_preserves_path_and_query(client):
    response = client.get("/pricing?plan=flow&coupon=NEW%20YEAR&x=1",
                          base_url="https://www.taskoworkspace.com")
    assert response.status_code == 301
    assert response.headers["Location"] == (
        "https://taskoworkspace.com/pricing?plan=flow&coupon=NEW%20YEAR&x=1")

    # POST traffic is redirected permanently too, with the query string intact.
    posted = client.post("/api/login?next=%2Fapp", base_url="https://www.taskoworkspace.com", json={})
    assert posted.status_code == 301
    assert posted.headers["Location"] == "https://taskoworkspace.com/api/login?next=%2Fapp"

    # The canonical apex must not redirect, or it would loop.
    apex = client.get("/demo?plan=flow", base_url="https://taskoworkspace.com")
    assert apex.status_code == 200

    # ProxyFix must honor Railway's forwarded host/scheme headers.
    forwarded = client.get("/demo?from=www", base_url="https://taskoworkspace.com", headers={
        "X-Forwarded-Host": "www.taskoworkspace.com",
        "X-Forwarded-Proto": "https",
    })
    assert forwarded.status_code == 301
    assert forwarded.headers["Location"] == "https://taskoworkspace.com/demo?from=www"


def test_reconcile_flow_payment_activates_a_paid_checkout(client, monkeypatch):
    ceo = signup(client, "Reconcile", "reconcile@flow.test", company_name="Reconcile Co")
    checkout = start_flow_checkout(client, ceo["token"]).get_json()["checkout"]
    txnid = checkout["txnid"]

    def fake_verify(requested):
        assert requested == txnid
        return {"status": "success", "amt": "149.00", "txnid": txnid}, None

    monkeypatch.setattr(Tasko, "verify_payu_transaction", fake_verify)
    response = client.post("/api/flow/reconcile", headers=auth(ceo["token"]))
    assert response.status_code == 200, response.data
    assert response.get_json()["activated"] is True
    flow = client.get("/api/flow/status", headers=auth(ceo["token"])).get_json()["flow"]
    assert flow["active"] is True

    # A second reconciliation is idempotent.
    again = client.post("/api/flow/reconcile", headers=auth(ceo["token"]))
    assert again.status_code == 404  # no pending row remains


def test_profile_avatar_upload_and_remove(client):
    ceo = signup(client, "Avatar", "avatar@flow.test", company_name="Avatar Co")
    buf = io.BytesIO()
    Image.new("RGB", (64, 64), (94, 106, 210)).save(buf, "PNG")
    data_url = "data:image/png;base64," + base64.b64encode(buf.getvalue()).decode("ascii")
    saved = client.post("/api/profile/avatar", headers=auth(ceo["token"]), json={"image": data_url})
    assert saved.status_code == 200, saved.data
    avatar = saved.get_json()["avatar"]
    assert avatar.startswith("data:image/jpeg;base64,")
    me = client.get("/api/data", headers=auth(ceo["token"])).get_json()["me"]
    assert me["avatar"] == avatar
    removed = client.delete("/api/profile/avatar", headers=auth(ceo["token"]))
    assert removed.status_code == 200
    assert client.get("/api/data", headers=auth(ceo["token"])).get_json()["me"]["avatar"] == ""
    assert Tasko.app.test_client().post("/api/profile/avatar", json={"image": data_url}).status_code == 401


def test_pwa_manifest_icons_and_service_worker(client):
    manifest = client.get("/manifest.webmanifest")
    assert manifest.status_code == 200
    assert "manifest+json" in manifest.content_type
    data = manifest.get_json()
    assert data["start_url"] == "/app?source=pwa"
    assert data["display"] == "standalone"
    assert any(icon["sizes"] == "512x512" for icon in data["icons"])
    service_worker = client.get("/sw.js")
    assert service_worker.status_code == 200
    assert service_worker.headers.get("Service-Worker-Allowed") == "/"
    assert b"fetch" in service_worker.data
    for path, expected in (("/icon-192.png", (192, 192)), ("/icon-512.png", (512, 512)),
                           ("/icon-180.png", (180, 180)), ("/icon-maskable-512.png", (512, 512))):
        icon = client.get(path)
        assert icon.status_code == 200, path
        with Image.open(io.BytesIO(icon.data)) as img:
            assert img.size == expected, (path, img.size)
    offline = client.get("/offline")
    assert offline.status_code == 200
    assert "You're offline" in offline.get_data(as_text=True)
    app_page = client.get("/app").get_data(as_text=True)
    assert 'rel="manifest"' in app_page
    assert 'serviceWorker.register("/sw.js")' in app_page
    assert 'id="installAppBtn"' in app_page
    assert 'id="installAppHint"' in app_page


def test_settings_sections_and_controls_are_present(client):
    page = client.get("/app").get_data(as_text=True)
    for marker in ("settingsPane-profile", "settingsPane-workspace", "settingsPane-appearance",
                   "settingsPane-notifications", "settingsPane-support", "settingsPane-account",
                   "openSettingsTab", "uploadProfilePicture", "logoutEverywhere", "settingsAvatar",
                   "settingsAccountEmail", "settings-legal-links", "deleteAccountModal",
                   "openDeleteAccountDialog", "submitDeleteAccount"):
        assert marker in page, marker


def test_sign_out_everywhere_revokes_the_session(client):
    ceo = signup(client, "Everywhere", "everywhere@flow.test", company_name="Everywhere Co")
    response = client.post("/api/logout-all", headers=auth(ceo["token"]))
    assert response.status_code == 200
    assert client.get("/api/data", headers=auth(ceo["token"])).status_code == 401


def test_employee_can_delete_their_own_account(client):
    ceo = signup(client, "Boss", "bossdel@flow.test", company_name="Delete Co")
    employee = signup(client, "Worker", "workerdel@flow.test", role="Employee",
                      company_id=str(ceo["user"]["company_id"]))
    approved = client.post("/api/admin/approve-user", headers=auth(ceo["token"]), json={
        "email": "workerdel@flow.test", "stance": "Team Member", "permissions": ["view_logs"]})
    assert approved.status_code == 200
    wrong = client.post("/api/account/delete", headers=auth(employee["token"]), json={
        "mode": "account", "confirm": "DELETE", "password": "wrong"})
    assert wrong.status_code == 401
    deleted = client.post("/api/account/delete", headers=auth(employee["token"]), json={
        "mode": "account", "confirm": "DELETE", "password": "correct-horse-battery"})
    assert deleted.status_code == 200, deleted.data
    assert client.get("/api/data", headers=auth(employee["token"])).status_code == 401
    assert client.get("/api/data", headers=auth(ceo["token"])).status_code == 200


def test_ceo_can_delete_workspace_only_with_the_exact_name(client):
    ceo = signup(client, "Owner", "ownerdel@flow.test", company_name="Delete Workspace Co")
    client.post("/api/tasks", headers=auth(ceo["token"]), json={"title": "Gone", "assigned_to": "Owner"})
    wrong = client.post("/api/account/delete", headers=auth(ceo["token"]), json={
        "mode": "workspace", "confirm": "wrong name", "password": "correct-horse-battery"})
    assert wrong.status_code == 400
    deleted = client.post("/api/account/delete", headers=auth(ceo["token"]), json={
        "mode": "workspace", "confirm": "Delete Workspace Co", "password": "correct-horse-battery"})
    assert deleted.status_code == 200, deleted.data
    with Tasko.get_db() as conn:
        assert conn.execute("SELECT COUNT(*) FROM users WHERE company_id = ?",
                            (str(ceo["user"]["company_id"]),)).fetchone()[0] == 0
        assert conn.execute("SELECT COUNT(*) FROM tasks WHERE company_id = ?",
                            (str(ceo["user"]["company_id"]),)).fetchone()[0] == 0


def test_ceo_can_delete_only_their_account_and_keep_workspace(client):
    ceo = signup(client, "Solo", "solodel@flow.test", company_name="Solo Keep Co")
    other = signup(client, "Other", "otherkeep@flow.test", role="Employee",
                   company_id=str(ceo["user"]["company_id"]))
    client.post("/api/tasks", headers=auth(ceo["token"]), json={"title": "Keep me", "assigned_to": "Solo"})
    deleted = client.post("/api/account/delete", headers=auth(ceo["token"]), json={
        "mode": "account", "confirm": "DELETE", "password": "correct-horse-battery"})
    assert deleted.status_code == 200, deleted.data
    with Tasko.get_db() as conn:
        assert conn.execute("SELECT COUNT(*) FROM tasks WHERE company_id = ?",
                            (str(ceo["user"]["company_id"]),)).fetchone()[0] == 1
        assert conn.execute("SELECT COUNT(*) FROM users WHERE company_id = ?",
                            (str(ceo["user"]["company_id"]),)).fetchone()[0] == 1


def test_account_delete_requires_authentication(client):
    assert Tasko.app.test_client().post("/api/account/delete", json={
        "mode": "account", "confirm": "DELETE", "password": "x"}).status_code == 401


def test_admin_can_grant_flow_for_thirty_days_by_workspace_id(client):
    ceo = signup(client, "Grantee", "grantee@flow.test", company_name="Grant Flow Co")
    workspace_id = str(ceo["user"]["company_id"])
    assert client.get("/admin/flow").status_code == 404
    unlock_admin(client)
    page = client.get("/admin/flow")
    assert page.status_code == 200
    assert "Enable Flow for 30 days" in page.get_data(as_text=True)
    granted = client.post("/admin/flow", data={"workspace_id": workspace_id})
    assert granted.status_code == 200, granted.data
    body = granted.get_data(as_text=True)
    assert "Flow enabled for Grant Flow Co" in body
    flow = client.get("/api/flow/status", headers=auth(ceo["token"])).get_json()["flow"]
    assert flow["active"] is True
    assert abs(int(flow["plan_expires_at"] or 0) - (int(time.time()) + 30 * 86400)) < 120
    assert client.post("/admin/flow", data={"workspace_id": "does-not-exist"}).status_code == 200
    with Tasko.get_db() as conn:
        action = conn.execute(
            "SELECT action FROM history WHERE company_id = ? ORDER BY id DESC LIMIT 1",
            (workspace_id,)
        ).fetchone()["action"]
    assert "Admin granted 30 days of Flow" in action


def test_reused_or_near_duplicate_proof_photo_is_rejected(client, monkeypatch):
    monkeypatch.setattr(Tasko, "client", _fake_gemini())
    employee, task_id, image = _employee_task(client, "Dup")
    company_id = str(employee["user"]["company_id"])
    with Tasko.get_db() as conn:
        conn.execute(
            "INSERT INTO tasks (title, description, assigned_to, deadline, priority, status, company_id) "
            "VALUES (?, ?, ?, ?, ?, 'Pending', ?)",
            ("Second desk task", "Photo of the clean desk", employee["user"]["name"], "", "Medium", company_id)
        )
        second_task_id = conn.execute(
            "SELECT id FROM tasks WHERE company_id = ? AND title = 'Second desk task'", (company_id,)
        ).fetchone()["id"]
    first = client.post("/api/tasks/verify-proof", headers=auth(employee["token"]),
                        json={"task_id": task_id, "image": image})
    assert first.status_code == 200, first.get_json()
    reused = client.post("/api/tasks/verify-proof", headers=auth(employee["token"]),
                         json={"task_id": second_task_id, "image": image})
    assert reused.status_code == 400
    assert "already submitted" in reused.get_json()["error"]


def test_approval_cannot_exceed_the_people_limit(client):
    ceo = signup(client, "CapCEO", "capceo@flow.test", company_name="Cap Co", company_size=2)
    company_id = str(ceo["user"]["company_id"])
    signup(client, "One", "one@cap.test", role="Employee", company_id=company_id)
    approved_one = client.post("/api/admin/approve-user", headers=auth(ceo["token"]), json={
        "email": "one@cap.test", "stance": "Team Member", "permissions": []})
    assert approved_one.status_code == 200
    with Tasko.get_db() as conn:
        conn.execute(
            "INSERT INTO users (email,name,password_hash,role,status,stance,permissions,company_id,company_name) "
            "VALUES (?,?,?,?,?,?,?,?,?)",
            ("two@cap.test", "Two", "x", "Employee", "Pending", "Team Member", "[]",
             company_id, "Cap Co")
        )
    blocked = client.post("/api/admin/approve-user", headers=auth(ceo["token"]), json={
        "email": "two@cap.test", "stance": "Team Member", "permissions": []})
    assert blocked.status_code == 409
    assert "Workspace is full" in blocked.get_json()["error"]


def test_proof_routes_are_workspace_scoped_and_kicked_tokens_die(client):
    first = signup(client, "FirstOwner", "firstowner@flow.test", company_name="First Co")
    second = signup(client, "SecondOwner", "secondowner@flow.test", company_name="Second Co")
    client.post("/api/tasks", headers=auth(first["token"]), json={
        "title": "Private task", "assigned_to": "FirstOwner"})
    with Tasko.get_db() as conn:
        task_id = conn.execute("SELECT id FROM tasks WHERE title = 'Private task'").fetchone()["id"]
    buf = io.BytesIO()
    Image.new("RGB", (32, 32), "orange").save(buf, "JPEG")
    image = base64.b64encode(buf.getvalue()).decode()
    assert client.get(f"/api/tasks/proof/{task_id}", headers=auth(second["token"])).status_code == 404
    assert client.post("/api/tasks/verify-proof", headers=auth(second["token"]), json={
        "task_id": task_id, "image": image}).status_code == 404

    employee = signup(client, "Kicked", "kicked@first.test", role="Employee",
                      company_id=str(first["user"]["company_id"]))
    assert client.post("/api/admin/approve-user", headers=auth(first["token"]), json={
        "email": "kicked@first.test", "stance": "Team Member", "permissions": []}).status_code == 200
    assert client.post("/api/admin/kick-employee", headers=auth(first["token"]), json={
        "email": "kicked@first.test"}).status_code == 200
    assert client.get("/api/data", headers=auth(employee["token"])).status_code == 403
    assert client.get("/api/tasks/proof/%d" % task_id, headers=auth(employee["token"])).status_code == 403
    demo = client.get("/demo").get_data(as_text=True)
    assert "/api/" not in demo


def test_existing_proof_files_are_backfilled_into_the_fingerprint_table(client, monkeypatch):
    monkeypatch.setattr(Tasko, "client", _fake_gemini())
    employee, task_id, image = _employee_task(client, "Backfill")
    response = client.post("/api/tasks/verify-proof", headers=auth(employee["token"]),
                           json={"task_id": task_id, "image": image})
    assert response.status_code == 200, response.get_json()
    company_id = str(employee["user"]["company_id"])
    with Tasko.get_db() as conn:
        conn.execute("DELETE FROM proof_fingerprints WHERE company_id = ?", (company_id,))
    Tasko.backfill_proof_fingerprints()
    with Tasko.get_db() as conn:
        row = conn.execute("SELECT sha256, phash FROM proof_fingerprints WHERE task_id = ?",
                           (task_id,)).fetchone()
    assert row and len(row["sha256"]) == 64 and row["phash"]


def test_chat_channels_dms_mentions_and_file_sharing(client):
    ceo = signup(client, "Boss", "boss@channels.test", company_name="Channels Co")
    company_id = str(ceo["user"]["company_id"])
    employee = signup(client, "Mina", "mina@channels.test", role="Employee", company_id=company_id)
    outsider = signup(client, "Omar", "omar@channels.test", role="Employee", company_id=company_id)
    for email in ("mina@channels.test", "omar@channels.test"):
        assert client.post("/api/admin/approve-user", headers=auth(ceo["token"]), json={
            "email": email, "stance": "Team Member", "permissions": []}).status_code == 200
    enable_flow(client, ceo["token"])
    enable_flow(client, employee["token"])
    enable_flow(client, outsider["token"])

    listed = client.get("/api/chat/channels", headers=auth(employee["token"]))
    assert listed.status_code == 200
    assert any(c["name"] == "general" for c in listed.get_json()["channels"])
    created = client.post("/api/chat/channels", headers=auth(ceo["token"]), json={"name": "Ops"})
    assert created.status_code == 200
    channel_id = created.get_json()["channel_id"]
    sent = client.post("/api/chat", headers=auth(employee["token"]), json={
        "channel_id": channel_id, "text": "@Boss stock check done"})
    assert sent.status_code == 200, sent.get_json()
    messages = client.get(f"/api/chat?channel_id={channel_id}", headers=auth(ceo["token"])).get_json()["messages"]
    assert messages[0]["text"] == "@Boss stock check done"
    assert ceo["user"]["email"] in messages[0]["mentions"]
    assert messages[0]["mentioned_me"] is True

    dm = client.post("/api/chat/dms", headers=auth(ceo["token"]), json={"email": "mina@channels.test"})
    assert dm.status_code == 200
    dm_id = dm.get_json()["channel_id"]
    dms = client.get("/api/chat/channels", headers=auth(employee["token"])).get_json()["dms"]
    assert any(d["id"] == dm_id and d["peer_name"] == "Boss" for d in dms)
    assert client.get(f"/api/chat?channel_id={dm_id}", headers=auth(employee["token"])).status_code == 200
    assert client.get(f"/api/chat?channel_id={dm_id}", headers=auth(outsider["token"])).status_code == 404
    assert client.post("/api/chat", headers=auth(ceo["token"]), json={
        "channel_id": dm_id, "text": "DM to Mina"}).status_code == 200

    upload = client.post("/api/chat/files", headers=auth(ceo["token"]),
                         data={"channel_id": str(channel_id),
                               "file": (io.BytesIO(b"stock photo notes"), "ops-notes.txt")},
                         content_type="multipart/form-data")
    assert upload.status_code == 200, upload.get_json()
    file_id = upload.get_json()["file_id"]
    download = client.get(f"/api/files/{file_id}", headers=auth(employee["token"]))
    assert download.status_code == 200
    assert download.data == b"stock photo notes"
    assert "attachment" in download.headers.get("Content-Disposition", "")
    files = client.get(f"/api/chat/files?channel_id={channel_id}", headers=auth(ceo["token"])).get_json()["files"]
    assert files[0]["original_name"] == "ops-notes.txt"
    private_upload = client.post("/api/chat/files", headers=auth(ceo["token"]),
                                 data={"channel_id": str(dm_id),
                                       "file": (io.BytesIO(b"private dm file"), "dm.txt")},
                                 content_type="multipart/form-data")
    assert private_upload.status_code == 200
    private_file_id = private_upload.get_json()["file_id"]
    assert client.get(f"/api/files/{private_file_id}", headers=auth(employee["token"])).status_code == 200
    assert client.get(f"/api/files/{private_file_id}", headers=auth(outsider["token"])).status_code == 404


def test_task_comments_and_hr_attendance_leave(client):
    employee, task_id, _image = _employee_task(client, "HR")
    ceo_token = None
    with Tasko.get_db() as conn:
        company_id = str(conn.execute("SELECT company_id FROM users WHERE email = ?",
                                      (employee["user"]["email"],)).fetchone()["company_id"])
        ceo_email = conn.execute("SELECT email FROM users WHERE company_id = ? AND role = 'CEO'",
                                 (company_id,)).fetchone()["email"]
    # The helper creates both accounts; log in as the CEO to review leave and read comments.
    ceo = client.post("/api/login", json={"email": ceo_email, "password": "correct-horse-battery",
                                           "company_id": company_id}).get_json()
    ceo_token = ceo["token"]

    posted = client.post(f"/api/tasks/{task_id}/comments", headers=auth(employee["token"]),
                         json={"body": "Shelf labels need a second pass."})
    assert posted.status_code == 200
    comments = client.get(f"/api/tasks/{task_id}/comments", headers=auth(ceo_token)).get_json()["comments"]
    assert comments[0]["body"] == "Shelf labels need a second pass."
    assert comments[0]["author_name"] == employee["user"]["name"]

    checked_in = client.post("/api/hr/attendance/check-in", headers=auth(employee["token"]), json={})
    assert checked_in.status_code == 200
    assert client.post("/api/hr/attendance/check-in", headers=auth(employee["token"]), json={}).status_code == 409
    checked_out = client.post("/api/hr/attendance/check-out", headers=auth(employee["token"]), json={})
    assert checked_out.status_code == 200
    assert client.post("/api/hr/attendance/check-out", headers=auth(employee["token"]), json={}).status_code == 409

    today = Tasko.now_local().date()
    leave = client.post("/api/hr/leave", headers=auth(employee["token"]), json={
        "leave_type": "Annual leave", "start_date": str(today + datetime.timedelta(days=1)),
        "end_date": str(today + datetime.timedelta(days=2)), "reason": "Family event"})
    assert leave.status_code == 200, leave.get_json()
    overlap = client.post("/api/hr/leave", headers=auth(employee["token"]), json={
        "leave_type": "Annual leave", "start_date": str(today + datetime.timedelta(days=2)),
        "end_date": str(today + datetime.timedelta(days=3)), "reason": "Overlap"})
    assert overlap.status_code == 409
    with Tasko.get_db() as conn:
        leave_id = conn.execute("SELECT id FROM leave_requests WHERE user_email = ?",
                                (employee["user"]["email"],)).fetchone()["id"]
    assert client.post(f"/api/hr/leave/{leave_id}/review", headers=auth(employee["token"]),
                       json={"status": "Approved"}).status_code == 403
    approved = client.post(f"/api/hr/leave/{leave_id}/review", headers=auth(ceo_token),
                           json={"status": "Approved"})
    assert approved.status_code == 200
    overview = client.get("/api/hr", headers=auth(employee["token"])).get_json()
    assert overview["my_leaves"][0]["status"] == "Approved"
    assert overview["today_attendance"]["check_in_at"]
    assert overview["can_manage"] is False
    assert overview["pending_leaves"] == []

    # Alternative ISO formats are normalized before the overlap check and storage.
    compact_start = (today + datetime.timedelta(days=10)).strftime("%Y%m%d")
    compact_end = (today + datetime.timedelta(days=11)).strftime("%Y%m%d")
    compact_leave = client.post("/api/hr/leave", headers=auth(employee["token"]), json={
        "leave_type": "Personal leave", "start_date": compact_start,
        "end_date": compact_end, "reason": "Compressed date"})
    assert compact_leave.status_code == 200, compact_leave.get_json()
    with Tasko.get_db() as conn:
        stored = conn.execute(
            "SELECT start_date, end_date FROM leave_requests WHERE user_email = ? "
            "AND reason = 'Compressed date'", (employee["user"]["email"],)
        ).fetchone()
    assert stored["start_date"] == (today + datetime.timedelta(days=10)).isoformat()
    assert stored["end_date"] == (today + datetime.timedelta(days=11)).isoformat()
    overlapping_leave = client.post("/api/hr/leave", headers=auth(employee["token"]), json={
        "leave_type": "Personal leave",
        "start_date": str(today + datetime.timedelta(days=11)),
        "end_date": str(today + datetime.timedelta(days=12)), "reason": "Overlap"})
    assert overlapping_leave.status_code == 409


def test_reassigning_a_completed_task_clears_proof_and_ai(client, monkeypatch):
    monkeypatch.setattr(Tasko, "client", _fake_gemini())
    employee, task_id, image = _employee_task(client, "Reassign")
    company_id = str(employee["user"]["company_id"])
    submitted = client.post("/api/tasks/verify-proof", headers=auth(employee["token"]),
                            json={"task_id": task_id, "image": image})
    assert submitted.status_code == 200, submitted.get_json()
    with Tasko.get_db() as conn:
        completed = conn.execute("SELECT * FROM tasks WHERE id = ?", (task_id,)).fetchone()
        ceo = conn.execute("SELECT email, name FROM users WHERE company_id = ? AND role = 'CEO'",
                           (company_id,)).fetchone()
    assert completed["status"] == "Completed"
    old_proof_path = os.path.join(Tasko.PROOFS_DIR, os.path.basename(completed["proof_path"]))
    assert os.path.exists(old_proof_path)
    login = client.post("/api/login", json={
        "email": ceo["email"], "password": "correct-horse-battery", "company_id": company_id})
    ceo_token = login.get_json()["token"]
    edited = client.post("/api/tasks/update", headers=auth(ceo_token), json={
        "task_id": task_id, "title": "Clean the desk", "description": "Photo of the clean desk",
        "assigned_to": ceo["name"], "deadline": "", "priority": "High"})
    assert edited.status_code == 200, edited.get_json()
    with Tasko.get_db() as conn:
        reset = conn.execute("SELECT * FROM tasks WHERE id = ?", (task_id,)).fetchone()
    assert reset["assigned_to"] == ceo["name"]
    assert reset["status"] == "Pending"
    assert reset["proof_path"] == ""
    assert reset["completed_at"] == ""
    assert reset["ai_comment"] == ""
    assert reset["ai_needs_review"] == 0
    assert not os.path.exists(old_proof_path)


def test_public_stats_switch_from_simulated_to_real(client, monkeypatch):
    with Tasko.get_db() as conn:
        total = conn.execute("SELECT COUNT(*) FROM users").fetchone()[0]
    monkeypatch.setattr(Tasko, "REAL_STATISTICS_THRESHOLD", 10**9)
    simulated = client.get("/api/public-stats").get_json()
    assert simulated["simulated"] is True
    assert simulated["registered"] is None
    assert simulated["simulation"]["registered_min"] < simulated["simulation"]["registered_max"]
    monkeypatch.setattr(Tasko, "REAL_STATISTICS_THRESHOLD", 0)
    real = client.get("/api/public-stats").get_json()
    assert real["simulated"] is False
    assert real["registered"] == total
    assert real["countries"] >= 0


def test_scheduled_operation_generates_once_and_notifies(client):
    ceo = signup(client, "SchedBoss", "schedboss@ops.test", company_name="Sched Co")
    company_id = str(ceo["user"]["company_id"])
    employee = signup(client, "SchedWorker", "schedworker@ops.test", role="Employee",
                      company_id=company_id)
    assert client.post("/api/admin/approve-user", headers=auth(ceo["token"]), json={
        "email": "schedworker@ops.test", "stance": "Ops", "permissions": []}).status_code == 200
    today = Tasko.now_local().date().isoformat()
    created = client.post("/api/scheduled-operations", headers=auth(ceo["token"]), json={
        "title": "Open the office", "description": "Unlock the shutters",
        "assigned_to": "schedworker@ops.test", "priority": "High",
        "schedule_kind": "once", "start_date": today, "run_time": "00:01",
        "timezone": "Asia/Kolkata", "duration_minutes": 15, "notification": True})
    assert created.status_code == 200, created.get_json()
    with Tasko.get_db() as conn:
        row = conn.execute("SELECT * FROM scheduled_operations WHERE id = ?",
                           (created.get_json()["id"],)).fetchone()
    processed = Tasko.run_due_scheduled_operations(now_ts=row["next_run_at"] + 1)
    assert processed >= 1
    with Tasko.get_db() as conn:
        tasks = conn.execute("SELECT * FROM tasks WHERE company_id = ? AND title = 'Open the office'",
                             (company_id,)).fetchall()
        notices = conn.execute("SELECT * FROM system_notifications WHERE company_id = ? AND recipient_email = ?",
                               (company_id, "schedworker@ops.test")).fetchall()
    assert len(tasks) == 1
    assert tasks[0]["assigned_to"] == "SchedWorker"
    assert len(notices) == 1
    Tasko.run_due_scheduled_operations(now_ts=row["next_run_at"] + 5)
    with Tasko.get_db() as conn:
        again = conn.execute("SELECT COUNT(*) FROM tasks WHERE company_id = ? AND title = 'Open the office'",
                             (company_id,)).fetchone()[0]
    assert again == 1


def test_overflowed_date_is_rejected_cleanly(client):
    ceo = signup(client, "DateBoss", "dateboss@ops.test", company_name="Date Co")
    body = {"title": "Bad date sample", "description": "", "assigned_to": ceo["user"]["email"],
            "priority": "Medium", "schedule_kind": "once", "start_date": "275760-03-13",
            "run_time": "09:00", "timezone": "Asia/Kolkata", "duration_minutes": 15, "notification": True}
    bad_schedule = client.post("/api/scheduled-operations", headers=auth(ceo["token"]), json=body)
    assert bad_schedule.status_code == 400
    assert "valid calendar date" in bad_schedule.get_json()["error"]
    bad_workflow = client.post("/api/workflows", headers=auth(ceo["token"]), json={
        "name": "Bad date workflow", "assigned_to": ceo["user"]["email"], "start_date": "275760-03-13",
        "run_time": "09:00", "timezone": "Asia/Kolkata", "schedule_kind": "once",
        "steps": [{"title": "Step one", "description": "", "priority": "Medium", "duration_minutes": 15}]})
    assert bad_workflow.status_code == 400
    assert "valid calendar date" in bad_workflow.get_json()["error"]


def test_sequential_workflow_unlocks_on_accepted_proof(client, monkeypatch):
    class WorkflowParsed:
        def model_dump(self):
            return {"passed": True, "reason": "The photo shows the completed step.",
                    "observations": "The required work is visible.", "confidence": 0.95,
                    "needs_review": False}

    class WorkflowResponse:
        parsed = WorkflowParsed()

    class WorkflowModels:
        def generate_content(self, **_kwargs):
            return WorkflowResponse()

    class WorkflowClient:
        models = WorkflowModels()

    monkeypatch.setattr(Tasko, "client", WorkflowClient())
    ceo = signup(client, "FlowBoss", "flowboss@wf.test", company_name="WF Co")
    company_id = str(ceo["user"]["company_id"])
    employee = signup(client, "FlowWorker", "flowworker@wf.test", role="Employee", company_id=company_id)
    assert client.post("/api/admin/approve-user", headers=auth(ceo["token"]), json={
        "email": "flowworker@wf.test", "stance": "Ops", "permissions": []}).status_code == 200
    today = Tasko.now_local().date().isoformat()
    created = client.post("/api/workflows", headers=auth(ceo["token"]), json={
        "name": "Office Opening Workflow", "assigned_to": "flowworker@wf.test",
        "start_date": today, "run_time": "00:01", "timezone": "Asia/Kolkata",
        "schedule_kind": "once", "steps": [
            {"title": "Arrive at office", "description": "Photo at entrance", "priority": "High", "duration_minutes": 15},
            {"title": "Unlock main entrance", "description": "Photo of open door", "priority": "High", "duration_minutes": 15},
        ]})
    assert created.status_code == 200, created.get_json()
    with Tasko.get_db() as conn:
        wf = conn.execute("SELECT * FROM workflows WHERE id = ?", (created.get_json()["id"],)).fetchone()
    Tasko.start_due_workflows(now_ts=wf["next_run_at"] + 1)
    with Tasko.get_db() as conn:
        tasks = conn.execute("SELECT * FROM tasks WHERE company_id = ? AND workflow_id = ?",
                             (company_id, wf["id"])).fetchall()
    assert len(tasks) == 1
    assert tasks[0]["title"] == "Arrive at office"
    # Complete the active step through proof verification; the next step unlocks.
    image_buf = io.BytesIO()
    Image.new("RGB", (40, 40), "green").save(image_buf, format="JPEG")
    image = base64.b64encode(image_buf.getvalue()).decode()
    verified = client.post("/api/tasks/verify-proof", headers=auth(employee["token"]),
                           json={"task_id": tasks[0]["id"], "image": image})
    assert verified.status_code == 200, verified.get_json()
    with Tasko.get_db() as conn:
        next_tasks = conn.execute("SELECT * FROM tasks WHERE company_id = ? AND workflow_id = ? ORDER BY id",
                                  (company_id, wf["id"])).fetchall()
    assert [t["title"] for t in next_tasks] == ["Arrive at office", "Unlock main entrance"]
    assert next_tasks[1]["status"] == "Pending"


def test_http_only_cookie_session_and_logout(client):
    ceo = signup(client, "Cookie", "cookie@flow.test", company_name="Cookie Co")
    login = client.post("/api/login", json={
        "email": "cookie@flow.test",
        "password": "correct-horse-battery",
        "company_id": str(ceo["user"]["company_id"]),
    })
    assert login.status_code == 200
    cookie_header = login.headers.get("Set-Cookie", "")
    assert Tasko.SESSION_COOKIE_NAME in cookie_header
    assert "HttpOnly" in cookie_header
    assert "SameSite=Lax" in cookie_header
    cookie = client.get_cookie(Tasko.SESSION_COOKIE_NAME)
    assert cookie is not None

    fresh = Tasko.app.test_client()
    fresh.set_cookie(Tasko.SESSION_COOKIE_NAME, cookie.value)
    assert fresh.get("/api/data").status_code == 200
    assert fresh.post("/api/logout").status_code == 200
    assert fresh.get("/api/data").status_code == 401


def test_data_supports_etag_revalidation(client):
    ceo = signup(client, "Etag", "etag@flow.test", company_name="Etag Co")
    first = client.get("/api/data", headers=auth(ceo["token"]))
    assert first.status_code == 200
    etag = first.headers["ETag"]
    cached = client.get("/api/data", headers={**auth(ceo["token"]), "If-None-Match": etag})
    assert cached.status_code == 304
    assert cached.headers["ETag"] == etag


def test_tenant_isolation_and_login_rules(client):
    first = signup(client, "Cara", "cara@one.test", company_name="One")
    second = signup(client, "Dan", "dan@two.test", company_name="Two")

    task = client.post("/api/tasks", headers=auth(first["token"]), json={
        "title": "Secret task", "assigned_to": "Cara",
    }).get_json()

    with Tasko.get_db() as conn:
        task_id = conn.execute("SELECT id FROM tasks WHERE title = 'Secret task'").fetchone()["id"]

    assert client.get("/api/data", headers=auth(second["token"])).get_json()["tasks"] == []
    assert client.post("/api/tasks/delete", headers=auth(second["token"]),
                       json={"task_id": task_id}).status_code == 404

    wrong_workspace = client.post("/api/login", json={
        "email": "cara@one.test",
        "password": "correct-horse-battery",
        "company_id": str(second["user"]["company_id"]),
    })
    assert wrong_workspace.status_code == 401

    right_workspace = client.post("/api/login", json={
        "email": "cara@one.test",
        "password": "correct-horse-battery",
        "company_id": str(first["user"]["company_id"]),
    })
    assert right_workspace.status_code == 200


def test_ceo_login_without_workspace_id_and_employee_workspace_step(client):
    ceo = signup(client, "NoId Boss", "noidboss@login.test", company_name="No ID Workspace")
    ceo_login = client.post("/api/login", json={
        "email": "noidboss@login.test", "password": "correct-horse-battery",
    })
    assert ceo_login.status_code == 200
    assert ceo_login.get_json()["user"]["role"] == "CEO"

    company_id = str(ceo["user"]["company_id"])
    signup(client, "Needs ID", "needsid@login.test", role="Employee", company_id=company_id)
    employee_login = client.post("/api/login", json={
        "email": "needsid@login.test", "password": "correct-horse-battery",
    })
    assert employee_login.status_code == 400
    assert employee_login.get_json()["workspace_id_required"] is True
    employee_with_id = client.post("/api/login", json={
        "email": "needsid@login.test", "password": "correct-horse-battery", "company_id": company_id,
    })
    assert employee_with_id.status_code == 200


def test_assignee_browser_timezone_drives_schedule(client):
    ceo = signup(client, "Tz Boss", "tzboss@tz.test", company_name="Timezone Workspace")
    company_id = str(ceo["user"]["company_id"])
    employee = signup(client, "Tz Worker", "tzworker@tz.test", role="Employee", company_id=company_id)
    assert client.post("/api/admin/approve-user", headers=auth(ceo["token"]), json={
        "email": "tzworker@tz.test", "stance": "Ops", "permissions": []}).status_code == 200
    assert client.post("/api/profile/timezone", headers=auth(employee["token"]),
                       json={"timezone": "America/New_York"}).status_code == 200
    today = Tasko.now_local().date().isoformat()
    created = client.post("/api/scheduled-operations", headers=auth(ceo["token"]), json={
        "title": "Timezone test task", "description": "Uses the assignee's clock",
        "assigned_to": "tzworker@tz.test", "priority": "Medium", "schedule_kind": "custom",
        "start_date": today, "run_time": "09:00", "timezone": "Asia/Kolkata",
        "weekdays": [0, 2, 4], "duration_minutes": 15, "notification": True})
    assert created.status_code == 200, created.get_json()
    with Tasko.get_db() as conn:
        row = conn.execute("SELECT * FROM scheduled_operations WHERE id = ?",
                           (created.get_json()["id"],)).fetchone()
    assert row["timezone"] == "America/New_York"
    assert row["weekdays"] == "0,2,4"
    assert client.post("/api/profile/timezone", headers=auth(employee["token"]),
                       json={"timezone": "America/Chicago"}).status_code == 200
    with Tasko.get_db() as conn:
        changed = conn.execute("SELECT timezone FROM scheduled_operations WHERE id = ?",
                               (created.get_json()["id"],)).fetchone()
    assert changed["timezone"] == "America/Chicago"


def test_role_editing_permissions(client):
    ceo = signup(client, "Fay", "fay@roles.test", company_name="Roles")
    company_id = str(ceo["user"]["company_id"])
    enable_flow(client, ceo["token"])

    signup(client, "Gus", "gus@roles.test", role="Employee", company_id=company_id)
    client.post("/api/admin/approve-user", headers=auth(ceo["token"]), json={
        "email": "gus@roles.test",
        "stance": "Team Member",
        "permissions": ["assign_tasks"],
    })

    updated = client.post("/api/admin/update-employee", headers=auth(ceo["token"]), json={
        "email": "gus@roles.test",
        "stance": "Shift Lead",
        "permissions": ["assign_tasks", "view_logs"],
    })
    assert updated.status_code == 200

    employees = client.get("/api/admin/employees-list", headers=auth(ceo["token"])).get_json()["employees"]
    gus = next(e for e in employees if e["email"] == "gus@roles.test")
    assert gus["stance"] == "Shift Lead"
    assert set(gus["permissions"]) == {"assign_tasks", "view_logs"}

    kicked = client.post("/api/admin/kick-employee", headers=auth(ceo["token"]),
                         json={"email": "gus@roles.test"})
    assert kicked.status_code == 200
    login = client.post("/api/login", json={
        "email": "gus@roles.test",
        "password": "correct-horse-battery",
        "company_id": company_id,
    })
    assert login.status_code == 403


def test_proof_endpoint_requires_a_stored_image(client):
    ceo = signup(client, "Hal", "hal@proof.test", company_name="Proof")
    task = client.post("/api/tasks", headers=auth(ceo["token"]), json={
        "title": "Clean desk", "assigned_to": "Hal",
    })
    assert task.status_code == 200
    with Tasko.get_db() as conn:
        task_id = conn.execute("SELECT id FROM tasks WHERE title = 'Clean desk'").fetchone()["id"]

    response = client.get(f"/api/tasks/proof/{task_id}", headers=auth(ceo["token"]))
    assert response.status_code == 404

    # No Gemini key is configured in tests, so proof submission must fail cleanly.
    response = client.post("/api/tasks/verify-proof", headers=auth(ceo["token"]), json={
        "task_id": task_id, "image": "aGVsbG8=",
    })
    assert response.status_code == 400


def test_routines_complete_and_delete(client):
    ceo = signup(client, "Ivy", "ivy@routines.test", company_name="Routines")
    enable_flow(client, ceo["token"])
    created = client.post("/api/routines", headers=auth(ceo["token"]), json={
        "title": "Morning check", "assigned_to": "Ivy",
    })
    assert created.status_code == 200

    routines = client.get("/api/data", headers=auth(ceo["token"])).get_json()["routines"]
    assert len(routines) == 1
    routine = routines[0]
    assert routine["today_status"] == "Pending"

    done = client.post("/api/routines/complete", headers=auth(ceo["token"]),
                       json={"routine_id": routine["id"]})
    assert done.status_code == 200
    routines = client.get("/api/data", headers=auth(ceo["token"])).get_json()["routines"]
    assert routines[0]["today_status"] == "Completed"

    deleted = client.post("/api/routines/delete", headers=auth(ceo["token"]),
                          json={"routine_id": routine["id"]})
    assert deleted.status_code == 200
    assert client.get("/api/data", headers=auth(ceo["token"])).get_json()["routines"] == []


def test_chat_incremental_polling(client):
    ceo = signup(client, "Jo", "jo@chat.test", company_name="Chat")
    enable_flow(client, ceo["token"])
    headers = auth(ceo["token"])

    assert client.get("/api/chat", headers=headers).get_json()["messages"] == []
    assert client.post("/api/chat", headers=headers, json={"text": "hello"}).status_code == 200
    assert client.post("/api/chat", headers=headers, json={"text": "again"}).status_code == 200

    first = client.get("/api/chat", headers=headers).get_json()
    assert [m["text"] for m in first["messages"]] == ["hello", "again"]
    assert first["last_id"] == first["messages"][-1]["id"]

    newer = client.get(f"/api/chat?after={first['last_id']}", headers=headers).get_json()
    assert newer["messages"] == []

    client.post("/api/chat", headers=headers, json={"text": "third"})
    newer = client.get(f"/api/chat?after={first['last_id']}", headers=headers).get_json()
    assert [m["text"] for m in newer["messages"]] == ["third"]


def test_proof_is_verified_and_stored(client, monkeypatch):
    import base64
    import io

    from PIL import Image

    class FakeParsed:
        def model_dump(self):
            return {"passed": True, "reason": "The photo clearly shows the completed work."}

    class FakeResponse:
        parsed = FakeParsed()

    class FakeModels:
        def generate_content(self, **_kwargs):
            return FakeResponse()

    class FakeClient:
        models = FakeModels()

    monkeypatch.setattr(Tasko, "client", FakeClient())

    ceo = signup(client, "Kim", "kim@aiproof.test", company_name="AI Proof")
    client.post("/api/tasks", headers=auth(ceo["token"]), json={
        "title": "Water the plants",
        "description": "Photo of the watered plants",
        "assigned_to": "Kim",
    })
    with Tasko.get_db() as conn:
        task_id = conn.execute("SELECT id FROM tasks WHERE title = 'Water the plants'").fetchone()["id"]

    buffer = io.BytesIO()
    Image.new("RGB", (20, 20), "green").save(buffer, format="PNG")
    image = base64.b64encode(buffer.getvalue()).decode()

    result = client.post("/api/tasks/verify-proof", headers=auth(ceo["token"]), json={
        "task_id": task_id, "image": image, "mime_type": "image/png",
    })
    assert result.status_code == 200, result.get_json()
    assert result.get_json()["status"] == "Completed"

    tasks = client.get("/api/data", headers=auth(ceo["token"])).get_json()["tasks"]
    task = next(t for t in tasks if t["id"] == task_id)
    assert task["status"] == "Completed"
    assert task["proof_path"]

    proof = client.get(f"/api/tasks/proof/{task_id}", headers=auth(ceo["token"]))
    assert proof.status_code == 200
    assert proof.mimetype == "image/png"

    # A completed task cannot be submitted again.
    again = client.post("/api/tasks/verify-proof", headers=auth(ceo["token"]), json={
        "task_id": task_id, "image": image,
    })
    assert again.status_code == 400

    assert client.post("/api/tasks/delete", headers=auth(ceo["token"]),
                       json={"task_id": task_id}).status_code == 200
    assert not os.path.exists(os.path.join(Tasko.PROOFS_DIR, task["proof_path"]))


def test_csp_allows_inline_app_scripts(client):
    response = client.get("/app")
    csp = response.headers.get("Content-Security-Policy", "")
    # The whole UI is inline JS + inline onclick handlers, so blocking inline
    # scripts silently breaks every button (including the login form).
    assert "script-src" in csp
    assert "'unsafe-inline'" in csp


def test_documentation_download(client):
    response = client.get("/documentation")
    assert response.status_code == 200
    assert response.mimetype == (
        "application/vnd.openxmlformats-officedocument.wordprocessingml.document"
    )
    assert "attachment" in response.headers.get("Content-Disposition", "")


def _employee_task(client, suffix):
    """Create a workspace with one approved employee and one task assigned to them."""
    import base64
    import io

    from PIL import Image

    ceo = signup(client, f"Boss{suffix}", f"boss{suffix}@aiemp.test", company_name=f"AI Emp {suffix}")
    company_id = str(ceo["user"]["company_id"])
    employee = signup(client, f"Worker{suffix}", f"worker{suffix}@aiemp.test", role="Employee",
                      company_name="", company_id=company_id)
    client.post("/api/admin/approve-user", headers=auth(ceo["token"]), json={
        "email": f"worker{suffix}@aiemp.test", "stance": "Ops", "permissions": [],
    })
    client.post("/api/tasks", headers=auth(ceo["token"]), json={
        "title": "Clean the desk",
        "description": "Photo of the clean desk",
        "assigned_to": f"Worker{suffix}",
        "priority": "High",
    })
    tasks = client.get("/api/data", headers=auth(employee["token"])).get_json()["tasks"]
    assert len(tasks) == 1
    buffer = io.BytesIO()
    Image.new("RGB", (40, 40), "white").save(buffer, format="JPEG")
    image = base64.b64encode(buffer.getvalue()).decode()
    return employee, tasks[0]["id"], image


def test_assigner_controls_ai_verification(client):
    ceo = signup(client, "AI Assigner", "aiassigner@aitoggle.test", company_name="AI Toggle Co")
    company_id = str(ceo["user"]["company_id"])
    employee = signup(client, "AI Worker", "aiworker@aitoggle.test", role="Employee",
                      company_id=company_id)
    assert client.post("/api/admin/approve-user", headers=auth(ceo["token"]), json={
        "email": "aiworker@aitoggle.test", "stance": "Ops", "permissions": []}).status_code == 200
    created = client.post("/api/tasks", headers=auth(ceo["token"]), json={
        "title": "AI toggle task", "description": "Photo of the clean desk",
        "assigned_to": "AI Worker", "priority": "High", "ai_verification": True})
    assert created.status_code == 200
    tasks = client.get("/api/data", headers=auth(employee["token"])).get_json()["tasks"]
    task_id = tasks[0]["id"]
    assert tasks[0]["ai_verification"] == 1
    no_ai = client.post("/api/tasks", headers=auth(ceo["token"]), json={
        "title": "Manual-only task", "description": "No AI at assignment time",
        "assigned_to": "AI Worker", "priority": "Medium", "ai_verification": False})
    assert no_ai.status_code == 200
    all_tasks = client.get("/api/data", headers=auth(employee["token"])).get_json()["tasks"]
    manual_task = next(t for t in all_tasks if t["title"] == "Manual-only task")
    assert manual_task["ai_verification"] == 0

    # The assignee cannot change the assigner's verification choice.
    denied = client.post("/api/tasks/ai-verification", headers=auth(employee["token"]), json={
        "task_id": task_id, "enabled": False})
    assert denied.status_code == 403

    # Sequential workflow steps must keep AI verification enabled.
    with Tasko.get_db() as conn:
        conn.execute("UPDATE tasks SET workflow_id = 999 WHERE id = ?", (task_id,))
    blocked = client.post("/api/tasks/ai-verification", headers=auth(ceo["token"]), json={
        "task_id": task_id, "enabled": False})
    assert blocked.status_code == 409
    with Tasko.get_db() as conn:
        conn.execute("UPDATE tasks SET workflow_id = NULL WHERE id = ?", (task_id,))

    disabled = client.post("/api/tasks/ai-verification", headers=auth(ceo["token"]), json={
        "task_id": task_id, "enabled": False})
    assert disabled.status_code == 200
    completed = client.post("/api/tasks/complete-manually", headers=auth(employee["token"]),
                            json={"task_id": task_id})
    assert completed.status_code == 200
    task = next(t for t in client.get("/api/data", headers=auth(employee["token"])).get_json()["tasks"]
                if t["id"] == task_id)
    assert task["status"] == "Completed"
    assert "without AI verification" in task["ai_comment"]


def _fake_gemini(fail_models=(), error="404 NOT_FOUND: model not found", calls=None):
    class FakeParsed:
        def model_dump(self):
            return {"passed": True, "reason": "The photo clearly shows the clean desk."}

    class FakeResponse:
        parsed = FakeParsed()

    class FakeModels:
        def generate_content(self, **kwargs):
            model = kwargs.get("model")
            if calls is not None:
                calls.append(model)
            if model in fail_models:
                raise RuntimeError(error)
            return FakeResponse()

    class FakeClient:
        models = FakeModels()

    return FakeClient()


def test_gemini_models_keep_live_fallbacks():
    # The default list used to be gemini-2.5-flash,gemini-2.0-flash. Those are retired,
    # which silently broke AI verification for every user.
    assert len(Tasko.GEMINI_MODELS) == len(set(Tasko.GEMINI_MODELS))
    assert "gemini-3.5-flash" in Tasko.GEMINI_MODELS


def test_employee_proof_falls_back_to_a_current_model(client, monkeypatch):
    calls = []
    monkeypatch.setattr(Tasko, "GEMINI_MODELS", ["gemini-2.0-flash", "gemini-3.5-flash"])
    monkeypatch.setattr(Tasko, "client", _fake_gemini(fail_models={"gemini-2.0-flash"}, calls=calls))

    employee, task_id, image = _employee_task(client, "A")
    response = client.post("/api/tasks/verify-proof", headers=auth(employee["token"]), json={
        "task_id": task_id, "image": image, "mime_type": "image/jpeg",
    })
    assert response.status_code == 200, response.get_json()
    assert response.get_json()["status"] == "Completed"
    assert calls == ["gemini-2.0-flash", "gemini-3.5-flash"]


def test_retired_models_return_a_clear_error(client, monkeypatch):
    monkeypatch.setattr(Tasko, "GEMINI_MODELS", ["gemini-2.5-flash", "gemini-2.0-flash"])
    monkeypatch.setattr(Tasko, "client", _fake_gemini(fail_models={"gemini-2.5-flash", "gemini-2.0-flash"}))

    employee, task_id, image = _employee_task(client, "B")
    response = client.post("/api/tasks/verify-proof", headers=auth(employee["token"]), json={
        "task_id": task_id, "image": image, "mime_type": "image/jpeg",
    })
    assert response.status_code == 503
    assert "GEMINI_MODEL" in response.get_json()["error"]


# ---------------------------------------------------------------------------
# E-mail verification
# ---------------------------------------------------------------------------
def _user_exists(email):
    with Tasko.get_db() as conn:
        return conn.execute("SELECT 1 FROM users WHERE email = ?", (email,)).fetchone() is not None


def test_signup_creates_no_account_until_the_code_is_entered(client):
    started = start_signup(client, "Zed", "zed@verify.test", company_name="Verify Co").get_json()
    assert started["verify_required"] is True
    assert "token" not in started and "user" not in started
    assert len(SENT["zed@verify.test"]) == 6
    assert not _user_exists("zed@verify.test")

    # Nobody can log in (or use the API) before verifying.
    bad_login = client.post("/api/login", json={
        "email": "zed@verify.test", "password": "nope-nope-nope", "company_id": "1234567890"})
    assert bad_login.status_code == 401

    done = verify_email(client, "zed@verify.test", SENT["zed@verify.test"], started["verify_token"])
    assert done.status_code == 200
    assert done.get_json()["user"]["role"] == "CEO"
    assert _user_exists("zed@verify.test")


def test_codes_are_stored_hashed(client):
    started = start_signup(client, "Hash", "hash@verify.test", company_name="H").get_json()
    code = SENT["hash@verify.test"]
    with Tasko.get_db() as conn:
        row = conn.execute("SELECT * FROM pending_signups WHERE email = ?", ("hash@verify.test",)).fetchone()
    assert code not in row["code_hash"] and code not in row["token_hash"]
    assert started["verify_token"] not in row["token_hash"]
    assert "correct-horse-battery" not in row["password_hash"]


def test_wrong_codes_lock_after_five_tries_and_resend_unlocks(client):
    started = start_signup(client, "Lou", "lou@verify.test", company_name="Lou Co").get_json()
    real = SENT["lou@verify.test"]
    wrong = "000000" if real != "000000" else "111111"
    token = started["verify_token"]

    first = verify_email(client, "lou@verify.test", wrong, token)
    assert first.status_code == 400 and "4 tries left" in first.get_json()["error"]
    for _ in range(4):
        verify_email(client, "lou@verify.test", wrong, token)
    # Even the CORRECT code no longer works once the tries are used up.
    locked = verify_email(client, "lou@verify.test", real, token)
    assert locked.status_code == 429
    assert not _user_exists("lou@verify.test")

    with Tasko.get_db() as conn:  # skip the 60 second wait
        conn.execute("UPDATE pending_signups SET last_sent = last_sent - 120 WHERE email = ?", ("lou@verify.test",))
    resent = client.post("/api/email/resend", json={"email": "lou@verify.test", "verify_token": token})
    assert resent.status_code == 200, resent.get_json()
    assert verify_email(client, "lou@verify.test", SENT["lou@verify.test"], token).status_code == 200


def test_expired_code_is_rejected(client):
    started = start_signup(client, "Exp", "exp@verify.test", company_name="Exp Co").get_json()
    with Tasko.get_db() as conn:
        conn.execute("UPDATE pending_signups SET expires_at = 1 WHERE email = ?", ("exp@verify.test",))
    response = verify_email(client, "exp@verify.test", SENT["exp@verify.test"], started["verify_token"])
    assert response.status_code == 400 and "expired" in response.get_json()["error"]
    assert not _user_exists("exp@verify.test")


def test_someone_else_cannot_hijack_a_pending_signup(client):
    victim = start_signup(client, "Vic", "vic@verify.test", company_name="Vic Co").get_json()
    # An attacker re-submits the form for the victim's address with their own password.
    attacker = start_signup(client, "Evil", "vic@verify.test", company_name="Evil Co", password="attacker-password-1").get_json()
    code = SENT["vic@verify.test"]  # the (new) code goes to the victim's inbox only
    # The victim's old browser token no longer matches -> they are told to start over.
    blocked = verify_email(client, "vic@verify.test", code, victim["verify_token"])
    assert blocked.status_code == 403 and blocked.get_json()["restart"] is True
    assert not _user_exists("vic@verify.test")
    # The attacker has the token but never sees the code.
    guess = verify_email(client, "vic@verify.test", "123456" if code != "123456" else "654321", attacker["verify_token"])
    assert guess.status_code == 400
    assert not _user_exists("vic@verify.test")


def test_resend_has_a_cooldown_and_an_hourly_cap(client):
    started = start_signup(client, "Rex", "rex@verify.test", company_name="Rex Co").get_json()
    token = started["verify_token"]
    too_soon = client.post("/api/email/resend", json={"email": "rex@verify.test", "verify_token": token})
    assert too_soon.status_code == 429 and too_soon.get_json()["retry_after"] > 0

    for _ in range(Tasko.EMAIL_HOURLY_LIMIT - 1):
        with Tasko.get_db() as conn:
            conn.execute("UPDATE pending_signups SET last_sent = last_sent - 120 WHERE email = ?", ("rex@verify.test",))
        assert client.post("/api/email/resend", json={"email": "rex@verify.test", "verify_token": token}).status_code == 200
    with Tasko.get_db() as conn:
        conn.execute("UPDATE pending_signups SET last_sent = last_sent - 120 WHERE email = ?", ("rex@verify.test",))
    capped = client.post("/api/email/resend", json={"email": "rex@verify.test", "verify_token": token})
    assert capped.status_code == 429 and "hour" in capped.get_json()["error"]


def test_failed_email_send_does_not_use_up_the_hourly_limit(client, monkeypatch):
    monkeypatch.setattr(Tasko, "send_verification_email", lambda email, code: False)
    for _ in range(Tasko.EMAIL_HOURLY_LIMIT + 2):
        response = start_signup(client, "Net", "net@verify.test", company_name="Net Co")
        assert response.status_code == 502


def test_logging_in_with_an_unverified_signup_resumes_verification(client):
    ceo = signup(client, "Ann", "ann@verify.test", company_name="Ann Co")
    company_id = str(ceo["user"]["company_id"])
    started = start_signup(client, "Bea", "bea@verify.test", role="Employee", company_id=company_id).get_json()
    first_code = SENT["bea@verify.test"]

    # Tab closed. She logs in again with the password she chose.
    resumed = client.post("/api/login", json={
        "email": "bea@verify.test", "password": "correct-horse-battery", "company_id": company_id})
    assert resumed.status_code == 200
    data = resumed.get_json()
    assert data["verify_required"] is True and "token" not in data
    # Old token stopped working, the new one works with the (still valid) code.
    assert verify_email(client, "bea@verify.test", first_code, started["verify_token"]).status_code == 403
    done = verify_email(client, "bea@verify.test", first_code, data["verify_token"])
    assert done.status_code == 200 and done.get_json()["user"]["status"] == "Pending"
    # A wrong password never resumes anything.
    other = client.post("/api/login", json={
        "email": "bea@verify.test", "password": "totally-wrong-pass", "company_id": company_id})
    assert other.status_code == 401


def test_kicked_user_must_verify_again_before_re_applying(client):
    ceo = signup(client, "Kay", "kay@verify.test", company_name="Kay Co")
    company_id = str(ceo["user"]["company_id"])
    signup(client, "Lee", "lee@verify.test", role="Employee", company_id=company_id)
    assert client.post("/api/admin/kick-employee", headers=auth(ceo["token"]), json={"email": "lee@verify.test"}).status_code == 200

    started = start_signup(client, "Lee", "lee@verify.test", role="Employee", company_id=company_id,
                           password="a-brand-new-password").get_json()
    with Tasko.get_db() as conn:  # nothing changed yet
        assert conn.execute("SELECT status FROM users WHERE email = ?", ("lee@verify.test",)).fetchone()["status"] == "Kicked"
    done = verify_email(client, "lee@verify.test", SENT["lee@verify.test"], started["verify_token"])
    assert done.status_code == 200 and done.get_json()["user"]["status"] == "Pending"


def test_already_registered_email_is_refused(client):
    signup(client, "Dup", "dup@verify.test", company_name="Dup Co")
    assert start_signup(client, "Dup", "dup@verify.test", company_name="Dup 2").status_code == 409


def test_signup_is_refused_when_email_sending_is_not_set_up(client, monkeypatch):
    monkeypatch.setattr(Tasko, "EMAIL_ENABLED", False)
    monkeypatch.setattr(Tasko, "EMAIL_DEV_PRINT_CODES", False)
    response = start_signup(client, "Off", "off@verify.test", company_name="Off Co")
    assert response.status_code == 503
    assert not _user_exists("off@verify.test")


def test_google_and_apple_sign_in_are_gone(client):
    for path in ("/api/auth/google", "/api/auth/apple", "/api/social-login"):
        assert client.post(path, json={}).status_code == 404
    page = client.get("/app").get_data(as_text=True)
    for leftover in ("triggerGoogleSignIn", "triggerAppleSignIn", "Continue with Google", "Continue with Apple",
                     "accounts.google.com", "appleid.apple.com", "GOOGLE_CLIENT_ID", "social-login"):
        assert leftover not in page, leftover
    csp = client.get("/app").headers["Content-Security-Policy"]
    assert "google" not in csp and "apple" not in csp


# ---------------------------------------------------------------------------
# Flow plan
# ---------------------------------------------------------------------------
def _workspace_with_employee(client, suffix):
    ceo = signup(client, f"FlowBoss{suffix}", f"flowboss{suffix}@flow.test", company_name=f"Flow {suffix}")
    company_id = str(ceo["user"]["company_id"])
    employee = signup(client, f"FlowWorker{suffix}", f"flowworker{suffix}@flow.test",
                      role="Employee", company_id=company_id)
    approved = client.post("/api/admin/approve-user", headers=auth(ceo["token"]), json={
        "email": f"flowworker{suffix}@flow.test", "stance": "Ops", "permissions": [],
    })
    assert approved.status_code == 200
    return ceo, employee, company_id


def add_approved_members(company_id, count, prefix):
    """Add approved employees directly so seat-count pricing can be tested cheaply."""
    with Tasko.get_db() as conn:
        for index in range(count):
            conn.execute(
                "INSERT OR IGNORE INTO users "
                "(email, name, password_hash, role, status, stance, permissions, company_id, company_name) "
                "VALUES (?, ?, ?, 'Employee', 'Approved', '', '[]', ?, 'Bulk Co')",
                (f"{prefix}{index}@bulk.test", f"{prefix}{index}", None, str(company_id)),
            )


def workspace_with_people(client, suffix, total):
    """A CEO workspace whose seat usage is exactly `total` (CEO included)."""
    ceo = signup(client, f"BulkBoss{suffix}", f"bulkboss{suffix}@bulk.test",
                 company_name=f"Bulk {suffix}", company_size=max(total, 1))
    company_id = str(ceo["user"]["company_id"])
    if total > 1:
        add_approved_members(company_id, total - 1, suffix.lower())
    return ceo, company_id


def test_free_plan_blocks_flow_features_but_core_work_still_works(client):
    ceo, employee, company_id = _workspace_with_employee(client, "Free")
    headers = auth(ceo["token"])

    routine = client.post("/api/routines", headers=headers, json={
        "title": "Morning check", "assigned_to": "FlowBossFree",
    })
    assert routine.status_code == 402
    body = routine.get_json()
    assert body["code"] == "flow_required"
    assert body["feature"] == "daily_routines"
    assert body["upgrade"] is True
    assert "Flow" in body["error"]

    assert client.get("/api/chat", headers=headers).status_code == 402
    assert client.post("/api/chat", headers=headers, json={"text": "hi"}).status_code == 402

    perms = client.post("/api/admin/update-employee", headers=headers, json={
        "email": "flowworkerfree@flow.test", "stance": "Ops", "permissions": ["assign_tasks"],
    })
    assert perms.status_code == 402
    assert perms.get_json()["feature"] == "employee_permissions"

    # Core features keep working on the free plan.
    task = client.post("/api/tasks", headers=headers, json={
        "title": "Clean desk", "assigned_to": "FlowWorkerFree",
    })
    assert task.status_code == 200
    assert client.get("/api/data", headers=auth(employee["token"])).status_code == 200
    assert client.get("/api/data", headers=headers).get_json()["flow"]["tier"] == "free"


def test_flow_checkout_prices_and_activation(client):
    import time as _time

    ceo = signup(client, "FlowPay", "flowpay@flow.test", company_name="Flow Pay")
    headers = auth(ceo["token"])

    status = client.get("/api/flow/status", headers=headers).get_json()
    assert status["flow"]["tier"] == "free"
    assert status["flow"]["member_count"] == 1
    assert status["flow"]["price_per_seat"] == 149
    assert status["flow"]["company_prices"]["51-100"] == 7999
    assert status["flow"]["headcount_tiers"] == ["1-50", "51-100"]
    assert status["flow"]["provider"] == "payu"
    assert status["flow"]["payment_ready"] is True

    individual = start_flow_checkout(client, ceo["token"], "individual", "1-50",
                                     company_size=1).get_json()["checkout"]
    assert individual["amount_paise"] == 14900
    assert individual["seats"] == 1
    assert individual["params"]["amount"] == "149.00"

    # A client cannot buy seats for other people in the 1-50 band.
    for requested in (10, 50):
        one_person = start_flow_checkout(client, ceo["token"], "individual", "1-50",
                                         company_size=requested).get_json()["checkout"]
        assert one_person["amount_paise"] == 14900
        assert one_person["seats"] == 1

    # Whole company is only for workspaces that actually have 51-100 people.
    company_too_small = start_flow_checkout(client, ceo["token"], "company", "51-100",
                                            company_size=60)
    assert company_too_small.status_code == 400
    assert "51-100 people" in company_too_small.get_json()["error"]

    # PayU redirects the browser to its success URL with a signed reply.
    confirmed = deliver_payu(client, individual, path="/api/payu/success")
    assert confirmed.status_code == 303
    assert confirmed.headers["Location"].startswith("https://tasko.test/app?flow=success")
    flow = client.get("/api/flow/status", headers=headers).get_json()["flow"]
    assert flow["active"] is True and flow["tier"] == "flow"
    assert flow["billing_mode"] == "individual"
    assert flow["scope"] == "person"
    assert flow["seats"] == 1
    assert flow["plan_expires_at"] > int(_time.time())

    # A replayed webhook for the same payment must not extend the plan again.
    first_expiry = flow["plan_expires_at"]
    replay = deliver_payu(client, individual)
    assert replay.status_code == 200
    assert client.get("/api/flow/status", headers=headers).get_json()["flow"]["plan_expires_at"] == first_expiry

    unlocked = client.post("/api/chat", headers=headers, json={"text": "Flow is on"})
    assert unlocked.status_code == 200


def test_each_person_pays_for_themselves_until_company_plan(client):
    ceo = signup(client, "Payer Boss", "payerboss@payer.test", company_name="Payer Co")
    company_id = str(ceo["user"]["company_id"])
    employee = signup(client, "Payer Worker", "payerworker@payer.test", role="Employee",
                      company_id=company_id)
    assert client.post("/api/admin/approve-user", headers=auth(ceo["token"]), json={
        "email": "payerworker@payer.test", "stance": "Ops", "permissions": []}).status_code == 200

    # In a 1-50 person workspace an employee pays for their own Flow only.
    started = start_flow_checkout(client, employee["token"], "individual", "1-50", company_size=50)
    assert started.status_code == 200, started.get_json()
    checkout = started.get_json()["checkout"]
    assert checkout["amount_paise"] == 14900
    assert checkout["seats"] == 1
    assert deliver_payu(client, checkout).status_code == 200
    assert client.get("/api/flow/status", headers=auth(employee["token"])).get_json()["flow"]["active"] is True
    assert client.get("/api/flow/status", headers=auth(ceo["token"])).get_json()["flow"]["active"] is False
    assert client.post("/api/chat", headers=auth(employee["token"]), json={"text": "hi"}).status_code == 200
    assert client.post("/api/chat", headers=auth(ceo["token"]), json={"text": "hi"}).status_code == 402

    # Employees cannot buy the company plan.
    denied = start_flow_checkout(client, employee["token"], "company", "51-100")
    assert denied.status_code in (400, 403)

    # Once the workspace has 51+ people, only the CEO can buy the flat company plan.
    employee2 = signup(client, "Payer Worker 2", "payerworker2@payer.test", role="Employee",
                       company_id=company_id)
    assert client.post("/api/admin/approve-user", headers=auth(ceo["token"]), json={
        "email": "payerworker2@payer.test", "stance": "Ops", "permissions": []}).status_code == 200
    add_approved_members(company_id, 48, "payerfill")
    too_big = start_flow_checkout(client, employee2["token"], "individual", "1-50")
    assert too_big.status_code == 400
    denied_company = start_flow_checkout(client, employee2["token"], "company", "51-100")
    assert denied_company.status_code == 403
    company = start_flow_checkout(client, ceo["token"], "company", "51-100")
    assert company.status_code == 200, company.get_json()
    company_checkout = company.get_json()["checkout"]
    assert company_checkout["amount_paise"] == 799900
    assert deliver_payu(client, company_checkout).status_code == 200
    assert client.get("/api/flow/status", headers=auth(ceo["token"])).get_json()["flow"]["active"] is True
    assert client.get("/api/flow/status", headers=auth(employee2["token"])).get_json()["flow"]["active"] is True


def test_personal_flow_trial_is_free_once_and_can_continue_paid(client):
    ceo = signup(client, "Trial Boss", "trialboss@trial.test", company_name="Trial Co")
    company_id = str(ceo["user"]["company_id"])
    employee = signup(client, "Trial Worker", "trialworker@trial.test", role="Employee",
                      company_id=company_id)
    assert client.post("/api/admin/approve-user", headers=auth(ceo["token"]), json={
        "email": "trialworker@trial.test", "stance": "Ops", "permissions": []}).status_code == 200

    trial = client.post("/api/flow/trial", headers=auth(employee["token"]),
                        json={"billing_mode": "individual"})
    assert trial.status_code == 200, trial.get_json()
    flow = client.get("/api/flow/status", headers=auth(employee["token"])).get_json()["flow"]
    assert flow["active"] is True and flow["scope"] == "person"
    assert flow["is_trial"] is True and flow["trial_days"] == 7
    assert flow["trial_used"] is True and flow["trial_available"] is False
    assert flow["days_left"] == 7
    # The trial is personal: the CEO remains on Free.
    assert client.get("/api/flow/status", headers=auth(ceo["token"])).get_json()["flow"]["active"] is False
    assert client.post("/api/chat", headers=auth(employee["token"]), json={"text": "trial"}).status_code == 200
    again = client.post("/api/flow/trial", headers=auth(employee["token"]), json={})
    assert again.status_code == 400
    assert "already" in again.get_json()["error"]

    # After 7 days it falls back to Free unless the regular 30-day plan is bought.
    with Tasko.get_db() as conn:
        conn.execute("UPDATE user_flow_plans SET plan_expires_at = 1 WHERE company_id = ? AND email = ?",
                     (company_id, "trialworker@trial.test"))
    flow = client.get("/api/flow/status", headers=auth(employee["token"])).get_json()["flow"]
    assert flow["active"] is False and flow["expired"] is True
    assert flow["trial_available"] is False
    paid = start_flow_checkout(client, employee["token"], "individual", "1-50")
    assert paid.status_code == 200, paid.get_json()
    checkout = paid.get_json()["checkout"]
    assert checkout["amount_paise"] == 14900
    assert deliver_payu(client, checkout).status_code == 200
    flow = client.get("/api/flow/status", headers=auth(employee["token"])).get_json()["flow"]
    assert flow["active"] is True and flow["scope"] == "person"
    assert flow["is_trial"] is False


def test_company_flow_trial_is_ceo_only_and_covers_everyone(client):
    ceo, company_id = workspace_with_people(client, "Trial51", total=51)
    assert client.post("/api/admin/update-company-size", headers=auth(ceo["token"]),
                       json={"company_size": 60}).status_code == 200
    employee = signup(client, "Trial Member", "trialmember@trial.test", role="Employee",
                      company_id=company_id)
    assert client.post("/api/admin/approve-user", headers=auth(ceo["token"]), json={
        "email": "trialmember@trial.test", "stance": "Ops", "permissions": []}).status_code == 200

    denied = client.post("/api/flow/trial", headers=auth(employee["token"]), json={})
    assert denied.status_code == 403
    started = client.post("/api/flow/trial", headers=auth(ceo["token"]), json={})
    assert started.status_code == 200, started.get_json()
    flow = client.get("/api/flow/status", headers=auth(ceo["token"])).get_json()["flow"]
    assert flow["active"] is True and flow["is_trial"] is True
    assert flow["scope"] == "company" and flow["trial_days"] == 7
    assert client.get("/api/flow/status", headers=auth(employee["token"])).get_json()["flow"]["active"] is True
    assert client.post("/api/flow/trial", headers=auth(ceo["token"]), json={}).status_code == 400

    with Tasko.get_db() as conn:
        conn.execute("UPDATE workspace_plans SET plan_expires_at = 1 WHERE company_id = ?",
                     (company_id,))
    assert client.get("/api/flow/status", headers=auth(employee["token"])).get_json()["flow"]["active"] is False
    company = start_flow_checkout(client, ceo["token"], "company", "51-100")
    assert company.status_code == 200, company.get_json()
    assert company.get_json()["checkout"]["amount_paise"] == 799900
    assert deliver_payu(client, company.get_json()["checkout"]).status_code == 200
    flow = client.get("/api/flow/status", headers=auth(ceo["token"])).get_json()["flow"]
    assert flow["active"] is True and flow["is_trial"] is False
    assert client.get("/api/flow/status", headers=auth(employee["token"])).get_json()["flow"]["active"] is True


def test_early_renewal_adds_thirty_days_to_the_existing_expiry(client):
    ceo = signup(client, "RenewBoss", "renewboss@flow.test", company_name="Renew Co")
    headers = auth(ceo["token"])
    first = enable_flow(client, ceo["token"])["flow"]
    first_expiry = int(first["plan_expires_at"])

    checkout = start_flow_checkout(client, ceo["token"]).get_json()["checkout"]
    assert deliver_payu(client, checkout).status_code == 200
    renewed = client.get("/api/flow/status", headers=headers).get_json()["flow"]
    assert int(renewed["plan_expires_at"]) == first_expiry + Tasko.FLOW_PLAN_DAYS * 86400


def test_per_seat_alias_is_accepted(client):
    ceo = signup(client, "SeatAlias", "seatalias@flow.test", company_name="Seat Alias")
    checkout = start_flow_checkout(client, ceo["token"], "per_seat", "1-50", company_size=10)
    assert checkout.status_code == 200, checkout.get_json()
    body = checkout.get_json()["checkout"]
    assert body["billing_mode"] == "individual"
    assert body["amount_paise"] == 14900
    assert body["seats"] == 1


def test_payu_rejects_a_tampered_hash(client):
    ceo = signup(client, "BadHash", "badhash@flow.test", company_name="Bad Hash")
    checkout = start_flow_checkout(client, ceo["token"]).get_json()["checkout"]

    forged = payu_reply(checkout)
    forged["hash"] = "0" * 128
    rejected = client.post("/api/payu/webhook", data=forged)
    assert rejected.status_code == 400
    # The browser redirect carries a short reason so the UI can explain the refusal.
    redirected = client.post("/api/payu/success", data=forged)
    assert redirected.status_code == 303
    assert "flow=invalid" in redirected.headers["Location"]
    assert "reason=" in redirected.headers["Location"]
    flow = client.get("/api/flow/status", headers=auth(ceo["token"])).get_json()["flow"]
    assert flow["active"] is False and flow["tier"] == "free"

    # Wrong salt (the only secret that can produce a valid hash) is also refused.
    wrong_salt = deliver_payu(client, checkout, salt="not-the-salt")
    assert wrong_salt.status_code == 400
    assert client.get("/api/flow/status", headers=auth(ceo["token"])).get_json()["flow"]["active"] is False


def test_payu_amount_mismatch_never_activates(client):
    ceo = signup(client, "CheapPay", "cheappay@flow.test", company_name="Cheap Pay")
    checkout = start_flow_checkout(client, ceo["token"]).get_json()["checkout"]

    # Valid hash, but the payer claims a smaller amount: never activate.
    underpaid = deliver_payu(client, checkout, amount="1.00")
    assert underpaid.status_code == 400
    flow = client.get("/api/flow/status", headers=auth(ceo["token"])).get_json()["flow"]
    assert flow["active"] is False

    with Tasko.get_db() as conn:
        row = conn.execute("SELECT status FROM checkout_sessions WHERE payu_txnid = ?",
                           (checkout["txnid"],)).fetchone()
    assert row["status"] == "failed"


def test_payu_failure_and_cancel_do_not_activate_flow(client):
    ceo = signup(client, "CancelPay", "cancelpay@flow.test", company_name="Cancel Pay")
    headers = auth(ceo["token"])

    for payu_status in ("failure", "cancel", "pending"):
        checkout = start_flow_checkout(client, ceo["token"]).get_json()["checkout"]
        reply = deliver_payu(client, checkout, status=payu_status)
        assert reply.status_code == 200
        flow = client.get("/api/flow/status", headers=headers).get_json()["flow"]
        assert flow["active"] is False, payu_status
        assert flow["tier"] == "free"

    # A pending reply leaves the checkout pending; failure/cancel end it.
    with Tasko.get_db() as conn:
        statuses = [row["status"] for row in conn.execute(
            "SELECT status FROM checkout_sessions WHERE company_id = ? ORDER BY created_at",
            (str(ceo["user"]["company_id"]),)
        ).fetchall()]
    assert "failed" in statuses


def test_payu_mode_mismatch_cannot_activate(client, monkeypatch):
    ceo = signup(client, "ModePay", "modepay@flow.test", company_name="Mode Pay")
    checkout = start_flow_checkout(client, ceo["token"]).get_json()["checkout"]

    # A sandbox payment must never unlock a live plan.
    monkeypatch.setattr(Tasko, "PAYU_ENV", "live")
    rejected = deliver_payu(client, checkout)
    assert rejected.status_code == 409
    assert client.get("/api/flow/status", headers=auth(ceo["token"])).get_json()["flow"]["active"] is False


def test_employee_can_request_the_ceo_to_pay(client):
    ceo, employee, company_id = _workspace_with_employee(client, "Ask")
    employee_headers = auth(employee["token"])

    sent = client.post("/api/flow/request", headers=employee_headers, json={
        "note": "We need team chat for handovers.",
    })
    assert sent.status_code == 200, sent.get_json()
    assert sent.get_json()["success"] is True

    duplicate = client.post("/api/flow/request", headers=employee_headers, json={})
    assert duplicate.status_code == 200
    assert duplicate.get_json()["already_requested"] is True

    # Employees cannot read the CEO's request list or buy the company plan.
    assert client.get("/api/flow/requests", headers=employee_headers).status_code == 403
    assert client.post("/api/flow/checkout", headers=employee_headers, json={
        "billing_mode": "individual", "headcount_tier": "1-50",
    }).status_code == 200
    assert client.post("/api/flow/checkout", headers=employee_headers, json={
        "billing_mode": "company", "headcount_tier": "51-100",
    }).status_code == 403
    # The CEO himself does not "request" a payment.
    assert client.post("/api/flow/request", headers=auth(ceo["token"]), json={}).status_code == 400

    requests = client.get("/api/flow/requests", headers=auth(ceo["token"])).get_json()["requests"]
    assert len(requests) == 1
    assert requests[0]["employee_email"] == "flowworkerask@flow.test"
    assert requests[0]["status"] == "pending"
    assert requests[0]["note"].startswith("We need team chat")

    resolved = client.post("/api/flow/requests/resolve", headers=auth(ceo["token"]), json={
        "request_id": requests[0]["id"], "status": "seen",
    })
    assert resolved.status_code == 200

    # Once that employee buys their own Flow, their pending request is closed.
    enable_flow(client, employee["token"])
    requests = client.get("/api/flow/requests", headers=auth(ceo["token"])).get_json()["requests"]
    assert requests[0]["status"] == "done"


def test_flow_is_scoped_to_one_workspace(client):
    first = signup(client, "FlowOne", "flowone@flow.test", company_name="Flow One")
    second = signup(client, "FlowTwo", "flowtwo@flow.test", company_name="Flow Two")
    enable_flow(client, first["token"])

    assert client.post("/api/chat", headers=auth(first["token"]), json={"text": "hi"}).status_code == 200
    assert client.post("/api/chat", headers=auth(second["token"]), json={"text": "hi"}).status_code == 402
    assert client.get("/api/flow/status", headers=auth(second["token"])).get_json()["flow"]["tier"] == "free"


def test_expired_flow_plan_locks_the_features_again(client):
    ceo = signup(client, "FlowExpire", "flowexpire@flow.test", company_name="Flow Expire")
    enable_flow(client, ceo["token"])

    with Tasko.get_db() as conn:
        conn.execute("UPDATE user_flow_plans SET plan_expires_at = 1 WHERE company_id = ?",
                     (str(ceo["user"]["company_id"]),))

    status = client.get("/api/flow/status", headers=auth(ceo["token"])).get_json()["flow"]
    assert status["active"] is False
    assert status["expired"] is True
    assert status["tier"] == "free"
    assert client.post("/api/chat", headers=auth(ceo["token"]), json={"text": "hi"}).status_code == 402


def test_checkout_reports_a_locked_database_clearly(client, monkeypatch):
    """A busy SQLite volume must not leave the payment button spinning."""
    import sqlite3

    ceo = signup(client, "LockPay", "lockpay@flow.test", company_name="Lock Pay")

    def locked(*args, **kwargs):
        raise sqlite3.OperationalError("database is locked")

    monkeypatch.setattr(Tasko, "create_flow_checkout", locked)
    response = start_flow_checkout(client, ceo["token"])
    assert response.status_code == 503
    assert response.get_json()["code"] == "db_busy"


def test_payu_convenience_fee_total_is_accepted(client):
    """If PayU's total includes a fee, the base amount must still match our price."""
    ceo = signup(client, "FeePay", "feepay@flow.test", company_name="Fee Pay")
    checkout = start_flow_checkout(client, ceo["token"]).get_json()["checkout"]
    fields = payu_reply(checkout, amount="159.00")
    fields["additional_charges"] = "10.00"
    fields["hash"] = payu_reverse_hash(fields)
    delivered = client.post("/api/payu/webhook", data=fields)
    assert delivered.status_code == 200, delivered.data
    assert client.get("/api/flow/status", headers=auth(ceo["token"])).get_json()["flow"]["active"] is True


def test_payu_salt_fetch_error_is_explained(client):
    response = client.post("/api/payu/webhook", json={
        "key": Tasko.PAYU_MERCHANT_KEY,
        "error": "Salt could not be fetched from CO. Reason: Some Error while file being Curled Some",
    })
    assert response.status_code == 400
    body = response.get_data(as_text=True)
    assert "credential mismatch" in body
    assert "not swapped" in body


def test_payu_error_only_callback_surfaces_payu_error(client):
    response = client.post("/api/payu/webhook", json={
        "key": Tasko.PAYU_MERCHANT_KEY,
        "error": "Invalid merchant key or salt",
    })
    assert response.status_code == 400
    body = response.get_data(as_text=True)
    assert "Invalid merchant key or salt" in body
    assert "No transaction was created" in body


def test_payu_success_callback_accepts_query_string(client):
    ceo = signup(client, "QueryPay", "querypay@flow.test", company_name="Query Pay")
    checkout = start_flow_checkout(client, ceo["token"]).get_json()["checkout"]
    fields = payu_reply(checkout)
    response = client.get(f"/api/payu/success?{urlencode(fields)}")
    assert response.status_code == 303
    assert "flow=success" in response.headers["Location"]
    assert client.get("/api/flow/status", headers=auth(ceo["token"])).get_json()["flow"]["active"] is True


def test_payu_reply_without_key_field_is_still_hash_verified(client):
    """PayU sometimes omits `key`; the salt-based reverse hash is still proof."""
    ceo = signup(client, "NoKeyPay", "nokeypay@flow.test", company_name="No Key Pay")
    checkout = start_flow_checkout(client, ceo["token"]).get_json()["checkout"]
    fields = payu_reply(checkout)
    fields.pop("key")
    delivered = client.post("/api/payu/webhook", data=fields)
    assert delivered.status_code == 200, delivered.data
    assert client.get("/api/flow/status", headers=auth(ceo["token"])).get_json()["flow"]["active"] is True


def test_payu_reply_with_padded_key_is_accepted(client):
    ceo = signup(client, "PadKeyPay", "padkeypay@flow.test", company_name="Pad Key Pay")
    checkout = start_flow_checkout(client, ceo["token"]).get_json()["checkout"]
    fields = payu_reply(checkout)
    fields["key"] = "  " + fields["key"] + "  "
    delivered = client.post("/api/payu/webhook", data=fields)
    assert delivered.status_code == 200, delivered.data


def test_payu_nested_json_webhook_is_accepted(client):
    ceo = signup(client, "NestPay", "nestpay@flow.test", company_name="Nest Pay")
    checkout = start_flow_checkout(client, ceo["token"]).get_json()["checkout"]
    fields = payu_reply(checkout)
    delivered = client.post("/api/payu/webhook", json={"response": fields})
    assert delivered.status_code == 200, delivered.data
    assert client.get("/api/flow/status", headers=auth(ceo["token"])).get_json()["flow"]["active"] is True


def test_payu_json_webhook_is_accepted(client):
    """PayU docs disagree on form vs JSON webhooks, so both are supported."""
    ceo = signup(client, "JsonPay", "jsonpay@flow.test", company_name="Json Pay")
    checkout = start_flow_checkout(client, ceo["token"]).get_json()["checkout"]
    fields = payu_reply(checkout)
    delivered = client.post("/api/payu/webhook", json=fields)
    assert delivered.status_code == 200, delivered.data
    assert client.get("/api/flow/status", headers=auth(ceo["token"])).get_json()["flow"]["active"] is True


def test_payu_hash_formulas_match_payu_documentation():
    """Literal strings from PayU's docs, independent of the implementation helpers."""
    salt = "abc123salt"
    key = "merchantKey"
    product = "Tasko Flow - 1-50 users - 30 days"
    params = {
        "key": key, "txnid": "TF123", "amount": "149.00", "productinfo": product,
        "firstname": "Asha", "email": "asha@example.com",
        "udf1": "tasko-flow", "udf2": "individual", "udf3": "", "udf4": "1", "udf5": "1",
    }
    request_string = (
        "merchantKey|TF123|149.00|Tasko Flow - 1-50 users - 30 days|Asha|asha@example.com"
        "|tasko-flow|individual||1|1||||||abc123salt"
    )
    assert Tasko.payu_request_hash(params, salt) == \
        hashlib.sha512(request_string.encode("utf-8")).hexdigest()

    reply = {
        "status": "success", "udf1": "tasko-flow", "udf2": "individual", "udf3": "",
        "udf4": "1", "udf5": "1", "email": "asha@example.com", "firstname": "Asha",
        "productinfo": product, "amount": "149.00", "txnid": "TF123", "key": key,
    }
    response_string = (
        "abc123salt|success||||||1|1||individual|tasko-flow|asha@example.com|Asha"
        "|Tasko Flow - 1-50 users - 30 days|149.00|TF123|merchantKey"
    )
    assert Tasko.payu_response_hash(reply, salt) == \
        hashlib.sha512(response_string.encode("utf-8")).hexdigest()

    # additional_charges is prefixed to the reverse hash when PayU posts it.
    reply["additional_charges"] = "12.50"
    assert Tasko.payu_response_hash(reply, salt) == \
        hashlib.sha512(("12.50|" + response_string).encode("utf-8")).hexdigest()

    assert Tasko.paise_to_payu_amount(799900) == "7999.00"
    assert Tasko.payu_amount_to_paise("7999.00") == 799900
    assert Tasko.payu_amount_to_paise("7999") == 799900
    assert Tasko.payu_amount_to_paise("7999.001") is None


def test_tier_labels_are_normalized():
    assert Tasko.normalize_tier_label("2-10") == "1-50"
    assert Tasko.normalize_tier_label("10-50") == "1-50"
    assert Tasko.normalize_tier_label("50-100") == "51-100"
    assert Tasko.normalize_tier_label("100-200") == "100+"
    assert Tasko.normalize_tier_label("200+") == "100+"
    assert Tasko.required_company_tier(1) == "1-50"
    assert Tasko.required_company_tier(50) == "1-50"
    assert Tasko.required_company_tier(51) == "51-100"
    assert Tasko.required_company_tier(100) == "51-100"
    assert Tasko.required_company_tier(101) == "100+"


def test_legal_pages_are_public(client):
    for path, needle in (("/terms", "Terms of Service"),
                         ("/privacy", "Privacy Policy"),
                         ("/refund", "Refunds")):
        page = client.get(path)
        assert page.status_code == 200, path
        assert needle in page.get_data(as_text=True), path
    terms = client.get("/terms").get_data(as_text=True)
    for marker in ("SSTLLP", "Haryana, India", "Personal Flow subscriptions do not buy workspace seats",
                   "task comments", "channels, direct messages"):
        assert marker in terms, marker
    privacy = client.get("/privacy").get_data(as_text=True)
    for marker in ("SSTLLP", "Haryana, India", "chat channels", "leave records",
                   "Brevo", "Twilio", "HttpOnly", "service worker"):
        assert marker in privacy, marker
    assert "Operated by SSTLLP, Haryana, India." in client.get("/").get_data(as_text=True)


def test_flow_uses_payu_and_keeps_secrets_out_of_source(client):
    assert Tasko.FLOW_PAYMENT_PROVIDER == "payu"
    assert Tasko.PAYU_ENV == "test"
    assert "test-merchant-salt" not in open(
        os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "Tasko.py"),
        encoding="utf-8"
    ).read()
    source = open(os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "Tasko.py"),
                  encoding="utf-8").read()
    for marker in ("import razorpay", "import stripe", "import paypal", "from razorpay",
                   "from stripe", "from paypal", "test-merchant-key"):
        assert marker not in source.lower(), marker


# ---------------------------------------------------------------------------
# People limits and company size
# ---------------------------------------------------------------------------
def test_company_size_is_a_hard_people_limit(client):
    ceo = signup(client, "LimitBoss", "limitboss@capacity.test", company_name="Capacity",
                 company_size=2)
    company_id = str(ceo["user"]["company_id"])

    status = client.get("/api/flow/status", headers=auth(ceo["token"])).get_json()["flow"]
    assert status["seat_limit"] == 2
    assert status["seats_used"] == 1
    assert status["required_tier"] == "1-50"

    first = signup(client, "LimitOne", "limitone@capacity.test", role="Employee", company_id=company_id)
    assert first["user"]["status"] == "Pending"

    full = start_signup(client, "LimitTwo", "limittwo@capacity.test", role="Employee", company_id=company_id)
    assert full.status_code == 409
    body = full.get_json()
    assert body["code"] == "company_full"
    assert body["limit"] == 2
    assert "CEO" in body["error"]

    # The CEO can raise the limit later, which frees a seat immediately.
    raised = client.post("/api/admin/update-company-size", headers=auth(ceo["token"]),
                         json={"company_size": 3})
    assert raised.status_code == 200, raised.get_json()
    retried = start_signup(client, "LimitTwo", "limittwo@capacity.test", role="Employee", company_id=company_id)
    assert retried.status_code == 200


def test_individual_checkout_is_always_one_personal_subscription(client):
    ceo, company_id = workspace_with_people(client, "Members", total=3)

    # Requested company sizes cannot turn a personal purchase into a block of seats.
    for requested in (2, 3, 50):
        started = start_flow_checkout(client, ceo["token"], "individual", "1-50",
                                      company_size=requested)
        assert started.status_code == 200, started.get_json()
        checkout = started.get_json()["checkout"]
        assert checkout["amount_paise"] == 14900
        assert checkout["seats"] == 1
        assert checkout["seat_limit"] == 3


def test_personal_flow_price_is_always_149(client):
    """Each person pays Rs 149 for their own Flow, regardless of workspace size."""
    for total in (1, 10, 50):
        ceo, company_id = workspace_with_people(client, f"Users{total}", total=total)
        started = start_flow_checkout(client, ceo["token"], "individual", "1-50")
        assert started.status_code == 200, started.get_json()
        checkout = started.get_json()["checkout"]
        assert checkout["seats"] == 1
        assert checkout["amount_paise"] == 14900
        assert checkout["params"]["amount"] == "149.00"
        assert checkout["seat_limit"] == total
        assert Tasko.payu_request_hash(checkout["params"], Tasko.PAYU_MERCHANT_SALT) == \
            checkout["params"]["hash"]

        with Tasko.get_db() as conn:
            stored = conn.execute(
                "SELECT amount_paise, status FROM checkout_sessions WHERE payu_txnid = ?",
                (checkout["txnid"],)
            ).fetchone()
        assert stored["amount_paise"] == 14900
        assert stored["status"] == "pending"

        assert deliver_payu(client, checkout).status_code == 200
        flow = client.get("/api/flow/status", headers=auth(ceo["token"])).get_json()["flow"]
        assert flow["active"] is True
        assert flow["scope"] == "person"
        assert flow["seats"] == 1
        assert flow["seat_limit"] == total


def test_client_supplied_prices_are_ignored(client):
    ceo = signup(client, "NoTrust", "notrust@flow.test", company_name="No Trust")
    started = start_flow_checkout(client, ceo["token"], "individual", "1-50",
                                  company_size=10, amount=1, amount_paise=1, price=1)
    assert started.status_code == 200, started.get_json()
    checkout = started.get_json()["checkout"]
    assert checkout["amount_paise"] == 14900
    assert checkout["seats"] == 1
    assert checkout["params"]["amount"] == "149.00"


def test_fifty_one_to_hundred_people_pay_the_flat_company_price(client):
    for total in (51, 75, 100):
        ceo, company_id = workspace_with_people(client, f"Flat{total}", total=total)

        blocked = start_flow_checkout(client, ceo["token"], "individual", "1-50",
                                      company_size=total)
        assert blocked.status_code == 400, total
        assert "51-100 company plan" in blocked.get_json()["error"]

        started = start_flow_checkout(client, ceo["token"], "company", "51-100",
                                      company_size=total)
        assert started.status_code == 200, started.get_json()
        checkout = started.get_json()["checkout"]
        assert checkout["amount_paise"] == 799900
        assert checkout["seat_limit"] == total
        assert checkout["params"]["amount"] == "7999.00"

        assert deliver_payu(client, checkout).status_code == 200
        flow = client.get("/api/flow/status", headers=auth(ceo["token"])).get_json()["flow"]
        assert flow["active"] is True
        assert flow["headcount_tier"] == "51-100"
        assert flow["seat_limit"] == total


def test_more_than_hundred_people_must_contact_us(client):
    ceo, company_id = workspace_with_people(client, "Huge", total=101)
    headers = auth(ceo["token"])

    status = client.get("/api/flow/status", headers=headers).get_json()["flow"]
    assert status["requires_contact"] is True
    assert status["max_self_serve_seats"] == 100
    assert status["contact_email"] == Tasko.FLOW_CONTACT_EMAIL

    for mode, tier in (("individual", "1-50"), ("company", "51-100")):
        refused = start_flow_checkout(client, ceo["token"], mode, tier, company_size=101)
        assert refused.status_code == 409, mode
        assert refused.get_json()["code"] == "contact_sales"
        assert Tasko.FLOW_CONTACT_EMAIL in refused.get_json()["error"]

    with Tasko.get_db() as conn:
        rows = conn.execute("SELECT COUNT(*) AS c FROM checkout_sessions WHERE company_id = ?",
                            (company_id,)).fetchone()
    assert rows["c"] == 0


def test_personal_flow_does_not_restrict_workspace_people_limit(client):
    ceo = signup(client, "SizeBoss", "sizeboss@capacity.test", company_name="Size Co",
                 company_size=5)
    headers = auth(ceo["token"])
    flow = enable_flow(client, ceo["token"], "individual", "1-50", company_size=5)["flow"]
    assert flow["seat_limit"] == 5
    assert flow["seats"] == 1
    assert flow["scope"] == "person"

    # Personal Flow is one person's subscription; it never buys workspace seats.
    raised = client.post("/api/admin/update-company-size", headers=headers,
                         json={"company_size": 8})
    assert raised.status_code == 200, raised.get_json()
    assert client.get("/api/flow/status", headers=headers).get_json()["flow"]["seat_limit"] == 8

    employee = signup(client, "SizeHelper", "sizehelper@capacity.test", role="Employee",
                      company_id=str(ceo["user"]["company_id"]))
    assert client.post("/api/admin/update-company-size", headers=auth(employee["token"]),
                       json={"company_size": 30}).status_code == 403
    assert client.post("/api/flow/checkout", headers=headers, json={
        "billing_mode": "individual", "headcount_tier": "1-50", "company_size": 8,
    }).get_json()["checkout"]["seats"] == 1


# ---------------------------------------------------------------------------
# Teams
# ---------------------------------------------------------------------------
def test_ceo_can_create_teams_and_assign_to_a_whole_team(client):
    ceo = signup(client, "TeamBoss", "teamboss@teams.test", company_name="Teams")
    company_id = str(ceo["user"]["company_id"])

    members = {}
    for suffix in ("One", "Two"):
        email = f"team{suffix.lower()}@teams.test"
        members[suffix] = signup(client, f"Team{suffix}", email, role="Employee", company_id=company_id)
        approved = client.post("/api/admin/approve-user", headers=auth(ceo["token"]), json={
            "email": email, "stance": "Engineering", "permissions": [],
        })
        assert approved.status_code == 200

    created = client.post("/api/teams/save", headers=auth(ceo["token"]), json={
        "name": "Frontend Team",
        "manager_email": "teamone@teams.test",
        "members": ["teamtwo@teams.test"],
    })
    assert created.status_code == 200, created.get_json()
    teams = created.get_json()["teams"]
    assert len(teams) == 1
    team = teams[0]
    assert team["name"] == "Frontend Team"
    assert team["manager_email"] == "teamone@teams.test"
    assert {m["email"] for m in team["members"]} == {"teamone@teams.test", "teamtwo@teams.test"}

    assigned = client.post("/api/tasks", headers=auth(ceo["token"]), json={
        "title": "Ship the header",
        "description": "Both of you review it.",
        "team_id": team["id"],
        "priority": "High",
    })
    assert assigned.status_code == 200, assigned.get_json()
    assert assigned.get_json()["assigned_count"] == 2

    tasks = client.get("/api/data", headers=auth(ceo["token"])).get_json()["tasks"]
    team_tasks = [t for t in tasks if t["title"] == "Ship the header"]
    assert {t["assigned_to"] for t in team_tasks} == {"TeamOne", "TeamTwo"}
    assert {t["created_by"] for t in team_tasks} == {"TeamBoss"}

    # Employees cannot manage teams, and teams are workspace-scoped.
    assert client.post("/api/teams/save", headers=auth(members["One"]["token"]), json={
        "name": "Sneaky Team", "members": ["teamone@teams.test"],
    }).status_code == 403

    other = signup(client, "OtherBoss", "otherboss@teams.test", company_name="Other Teams")
    other_team = client.post("/api/teams/save", headers=auth(other["token"]), json={
        "name": "Frontend Team", "members": [other["user"]["email"]],
    })
    assert other_team.status_code == 200
    assert other_team.get_json()["teams"][0]["id"] != team["id"]
    assert len(client.get("/api/teams", headers=auth(ceo["token"])).get_json()["teams"]) == 1


def test_tasks_record_who_assigned_them(client):
    ceo = signup(client, "AuthorBoss", "authorboss@tasks.test", company_name="Authors")
    company_id = str(ceo["user"]["company_id"])
    employee = signup(client, "AuthorWorker", "authorworker@tasks.test", role="Employee",
                      company_id=company_id)
    assert client.post("/api/admin/approve-user", headers=auth(ceo["token"]), json={
        "email": "authorworker@tasks.test", "stance": "Ops", "permissions": [],
    }).status_code == 200

    created = client.post("/api/tasks", headers=auth(ceo["token"]), json={
        "title": "Write the brief", "assigned_to": "AuthorWorker",
    })
    assert created.status_code == 200, created.get_json()
    tasks = client.get("/api/data", headers=auth(employee["token"])).get_json()["tasks"]
    assert len(tasks) == 1
    assert tasks[0]["created_by"] == "AuthorBoss"


def test_routine_completion_records_the_first_completer(client):
    ceo = signup(client, "RoutineBoss", "routineboss@routines.test", company_name="Routine Co")
    enable_flow(client, ceo["token"])
    company_id = str(ceo["user"]["company_id"])
    worker = signup(client, "RoutineWorker", "routineworker@routines.test", role="Employee",
                    company_id=company_id)
    assert client.post("/api/admin/approve-user", headers=auth(ceo["token"]), json={
        "email": "routineworker@routines.test", "stance": "Ops", "permissions": [],
    }).status_code == 200
    assert client.post("/api/routines", headers=auth(ceo["token"]), json={
        "title": "Open the shop", "assigned_to": "RoutineWorker",
    }).status_code == 200

    routine = client.get("/api/data", headers=auth(worker["token"])).get_json()["routines"][0]
    assert routine["today_done_by"] == ""
    assert client.post("/api/routines/complete", headers=auth(worker["token"]),
                       json={"routine_id": routine["id"]}).status_code == 200
    routines = client.get("/api/data", headers=auth(ceo["token"])).get_json()["routines"]
    assert routines[0]["today_status"] == "Completed"
    assert routines[0]["today_done_by"] == "RoutineWorker"

    # A later completion must not steal credit from the first person.
    assert client.post("/api/routines/complete", headers=auth(ceo["token"]),
                       json={"routine_id": routine["id"]}).status_code == 200
    routines = client.get("/api/data", headers=auth(ceo["token"])).get_json()["routines"]
    assert routines[0]["today_done_by"] == "RoutineWorker"


# ---------------------------------------------------------------------------
# Payments fail closed without PayU config, proof photos, AI allowance, password reset
# ---------------------------------------------------------------------------
def test_flow_payments_require_configuration_and_cannot_be_bypassed(client, monkeypatch):
    import subprocess
    code = ("import os,tempfile;os.environ['DATA_DIR']=tempfile.mkdtemp();"
            "os.environ.pop('FLOW_PAYMENT_PROVIDER',None);import Tasko;"
            "print(Tasko.FLOW_PAYMENT_PROVIDER)")
    env = dict(os.environ, PYTHONPATH=os.pathsep.join(sys.path))
    env.pop("FLOW_PAYMENT_PROVIDER", None)
    out = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, env=env,
                         cwd=os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    assert out.stdout.strip().splitlines()[-1] == "payu", out.stderr[-400:]

    ceo = signup(client, "Cheap", "cheap@pay.test", company_name="Free Co")

    # Provider explicitly switched off.
    monkeypatch.setattr(Tasko, "FLOW_PAYMENT_PROVIDER", "none")
    assert start_flow_checkout(client, ceo["token"]).status_code == 503

    # Missing salt must fail closed with a clear code instead of a broken payment page.
    monkeypatch.setattr(Tasko, "FLOW_PAYMENT_PROVIDER", "payu")
    monkeypatch.setattr(Tasko, "PAYU_MERCHANT_SALT", "")
    missing = start_flow_checkout(client, ceo["token"])
    assert missing.status_code == 503
    assert missing.get_json()["code"] == "payu_not_configured"

    # The old free "confirm" endpoint is gone.
    assert client.post("/api/flow/confirm", headers=auth(ceo["token"]),
                       json={"checkout_id": "anything"}).status_code == 404
    assert client.post("/api/chat", headers=auth(ceo["token"]), json={"text": "hi"}).status_code == 402


def test_payu_mode_alias_is_supported():
    """Railway users often name the variable PAYU_MODE; it must work like PAYU_ENV."""
    import subprocess
    # Block python-dotenv in the child so a developer's real .env (which may set
    # PAYU_ENV) cannot override the environment this test is isolating.
    code = ("import sys;sys.modules['dotenv']=None;"
            "import os,tempfile;os.environ['DATA_DIR']=tempfile.mkdtemp();"
            "os.environ.pop('PAYU_ENV',None);os.environ['PAYU_MODE']='live';"
            "import Tasko;print(Tasko.PAYU_ENV)")
    env = dict(os.environ, PYTHONPATH=os.pathsep.join(sys.path))
    env.pop("PAYU_ENV", None)
    env["PAYU_MODE"] = "live"
    out = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, env=env,
                         cwd=os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    assert out.stdout.strip().splitlines()[-1] == "live", out.stderr[-400:]


def test_big_proof_photos_are_shrunk_and_stored_as_jpeg(client, monkeypatch):
    import base64
    import io

    from PIL import Image

    monkeypatch.setattr(Tasko, "client", _fake_gemini())
    employee, task_id, _small = _employee_task(client, "S")
    buf = io.BytesIO()
    Image.new("RGBA", (3200, 2400), (200, 30, 30, 255)).save(buf, format="PNG")
    big = base64.b64encode(buf.getvalue()).decode()
    response = client.post("/api/tasks/verify-proof", headers=auth(employee["token"]), json={"task_id": task_id, "image": big})
    assert response.status_code == 200, response.get_json()
    stored = client.get(f"/api/tasks/proof/{task_id}", headers=auth(employee["token"]))
    assert stored.status_code == 200 and stored.mimetype == "image/jpeg"
    with Image.open(io.BytesIO(stored.data)) as img:
        assert img.format == "JPEG" and max(img.size) <= Tasko.PROOF_MAX_SIDE
    assert len(stored.data) < len(buf.getvalue())


def test_old_proof_photos_are_deleted(monkeypatch):
    import time as _time

    old_file = os.path.join(Tasko.PROOFS_DIR, "old_proof_test.jpg")
    new_file = os.path.join(Tasko.PROOFS_DIR, "new_proof_test.jpg")
    for path in (old_file, new_file):
        with open(path, "wb") as f:
            f.write(b"x")
    ancient = _time.time() - 200 * 86400
    os.utime(old_file, (ancient, ancient))
    monkeypatch.setattr(Tasko, "PROOF_RETENTION_DAYS", 90)
    assert Tasko.cleanup_old_proofs(force=True) >= 1
    assert not os.path.exists(old_file) and os.path.exists(new_file)
    os.remove(new_file)


def test_daily_ai_allowance_is_enforced_and_failures_are_refunded(client, monkeypatch):
    class Rejecting:
        class models:
            @staticmethod
            def generate_content(**kwargs):
                class R:
                    parsed = type("P", (), {"model_dump": lambda self: {"passed": False, "reason": "Not done."}})()
                return R()

    monkeypatch.setattr(Tasko, "AI_DAILY_LIMIT", 1)
    employee, task_id, image = _employee_task(client, "L")
    body = {"task_id": task_id, "image": image, "mime_type": "image/jpeg"}

    # An AI outage must not use up the allowance...
    monkeypatch.setattr(Tasko, "client", _fake_gemini(fail_models=set(Tasko.GEMINI_MODELS), error="500 internal"))
    assert client.post("/api/tasks/verify-proof", headers=auth(employee["token"]), json=body).status_code in (502, 503)
    # ...so the next real check still works (and is rejected, so the task stays open)...
    Tasko.clear_rate_limits()
    monkeypatch.setattr(Tasko, "client", Rejecting())
    first = client.post("/api/tasks/verify-proof", headers=auth(employee["token"]), json=body)
    assert first.status_code == 200 and first.get_json()["status"] == "Failed"
    # ...and the one after that hits the daily limit (with a fresh image so it is not
    # rejected as a duplicate before reaching the allowance check).
    Tasko.clear_rate_limits()
    import base64 as _b64
    import io as _io
    from PIL import Image as _Image, ImageDraw as _ImageDraw
    buffer = _io.BytesIO()
    _img = _Image.new("RGB", (48, 48), "navy")
    _draw = _ImageDraw.Draw(_img)
    _draw.rectangle((0, 0, 24, 24), fill="white")
    _draw.rectangle((24, 24, 48, 48), fill="white")
    _img.save(buffer, format="JPEG")
    second = client.post("/api/tasks/verify-proof", headers=auth(employee["token"]), json={
        "task_id": task_id, "image": _b64.b64encode(buffer.getvalue()).decode(), "mime_type": "image/jpeg"
    })
    assert second.status_code == 429 and "AI proof checks" in second.get_json()["error"]


def test_ai_allowance_scales_with_company_size_and_flow_is_unlimited(client):
    assert Tasko.AI_DAILY_LIMIT == 50
    assert Tasko.AI_DAILY_LIMIT_LARGE == 75

    small, small_id = workspace_with_people(client, "AiSmall", total=50)
    large, large_id = workspace_with_people(client, "AiLarge", total=51)
    with Tasko.get_db() as conn:
        assert Tasko.ai_daily_limit(conn, small_id, False) == 50
        assert Tasko.ai_daily_limit(conn, large_id, False) == 75
        assert Tasko.ai_daily_limit(conn, small_id, True) is None
        assert Tasko.ai_daily_limit(conn, large_id, True) is None


def test_ai_limit_uses_the_large_band_and_flow_removes_the_cap(client, monkeypatch):
    import time as _time

    monkeypatch.setattr(Tasko, "AI_DAILY_LIMIT", 1)
    monkeypatch.setattr(Tasko, "AI_DAILY_LIMIT_LARGE", 2)
    ceo, company_id = workspace_with_people(client, "AiFlow", total=51)
    now = int(_time.time())

    with Tasko.get_db() as conn:
        conn.execute("INSERT INTO ai_log (company_id, ts) VALUES (?, ?)", (company_id, now))
    with Tasko.get_db() as conn:
        assert Tasko.ai_limit_error(conn, company_id) is None  # the large free band allows a 2nd check
        conn.execute("INSERT INTO ai_log (company_id, ts) VALUES (?, ?)", (company_id, now))
    with Tasko.get_db() as conn:
        error = Tasko.ai_limit_error(conn, company_id)
    assert error is not None and error[1] == 429 and "2 AI proof checks" in error[0]

    enable_flow(client, ceo["token"], billing_mode="company", headcount_tier="51-100",
                company_size=51)
    with Tasko.get_db() as conn:
        conn.executemany("INSERT INTO ai_log (company_id, ts) VALUES (?, ?)",
                         [(company_id, now)] * 20)
    with Tasko.get_db() as conn:
        assert Tasko.ai_daily_limit(conn, company_id, True) is None
        assert Tasko.ai_limit_error(conn, company_id) is None


def _forgot(client, email):
    return client.post("/api/password/forgot", json={"email": email})


def _reset(client, email, code, new_password="brand-new-password-9"):
    return client.post("/api/password/reset", json={"email": email, "code": code, "new_password": new_password})


def test_forgot_password_full_flow_revokes_old_sessions(client):
    ceo = signup(client, "Pat", "pat@reset.test", company_name="Reset Co")
    company_id = str(ceo["user"]["company_id"])
    old_token = ceo["token"]

    assert _forgot(client, "pat@reset.test").status_code == 200
    code = SENT_RESET["pat@reset.test"]
    assert len(code) == 6
    wrong = "000000" if code != "000000" else "111111"
    bad = _reset(client, "pat@reset.test", wrong)
    assert bad.status_code == 400 and "4 tries left" in bad.get_json()["error"]
    assert _reset(client, "pat@reset.test", code, new_password="short").status_code == 400  # weak password does not burn the code

    done = _reset(client, "pat@reset.test", code)
    assert done.status_code == 200
    assert client.get("/api/data", headers=auth(done.get_json()["token"])).status_code == 200  # signed in right away
    assert client.get("/api/data", headers=auth(old_token)).status_code == 401  # old sessions are dead
    assert client.post("/api/login", json={"email": "pat@reset.test", "password": "correct-horse-battery", "company_id": company_id}).status_code == 401
    assert client.post("/api/login", json={"email": "pat@reset.test", "password": "brand-new-password-9", "company_id": company_id}).status_code == 200
    assert _reset(client, "pat@reset.test", code).status_code == 400  # a code works only once


def test_forgot_password_does_not_reveal_which_emails_exist(client):
    unknown = _forgot(client, "nobody@reset.test")
    assert unknown.status_code == 200 and "nobody@reset.test" not in SENT_RESET
    signup(client, "Quin", "quin@reset.test", company_name="Q Co")
    known = _forgot(client, "quin@reset.test")
    assert known.status_code == 200 and known.get_json() == unknown.get_json()
    assert "quin@reset.test" in SENT_RESET


def test_forgot_password_cooldown_lockout_and_kicked_users(client):
    ceo = signup(client, "Rae", "rae@reset.test", company_name="Rae Co")
    company_id = str(ceo["user"]["company_id"])
    _forgot(client, "rae@reset.test")
    first_code = SENT_RESET["rae@reset.test"]
    _forgot(client, "rae@reset.test")  # inside the 60 s cooldown: no second e-mail, same code stays valid
    assert SENT_RESET["rae@reset.test"] == first_code

    wrong = "000000" if first_code != "000000" else "111111"
    for _ in range(5):
        _reset(client, "rae@reset.test", wrong)
    assert _reset(client, "rae@reset.test", first_code).status_code in (400, 429)  # locked after 5 wrong tries

    signup(client, "Sam", "sam@reset.test", role="Employee", company_id=company_id)
    assert client.post("/api/admin/kick-employee", headers=auth(ceo["token"]), json={"email": "sam@reset.test"}).status_code == 200
    assert _forgot(client, "sam@reset.test").status_code == 200
    assert "sam@reset.test" not in SENT_RESET  # removed members get no reset e-mail

# ---------------------------------------------------------------------------
# PC-locked admin console and Notification Center
# ---------------------------------------------------------------------------
def test_admin_console_is_hidden_without_the_pc_cookie(client):
    for path in ("/admin", "/admin/analytics", "/admin/commands", "/admin/api/analytics"):
        assert client.get(path).status_code == 404, path
    assert client.post("/admin/unlock", data={"token": "definitely-wrong"}).status_code == 404
    assert client.get("/admin/analytics").status_code == 404
    # Method probes must not reveal the admin routes either.
    assert client.get("/admin/commands/send").status_code == 404
    assert client.post("/admin/api/analytics").status_code == 404


def test_admin_unlock_rejects_non_ascii_or_wrong_tokens(client):
    assert client.post("/admin/unlock", data={"token": "%C3%A9"}).status_code == 404
    assert client.post("/admin/unlock", data={"token": "wrong"}).status_code == 404
    assert client.get("/admin/analytics").status_code == 404


def test_health_check_and_admin_backup(client):
    health = client.get("/healthz")
    assert health.status_code == 200
    assert health.get_json()["database"] == "ok"
    assert client.get("/livez").status_code == 200
    assert client.get("/admin/backup").status_code == 404

    path = Tasko.create_db_backup(force=True)
    assert path and os.path.exists(path)
    with sqlite3.connect(path) as conn:
        assert conn.execute("SELECT COUNT(*) FROM users").fetchone()[0] >= 0

    unlock_admin(client)
    download = client.get("/admin/backup")
    assert download.status_code == 200
    assert download.data.startswith(b"SQLite format 3")


def test_admin_unlock_rate_limit_counts_bad_tokens():
    Tasko.clear_rate_limits()
    bad = Tasko.app.test_client()
    for _ in range(20):
        response = bad.post("/admin/unlock", data={"token": "wrong"},
                            environ_base={"REMOTE_ADDR": "10.9.9.9"})
        assert response.status_code == 404
    # The 21st request is rejected by the limiter, even with the correct secret.
    locked = bad.post("/admin/unlock", data={"token": Tasko.ADMIN_DEVICE_SECRET},
                      environ_base={"REMOTE_ADDR": "10.9.9.9"})
    assert locked.status_code == 404
    Tasko.clear_rate_limits()


def test_intro_and_sound_controls_are_present(client):
    page = client.get("/app").get_data(as_text=True)
    for marker in ('id="introModal"', 'id="soundToggle"', 'id="introNextBtn"',
                   "openIntro", "introNext", "playChime", "tasko_sound_muted",
                   "Silent mode", 'id="tourLayer"', "startWalkthrough", "tourNext",
                   "Interactive walkthrough", "startWalkthrough(true)"):
        assert marker in page, marker


def test_sensitive_apis_reject_missing_sessions_without_500(client):
    unauthenticated = Tasko.app.test_client()
    checks = [
        ("get", "/api/data"),
        ("get", "/api/history"),
        ("get", "/api/history/export"),
        ("get", "/api/notifications"),
        ("get", "/api/notifications/count"),
        ("get", "/api/admin/pending-users"),
        ("get", "/api/flow/status"),
        ("post", "/api/tasks"),
        ("post", "/api/chat"),
        ("post", "/api/admin/update-company"),
    ]
    for method, path in checks:
        response = getattr(unauthenticated, method)(path)
        assert response.status_code in (401, 403), (method, path, response.status_code)


def test_ai_confidence_columns_exist(client):
    with Tasko.get_db() as conn:
        columns = {row["name"] for row in conn.execute("PRAGMA table_info(tasks)").fetchall()}
    assert {"ai_confidence", "ai_needs_review"}.issubset(columns)


def test_admin_unlock_without_token_shows_a_form(client):
    page = client.get("/admin/unlock")
    assert page.status_code == 200
    assert "Admin unlock" in page.get_data(as_text=True)
    # Trailing slash should work too instead of a confusing 404.
    assert client.get("/admin/unlock/").status_code == 200


def test_admin_unlock_sets_a_long_lived_pc_cookie_and_can_be_locked(client):
    unlock = unlock_admin(client)
    cookie = unlock.headers.get("Set-Cookie", "")
    assert Tasko.ADMIN_COOKIE_NAME in cookie
    assert "HttpOnly" in cookie
    assert "SameSite=Strict" in cookie
    assert f"Max-Age={Tasko.ADMIN_COOKIE_MAX_AGE}" in cookie
    assert "Secure" not in cookie  # test client uses http

    page = client.get("/admin/analytics")
    assert page.status_code == 200
    assert "Analytics" in page.get_data(as_text=True)
    assert client.get("/admin/commands").status_code == 200
    assert client.get("/admin/api/analytics").status_code == 200

    locked = client.get("/admin/lock")
    assert locked.status_code == 302
    assert client.get("/admin/analytics").status_code == 404


def test_admin_cookie_is_secure_over_https_and_dies_with_the_secret(client, monkeypatch):
    unlock = client.post(
        "/admin/unlock", data={"token": Tasko.ADMIN_DEVICE_SECRET},
        base_url="https://taskoworkspace.test"
    )
    assert unlock.status_code == 302
    cookie = unlock.headers.get("Set-Cookie", "")
    assert "Secure" in cookie
    assert "SameSite=Strict" in cookie
    assert client.get("/admin/analytics", base_url="https://taskoworkspace.test").status_code == 200

    # Rotating the secret invalidates the old PC cookie.
    monkeypatch.setattr(Tasko, "ADMIN_DEVICE_SECRET", "a-different-secret")
    assert client.get("/admin/analytics", base_url="https://taskoworkspace.test").status_code == 404


def test_admin_is_disabled_when_the_secret_is_missing(client, monkeypatch):
    monkeypatch.setattr(Tasko, "ADMIN_DEVICE_SECRET", "")
    assert client.post("/admin/unlock", data={"token": "anything"}).status_code == 404
    client.set_cookie(Tasko.ADMIN_COOKIE_NAME, "forged-cookie")
    assert client.get("/admin/analytics").status_code == 404
    assert client.get("/admin/api/analytics").status_code == 404


def test_admin_rejects_a_forged_cookie(client):
    client.set_cookie(Tasko.ADMIN_COOKIE_NAME, "not-a-signed-value")
    assert client.get("/admin/analytics").status_code == 404
    assert client.get("/admin/api/analytics").status_code == 404


def test_admin_analytics_counts_roles_and_revenue(client):
    import time as _time

    unlock_admin(client)
    before = client.get("/admin/api/analytics").get_json()

    ceo_one = signup(client, "AnaBossOne", "anaboss1@admin.test", company_name="Analytics One")
    ceo_two = signup(client, "AnaBossTwo", "anaboss2@admin.test", company_name="Analytics Two")
    company_one = str(ceo_one["user"]["company_id"])
    add_approved_members(company_one, 3, "analytics")

    now = int(_time.time())
    with Tasko.get_db() as conn:
        conn.execute("UPDATE users SET last_seen_at = ? WHERE email = ?", (now, "anaboss1@admin.test"))
        conn.execute("UPDATE users SET last_seen_at = ? WHERE email = ?", (now, "analytics0@bulk.test"))
        conn.execute("UPDATE users SET last_seen_at = ? WHERE email = ?", (now, "analytics1@bulk.test"))
        conn.execute("UPDATE users SET last_seen_at = 0 WHERE email IN (?, ?)",
                     ("anaboss2@admin.test", "analytics2@bulk.test"))

    after = client.get("/admin/api/analytics").get_json()
    assert after["users"]["total"] - before["users"]["total"] == 5
    assert after["users"]["online"] - before["users"]["online"] == 3
    assert after["roles"]["ceo"]["total"] - before["roles"]["ceo"]["total"] == 2
    assert after["roles"]["ceo"]["online"] - before["roles"]["ceo"]["online"] == 1
    assert after["roles"]["employee"]["total"] - before["roles"]["employee"]["total"] == 3
    assert after["roles"]["employee"]["online"] - before["roles"]["employee"]["online"] == 2
    online = after["users"]["online"]
    total = after["users"]["total"]
    assert after["roles"]["ceo"]["online_percent"] == round(after["roles"]["ceo"]["online"] * 100.0 / online, 1)
    assert after["roles"]["employee"]["online_percent"] == round(after["roles"]["employee"]["online"] * 100.0 / online, 1)
    assert after["roles"]["ceo"]["total_percent"] == round(after["roles"]["ceo"]["total"] * 100.0 / total, 1)
    assert after["roles"]["employee"]["total_percent"] == round(after["roles"]["employee"]["total"] * 100.0 / total, 1)

    # No paid purchase in this test yet (earlier tests may already have some).
    paid_before = before["monetization"]["paid_transactions"]
    revenue_before = before["monetization"]["revenue_paise"]
    flow_before = before["monetization"]["active_flow_workspaces"]

    add_approved_members(company_one, 47, "anafill")
    enable_flow(client, ceo_one["token"], "company", "51-100", company_size=100)
    paid = client.get("/admin/api/analytics").get_json()
    assert paid["monetization"]["has_paid_plan"] is True
    assert paid["monetization"]["paid_transactions"] == paid_before + 1
    assert paid["monetization"]["revenue_paise"] == revenue_before + 799900
    assert paid["monetization"]["revenue_inr"] == round((revenue_before + 799900) / 100.0, 2)
    assert paid["monetization"]["active_flow_workspaces"] == flow_before + 1
    assert any(p["amount_paise"] == 799900 and p["status"] == "paid"
               for p in paid["recent_payments"])
    assert any(s["company_name"] == "Analytics One" for s in paid["recent_signups"])


def test_admin_metrics_percentage_math_in_isolation():
    """2 CEOs (1 online) + 3 employees (2 online): exact percentages."""
    import time as _time

    conn = sqlite3.connect(":memory:")
    conn.row_factory = sqlite3.Row
    conn.executescript("""
        CREATE TABLE users (email TEXT PRIMARY KEY, name TEXT, role TEXT, status TEXT,
            company_id TEXT, company_name TEXT, last_seen_at INTEGER DEFAULT 0,
            created_at INTEGER DEFAULT 0);
        CREATE TABLE workspace_plans (company_id TEXT PRIMARY KEY, plan_tier TEXT,
            plan_expires_at INTEGER, updated_at INTEGER DEFAULT 0);
        CREATE TABLE checkout_sessions (id TEXT PRIMARY KEY, company_id TEXT, email TEXT,
            billing_mode TEXT, headcount_tier TEXT, amount_paise INTEGER, status TEXT,
            payu_status TEXT DEFAULT '', provider TEXT DEFAULT 'payu', created_at INTEGER, paid_at INTEGER);
    """)
    now = int(_time.time())
    rows = [
        ("ceo1@x.test", "CEO One", "CEO", "Approved", "C1", "One", now, 0),
        ("ceo2@x.test", "CEO Two", "CEO", "Approved", "C2", "Two", 0, 0),
        ("emp1@x.test", "Emp One", "Employee", "Approved", "C1", "One", now, 0),
        ("emp2@x.test", "Emp Two", "Employee", "Approved", "C1", "One", now, 0),
        ("emp3@x.test", "Emp Three", "Employee", "Approved", "C1", "One", 0, 0),
    ]
    conn.executemany("INSERT INTO users VALUES (?, ?, ?, ?, ?, ?, ?, ?)", rows)
    metrics = Tasko._admin_metrics(conn)
    assert metrics["users"] == {"online": 3, "total": 5, "online_percent": 60.0}
    assert metrics["roles"]["ceo"]["online"] == 1
    assert metrics["roles"]["ceo"]["total"] == 2
    assert metrics["roles"]["ceo"]["online_percent"] == 33.3
    assert metrics["roles"]["ceo"]["total_percent"] == 40.0
    assert metrics["roles"]["employee"]["online"] == 2
    assert metrics["roles"]["employee"]["total"] == 3
    assert metrics["roles"]["employee"]["online_percent"] == 66.7
    assert metrics["roles"]["employee"]["total_percent"] == 60.0
    assert metrics["monetization"]["has_paid_plan"] is False
    assert metrics["monetization"]["revenue_inr"] == 0.0
    conn.close()


def test_universal_commands_reach_audience_and_can_be_recalled(client):
    ceo, employee, company_id = _workspace_with_employee(client, "Notify")
    employee_headers = auth(employee["token"])
    ceo_headers = auth(ceo["token"])
    unlock_admin(client)

    employee_before = client.get("/api/notifications/count", headers=employee_headers).get_json()["unread_count"]
    ceo_before = client.get("/api/notifications/count", headers=ceo_headers).get_json()["unread_count"]

    sent = client.post("/admin/commands/send", data={
        "title": "All-hands update",
        "body": "The workspace now supports universal commands.",
        "severity": "update",
        "audience": "all",
        "link_url": "/app",
        "link_label": "Open Tasko",
    })
    assert sent.status_code == 302

    employee_list = client.get("/api/notifications", headers=employee_headers).get_json()
    assert employee_list["unread_count"] == employee_before + 1
    assert any(n["title"] == "All-hands update" for n in employee_list["notifications"])

    ceo_only = client.post("/admin/commands/send", data={
        "title": "CEO-only note",
        "body": "Renew Flow before the next billing cycle.",
        "severity": "warning",
        "audience": "ceo",
    })
    assert ceo_only.status_code == 302

    # Employees must not receive a CEO-only broadcast.
    employee_after = client.get("/api/notifications/count", headers=employee_headers).get_json()["unread_count"]
    assert employee_after == employee_before + 1
    ceo_after = client.get("/api/notifications/count", headers=ceo_headers).get_json()["unread_count"]
    assert ceo_after == ceo_before + 2

    page = client.get("/admin/commands").get_data(as_text=True)
    assert "All-hands update" in page and "CEO-only note" in page

    with Tasko.get_db() as conn:
        cid = conn.execute(
            "SELECT id FROM system_notifications WHERE title = 'CEO-only note' ORDER BY id DESC LIMIT 1"
        ).fetchone()["id"]

    assert client.post("/admin/commands/recall", data={"notification_id": cid}).status_code == 302
    ceo_recalled = client.get("/api/notifications/count", headers=ceo_headers).get_json()["unread_count"]
    assert ceo_recalled == ceo_before + 1
    assert "Recalled" in client.get("/admin/commands").get_data(as_text=True)

    # Links are validated: javascript: must never be stored.
    with Tasko.get_db() as conn:
        count_before = conn.execute("SELECT COUNT(*) AS c FROM system_notifications").fetchone()["c"]
    bad = client.post("/admin/commands/send", data={
        "title": "Bad link", "body": "x", "severity": "info",
        "audience": "all", "link_url": "javascript:alert(1)",
    })
    assert bad.status_code == 302
    with Tasko.get_db() as conn:
        count_after = conn.execute("SELECT COUNT(*) AS c FROM system_notifications").fetchone()["c"]
    assert count_after == count_before


def test_notification_read_state_is_per_user(client):
    ceo, employee, company_id = _workspace_with_employee(client, "Reads")
    employee_headers = auth(employee["token"])
    ceo_headers = auth(ceo["token"])
    unlock_admin(client)

    employee_before = client.get("/api/notifications/count", headers=employee_headers).get_json()["unread_count"]
    ceo_before = client.get("/api/notifications/count", headers=ceo_headers).get_json()["unread_count"]

    for index in (1, 2):
        assert client.post("/admin/commands/send", data={
            "title": f"Read test {index}",
            "body": f"Message {index}",
            "severity": "info",
            "audience": "all",
        }).status_code == 302

    listing = client.get("/api/notifications", headers=employee_headers).get_json()
    assert listing["unread_count"] == employee_before + 2
    targets = [n for n in listing["notifications"] if n["title"].startswith("Read test ")]
    assert len(targets) == 2

    first = client.post("/api/notifications/read", headers=employee_headers,
                        json={"notification_id": targets[0]["id"]})
    assert first.status_code == 200
    assert first.get_json()["unread_count"] == employee_before + 1
    # Marking the same notification again is idempotent.
    repeat = client.post("/api/notifications/read", headers=employee_headers,
                         json={"notification_id": targets[0]["id"]})
    assert repeat.get_json()["unread_count"] == employee_before + 1

    # Another user still has both unread.
    assert client.get("/api/notifications/count", headers=ceo_headers).get_json()["unread_count"] == ceo_before + 2

    all_read = client.post("/api/notifications/read-all", headers=employee_headers)
    assert all_read.status_code == 200
    assert client.get("/api/notifications/count", headers=employee_headers).get_json()["unread_count"] == 0
    assert client.get("/api/notifications/count", headers=ceo_headers).get_json()["unread_count"] == ceo_before + 2

    # Notification APIs require a valid session (the shared client now has a cookie).
    assert Tasko.app.test_client().get("/api/notifications").status_code == 401
    assert Tasko.app.test_client().get("/api/notifications/count").status_code == 401


def test_last_seen_updates_but_is_throttled(client):
    ceo = signup(client, "SeenBoss", "seenboss@seen.test", company_name="Seen Co")
    headers = auth(ceo["token"])
    assert client.get("/api/flow/status", headers=headers).status_code == 200

    with Tasko.get_db() as conn:
        first = conn.execute("SELECT last_seen_at FROM users WHERE email = ?",
                             ("seenboss@seen.test",)).fetchone()["last_seen_at"]
    assert int(first) > 0

    client.get("/api/flow/status", headers=headers)
    with Tasko.get_db() as conn:
        second = conn.execute("SELECT last_seen_at FROM users WHERE email = ?",
                              ("seenboss@seen.test",)).fetchone()["last_seen_at"]
    assert int(second) == int(first)
