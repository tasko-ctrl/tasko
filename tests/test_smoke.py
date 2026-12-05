"""Smoke tests for the core Tasko flows.

They run against a throwaway SQLite database in a temp folder, so the real
``tasko_data`` folder is never touched.
"""

import hashlib  # noqa: E402
import os
import sys
import tempfile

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
os.environ["PAYU_MERCHANT_SALT"] = "test-merchant-salt"
os.environ["PAYU_ENV"] = "test"
os.environ["PUBLIC_BASE_URL"] = "https://tasko.test"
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
    Tasko._rate_hits.clear()  # the sign-up rate limit would otherwise trip after ~15 sign-ups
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


PAYU_TEST_KEY = "test-merchant-key"
PAYU_TEST_SALT = "test-merchant-salt"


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


def start_flow_checkout(client, token, billing_mode="company", headcount_tier="2-10", **extra):
    body = {"billing_mode": billing_mode, "headcount_tier": headcount_tier}
    body.update(extra)
    return client.post("/api/flow/checkout", headers=auth(token), json=body)


def enable_flow(client, token, billing_mode="company", headcount_tier="2-10"):
    """Create a checkout, deliver a valid PayU success reply, and return the new status."""
    started = start_flow_checkout(client, token, billing_mode, headcount_tier)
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
    assert response.get_json() == {"ok": True}


def test_landing_and_app_pages(client):
    assert client.get("/").status_code == 200
    assert client.get("/app").status_code == 200
    assert client.get("/api/does-not-exist").status_code == 404
    # The app ships PayU's hosted-checkout form and no local simulation control.
    page = client.get("/app").get_data(as_text=True)
    assert "startFlowCheckout" in page
    assert "Simulate successful payment" not in page
    # PayU's cross-origin form POST must survive the CSP.
    csp = client.get("/app").headers["Content-Security-Policy"]
    assert "form-action *" in csp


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
    assert status["flow"]["price_per_seat"] == 199
    assert status["flow"]["company_prices"]["200+"] == 1599
    assert status["flow"]["provider"] == "payu"
    assert status["flow"]["payment_ready"] is True

    company = start_flow_checkout(client, ceo["token"], "company", "100-200").get_json()["checkout"]
    assert company["amount_paise"] == 109900
    assert company["provider"] == "payu"
    assert company["action"] == "https://test.payu.in/_payment"
    assert company["params"]["txnid"] == company["txnid"]
    assert company["params"]["amount"] == "1099.00"

    individual = start_flow_checkout(client, ceo["token"], "individual", "2-10").get_json()["checkout"]
    assert individual["amount_paise"] == 19900
    assert individual["seats"] == 1

    bad = start_flow_checkout(client, ceo["token"], "company", "500+")
    assert bad.status_code == 400

    # PayU redirects the browser to its success URL with a signed reply.
    confirmed = deliver_payu(client, individual, path="/api/payu/success")
    assert confirmed.status_code == 303
    assert confirmed.headers["Location"].startswith("https://tasko.test/app?flow=success")
    flow = client.get("/api/flow/status", headers=headers).get_json()["flow"]
    assert flow["active"] is True and flow["tier"] == "flow"
    assert flow["billing_mode"] == "individual"
    assert flow["plan_expires_at"] > int(_time.time())

    # A replayed webhook for the same payment must not extend the plan again.
    first_expiry = flow["plan_expires_at"]
    replay = deliver_payu(client, individual)
    assert replay.status_code == 200
    assert client.get("/api/flow/status", headers=headers).get_json()["flow"]["plan_expires_at"] == first_expiry

    unlocked = client.post("/api/chat", headers=headers, json={"text": "Flow is on"})
    assert unlocked.status_code == 200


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
    checkout = start_flow_checkout(client, ceo["token"], "per_seat", "2-10")
    assert checkout.status_code == 200, checkout.get_json()
    body = checkout.get_json()["checkout"]
    assert body["billing_mode"] == "individual"
    assert body["amount_paise"] == 19900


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
    checkout = start_flow_checkout(client, ceo["token"], "company", "2-10").get_json()["checkout"]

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

    # Employees cannot read the CEO's request list or start a checkout.
    assert client.get("/api/flow/requests", headers=employee_headers).status_code == 403
    assert client.post("/api/flow/checkout", headers=employee_headers, json={
        "billing_mode": "company", "headcount_tier": "2-10",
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

    # Once Flow is bought, pending/seen requests are closed automatically.
    enable_flow(client, ceo["token"])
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
        conn.execute("UPDATE workspace_plans SET plan_expires_at = 1 WHERE company_id = ?",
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
    fields = payu_reply(checkout, amount="509.00")
    fields["additional_charges"] = "10.00"
    fields["hash"] = payu_reverse_hash(fields)
    delivered = client.post("/api/payu/webhook", data=fields)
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
    product = "Tasko Flow - per-seat - 30 days"
    params = {
        "key": key, "txnid": "TF123", "amount": "199.00", "productinfo": product,
        "firstname": "Asha", "email": "asha@example.com",
        "udf1": "tasko-flow", "udf2": "individual", "udf3": "", "udf4": "1", "udf5": "1",
    }
    request_string = (
        "merchantKey|TF123|199.00|Tasko Flow - per-seat - 30 days|Asha|asha@example.com"
        "|tasko-flow|individual||1|1||||||abc123salt"
    )
    assert Tasko.payu_request_hash(params, salt) == \
        hashlib.sha512(request_string.encode("utf-8")).hexdigest()

    reply = {
        "status": "success", "udf1": "tasko-flow", "udf2": "individual", "udf3": "",
        "udf4": "1", "udf5": "1", "email": "asha@example.com", "firstname": "Asha",
        "productinfo": product, "amount": "199.00", "txnid": "TF123", "key": key,
    }
    response_string = (
        "abc123salt|success||||||1|1||individual|tasko-flow|asha@example.com|Asha"
        "|Tasko Flow - per-seat - 30 days|199.00|TF123|merchantKey"
    )
    assert Tasko.payu_response_hash(reply, salt) == \
        hashlib.sha512(response_string.encode("utf-8")).hexdigest()

    # additional_charges is prefixed to the reverse hash when PayU posts it.
    reply["additional_charges"] = "12.50"
    assert Tasko.payu_response_hash(reply, salt) == \
        hashlib.sha512(("12.50|" + response_string).encode("utf-8")).hexdigest()

    assert Tasko.paise_to_payu_amount(109900) == "1099.00"
    assert Tasko.payu_amount_to_paise("1099.00") == 109900
    assert Tasko.payu_amount_to_paise("1099") == 109900
    assert Tasko.payu_amount_to_paise("1099.001") is None


def test_legal_pages_are_public(client):
    for path, needle in (("/terms", "Terms of Service"),
                         ("/privacy", "Privacy Policy"),
                         ("/refund", "Refunds")):
        page = client.get(path)
        assert page.status_code == 200, path
        assert needle in page.get_data(as_text=True), path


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
    assert status["required_tier"] == "2-10"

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


def test_company_checkout_rejects_a_band_below_the_people_limit(client):
    ceo = signup(client, "BigBoss", "bigboss@capacity.test", company_name="Big Capacity",
                 company_size=25)
    headers = auth(ceo["token"])

    too_small = client.post("/api/flow/checkout", headers=headers, json={
        "billing_mode": "company", "headcount_tier": "2-10",
    })
    assert too_small.status_code == 400
    assert "10-50" in too_small.get_json()["error"]

    right_size = start_flow_checkout(client, ceo["token"], "company", "10-50")
    assert right_size.status_code == 200, right_size.get_json()
    checkout = right_size.get_json()["checkout"]
    assert checkout["amount_paise"] == 69900
    assert checkout["seat_limit"] == 25

    assert deliver_payu(client, checkout).status_code == 200
    flow = client.get("/api/flow/status", headers=headers).get_json()["flow"]
    assert flow["headcount_tier"] == "10-50"
    assert flow["seat_limit"] == 25


def test_ceo_can_change_the_people_limit_and_is_asked_to_upgrade(client):
    ceo = signup(client, "SizeBoss", "sizeboss@capacity.test", company_name="Size Co",
                 company_size=5)
    headers = auth(ceo["token"])
    enable_flow(client, ceo["token"], headcount_tier="2-10")

    shrunk = client.post("/api/admin/update-company-size", headers=headers, json={"company_size": 8})
    assert shrunk.status_code == 200, shrunk.get_json()
    assert shrunk.get_json()["flow"]["seat_limit"] == 8

    upgrade = client.post("/api/admin/update-company-size", headers=headers, json={"company_size": 25})
    assert upgrade.status_code == 402
    assert upgrade.get_json()["code"] == "flow_upgrade_required"
    assert upgrade.get_json()["required_tier"] == "10-50"

    # Checkout can carry the bigger requested limit so the upgrade completes in one step.
    started = start_flow_checkout(client, ceo["token"], "company", "10-50", company_size=25)
    assert started.status_code == 200, started.get_json()
    checkout = started.get_json()["checkout"]
    assert deliver_payu(client, checkout).status_code == 200
    assert client.get("/api/flow/status", headers=headers).get_json()["flow"]["seat_limit"] == 25

    # A limit below the people already inside is refused.
    small = client.post("/api/admin/update-company-size", headers=headers, json={"company_size": 0})
    assert small.status_code == 400

    employee = signup(client, "SizeHelper", "sizehelper@capacity.test", role="Employee",
                      company_id=str(ceo["user"]["company_id"]))
    assert client.post("/api/admin/update-company-size", headers=auth(employee["token"]),
                       json={"company_size": 30}).status_code == 403


def test_individual_plan_unlocks_only_the_seats_it_pays_for(client):
    ceo = signup(client, "SeatBoss", "seatboss@capacity.test", company_name="Seat Co",
                 company_size=10)
    headers = auth(ceo["token"])
    flow = enable_flow(client, ceo["token"], billing_mode="individual")["flow"]
    assert flow["seat_limit"] == 1

    full = start_signup(client, "SeatOne", "seatone@capacity.test", role="Employee",
                        company_id=str(ceo["user"]["company_id"]))
    assert full.status_code == 409

    upgrade = client.post("/api/admin/update-company-size", headers=headers, json={"company_size": 3})
    assert upgrade.status_code == 402
    assert upgrade.get_json()["billing_mode"] == "individual"

    started = client.post("/api/flow/checkout", headers=headers, json={
        "billing_mode": "individual", "company_size": 3,
    })
    assert started.status_code == 200, started.get_json()
    checkout = started.get_json()["checkout"]
    assert checkout["seats"] == 3
    assert checkout["amount_paise"] == 59700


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
    code = ("import os,tempfile;os.environ['DATA_DIR']=tempfile.mkdtemp();"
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
    monkeypatch.setattr(Tasko, "client", Rejecting())
    first = client.post("/api/tasks/verify-proof", headers=auth(employee["token"]), json=body)
    assert first.status_code == 200 and first.get_json()["status"] == "Failed"
    # ...and the one after that hits the daily limit.
    Tasko._rate_hits.clear()
    second = client.post("/api/tasks/verify-proof", headers=auth(employee["token"]), json=body)
    assert second.status_code == 429 and "AI proof checks" in second.get_json()["error"]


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
