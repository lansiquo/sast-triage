import os
import re
import json
import hmac
import hashlib
from importlib import reload
from pathlib import Path

import pytest
import requests
from fastapi.testclient import TestClient

HEX40 = re.compile(r"^[0-9a-f]{40}$")


def _sign(secret: str, body: bytes) -> str:
    return "sha256=" + hmac.new(secret.encode(), body, hashlib.sha256).hexdigest()


class _Resp:
    def __init__(self, status_code=200, json_obj=None, text="", headers=None, content=b""):
        self.status_code = status_code
        self._json = json_obj
        self.text = text
        self.reason = "OK" if status_code < 400 else "Error"
        self.headers = headers or {}
        self.content = content

    def json(self):
        if self._json is None:
            raise ValueError("No JSON")
        return self._json

    def raise_for_status(self):
        if self.status_code >= 400:
            raise requests.HTTPError(response=self)


@pytest.mark.integration
def test_pull_request_flow_integration(monkeypatch, tmp_path):
    # Required env for payload
    owner   = os.getenv("IT_OWNER") or "someone"
    repo    = os.getenv("IT_REPO") or "some-repo"
    prnum_s = os.getenv("IT_PR") or "123"
    if not prnum_s.isdigit():
        pytest.skip("IT_PR must be a number")
    prnum = int(prnum_s)

    # Webhook secret (ensure app sees it on import)
    secret = os.getenv("GITHUB_WEBHOOK_SECRET") or "testsecret"
    os.environ["GITHUB_WEBHOOK_SECRET"] = secret
    os.environ["GITHUB_WEBHOOK_SECRETS"] = secret

    # Prevent any real outbound by providing a fake token and forcing its use
    os.environ["EXPLICIT_INSTALLATION_TOKEN"] = "test_token"
    os.environ["FORCE_EXPLICIT_TOKEN"] = "1"

    # Import app after env is set
    import app as appmod
    reload(appmod)

    # ---- Monkeypatch network & FS helpers so no real GitHub is contacted ----

    # Always return a token (already forced), but stub anyway
    monkeypatch.setattr(appmod, "_get_installation_token", lambda _id: "test_token")

    # Fake GH HTTP: minimal endpoints used by the handler & pipeline
    def _fake_gh_request(method, url, token, install_id=None, **kwargs):
        if method == "POST" and url.endswith("/check-runs"):
            # Create check-run
            return _Resp(201, {"id": 987, "html_url": "https://example/check/987"})
        if method == "POST" and "/issues/" in url and url.endswith("/comments"):
            return _Resp(201, {"html_url": "https://example/comment/1"})
        if method == "GET" and "/pulls/" in url and url.endswith("/files"):
            # Pretend PR changed one file
            return _Resp(200, [{"filename": "bad.py"}])
        if method == "GET" and "/check-runs/" in url:
            # For watchdog / status reads
            return _Resp(200, {"status": "in_progress", "conclusion": None})
        if method == "PATCH" and "/check-runs/" in url:
            return _Resp(200, {"ok": True})
        # File contents aren't fetched because we stub fetch_files below
        return _Resp(200, {"ok": True})

    monkeypatch.setattr(appmod, "_gh_request", _fake_gh_request)

    # Provide a local "repo" directory instead of fetching the changed files
    def _fake_fetch_files(_o, _r, _sha, _paths, _tok, _inst, workdir: Path, lenient=False) -> Path:
        root = workdir / "repo"
        root.mkdir(parents=True, exist_ok=True)
        (root / "bad.py").write_text("print('hi')\n")
        return root

    monkeypatch.setattr(appmod, "fetch_files", _fake_fetch_files)

    # Make Semgrep runner a no-op (we’re not asserting on findings here)
    monkeypatch.setattr(
        appmod, "run_semgrep",
        lambda paths, repo_root, config, exclude, timeout_s: []
    )

    client = TestClient(appmod.app)

    head_sha = "a" * 40
    base_sha = "b" * 40

    payload = {
        "action": "opened",
        "number": prnum,
        "pull_request": {
            "number": prnum,
            "head": {"sha": head_sha, "repo": {"name": repo, "owner": {"login": owner}}},
            "base": {"sha": base_sha, "repo": {"name": repo, "owner": {"login": owner}}},
        },
        "repository": {"name": repo, "full_name": f"{owner}/{repo}", "owner": {"login": owner}},
    }

    inst = os.getenv("IT_INSTALLATION_ID")
    if inst and inst.isdigit():
        payload["installation"] = {"id": int(inst)}
    else:
        # Don’t include installation; our stubbed token covers the path
        payload.pop("installation", None)

    body = json.dumps(payload).encode()
    headers = {
        "X-GitHub-Event": "pull_request",
        "X-GitHub-Delivery": "int-123",
        "X-Hub-Signature-256": _sign(secret, body),
        "Content-Type": "application/json",
    }

    resp = client.post("/webhook", content=body, headers=headers)
    assert resp.status_code == 200, resp.text
    j = resp.json()

    # Response shape from the app
    assert j["ok"] is True
    assert j["event"] == "pull_request"
    assert j["action"] == "opened"
    assert j["pr"] == prnum
    assert HEX40.match(j["head"]), f"bad head sha: {j.get('head')}"
    assert HEX40.match(j["base"]), f"bad base sha: {j.get('base')}"


def _rerequest(event, app_id=123):
    check = {'id': 987, 'app': {'id': app_id}, 'head_sha': 'a' * 40,
             'name': 'PRSecurityScan'}
    return {'action': 'rerequested', event: check, 'installation': {'id': 999},
            'repository': {'name': 'repo', 'owner': {'login': 'owner'}}}


def _deliver_rerequest(event, payload, delivery='rerun-1', signature='valid'):
    body = json.dumps(payload).encode()
    headers = {'X-GitHub-Event': event, 'X-GitHub-Delivery': delivery,
               'Content-Type': 'application/json'}
    if signature is not None:
        headers['X-Hub-Signature-256'] = _sign('testsecret', body) if signature == 'valid' else signature
    import app
    return TestClient(app.app).post('/webhook', content=body, headers=headers)


@pytest.mark.integration
@pytest.mark.parametrize('mode', ['local', 'durable'])
@pytest.mark.parametrize('event', ['check_run', 'check_suite'])
@pytest.mark.parametrize('limited', [False, True])
def test_rerequest_scans_same_head_and_completes_new_check(monkeypatch, tmp_path, mode, event, limited):
    import app
    import worker
    from job_store import JobStore
    monkeypatch.setattr(app, 'MODE', mode)
    monkeypatch.setattr(app, 'APP_ID', '123')
    monkeypatch.setattr(app, 'ALLOWED_REPOSITORY', 'owner/repo')
    monkeypatch.setattr(app, 'ALLOWED_INSTALLATION_ID', 999)
    monkeypatch.setattr(app, 'JOB_DB', str(tmp_path / 'jobs.db'))
    pr = {'number': 42, 'state': 'open',
          'head': {'sha': 'a' * 40, 'repo': {'name': 'fork', 'owner': {'login': 'contributor'}}},
          'base': {'sha': 'b' * 40, 'ref': 'main',
                   'repo': {'name': 'repo', 'owner': {'login': 'owner'}}}}
    reads, scans, created, completed = [], [], [], []

    def read(url, *args, **kwargs):
        reads.append(url)
        if url.endswith('/pulls/42'):
            return pr
        assert url.endswith('/commits/' + 'a' * 40 + '/pulls')
        return [pr]

    def create(*args, **kwargs):
        created.append(args)
        return 'owner', 'repo', 988

    def fetch(owner, repo, sha, paths, token, installation, workdir, **kwargs):
        assert (owner, repo, sha) == ('owner', 'repo', 'a' * 40)
        root = workdir / 'repo'
        root.mkdir()
        (root / 'bad.py').write_text('print(1)\n')
        return root

    monkeypatch.setattr(app, '_get_installation_token', lambda *args: 'fake')
    monkeypatch.setattr(app, '_get_json', read)
    monkeypatch.setattr(app, 'create_check_in_progress_with_fallback', create)
    monkeypatch.setattr(app, '_post_json', lambda *a, **k: created.append(a) or {'id': 988})
    monkeypatch.setattr(worker, 'find_existing_check', lambda *a: None)
    monkeypatch.setattr(app, 'list_changed_files', lambda *a: {'bad.py': '@@ -0,0 +1 @@\n+print(1)'})
    monkeypatch.setattr(app, 'fetch_files', fetch)
    def scan(*args, **kwargs):
        scans.append(args)
        if limited:
            response = requests.Response()
            response.status_code = 429
            raise app.GitHubRateLimitError(response, 900)
        return []

    monkeypatch.setattr(app, 'run_semgrep', scan)
    monkeypatch.setattr(app, 'complete_check_run', lambda *a: completed.append(a))
    response = _deliver_rerequest(event, _rerequest(event))
    assert response.status_code == 200, response.text
    if mode == 'durable':
        assert reads == [], 'The durable listener must not call GitHub'
        store = JobStore(app.JOB_DB)
        from queue_maintenance import inspect_queue
        assert inspect_queue(app.JOB_DB)['legacy_active'] == 0
        assert response.json().get('queued') is True, response.json()
        assert not _deliver_rerequest(event, _rerequest(event)).json()['queued']
        store.recover()
        worker.process_job(store, store.claim())
        scan_job = store.claim()
        if limited:
            with pytest.raises(app.GitHubRateLimitError) as error:
                worker.process_job(store, scan_job)
            assert store.retry(scan_job['id'], 'GitHubRateLimitError', retry_after=error.value.retry_after)
            assert store.status()['cooldown_until'] is not None
            assert store.claim() is None
            assert len(scans) == len(created) == 1 and completed == []
            return
        worker.process_job(store, scan_job)
        assert store.claim() is None
    assert len(scans) == 1, response.json()
    assert len(created) == 1
    assert len(completed) == 1 and completed[0][2:4] == (988, 'failure' if limited else 'success')
    if limited:
        assert 're-run the check later' in completed[0][5]
    if mode == 'durable':
        again = _deliver_rerequest(event, _rerequest(event), delivery='rerun-2')
        assert again.json()['queued']
        assert again.json()['job_id'] != response.json()['job_id']
        worker.process_job(store, store.claim())
        worker.process_job(store, store.claim())
        assert len(scans) == 2 and len(completed) == 2


@pytest.mark.parametrize('event', ['check_run', 'check_suite'])
@pytest.mark.parametrize('signature,app_id,status', [('valid', 456, 200), (None, 123, 401), ('wrong', 123, 401)])
def test_rerequest_ignores_other_apps_and_requires_signature(monkeypatch, event, signature, app_id, status):
    import app
    monkeypatch.setattr(app, 'APP_ID', '123')
    monkeypatch.setattr(app, '_get_installation_token', lambda *a: pytest.fail('Must not start work'))
    response = _deliver_rerequest(event, _rerequest(event, app_id), signature=signature)
    assert response.status_code == status
    if status == 200:
        assert 'ignored' in response.json() or 'ignored_event' in response.json()


@pytest.mark.parametrize('mode', ['local', 'durable'])
@pytest.mark.parametrize('event', ['check_run', 'check_suite'])
def test_rerequest_scope_shape_and_ignored_actions(monkeypatch, tmp_path, mode, event):
    import copy
    import app
    from job_store import JobStore
    monkeypatch.setattr(app, 'MODE', mode)
    monkeypatch.setattr(app, 'APP_ID', '123')
    monkeypatch.setattr(app, 'ALLOWED_REPOSITORY', 'owner/repo')
    monkeypatch.setattr(app, 'ALLOWED_INSTALLATION_ID', 999)
    monkeypatch.setattr(app, 'JOB_DB', str(tmp_path / 'jobs.db'))
    monkeypatch.setattr(app, '_get_installation_token', lambda *a: pytest.fail('Must not start work'))
    cases = [({'action': 'completed'}, 200), ({event: None}, 400),
             ({'installation': {'id': 1000}}, 403), ({'installation': {'id': True}}, 400),
             ({'repository': {'name': 'other', 'owner': {'login': 'owner'}}}, 403)]
    for field in ('head_sha', 'app'):
        for value in (None, '', ' ', [], {}, 0):
            check = _rerequest(event)[event] | {field: value}
            cases.append(({event: check}, 400))
    for changes, status in cases:
        body = copy.deepcopy(_rerequest(event)) | changes
        response = _deliver_rerequest(event, body)
        assert response.status_code == status, (changes, response.text)
    if event == 'check_run':
        body = _rerequest(event)
        body[event]['name'] = 'another-check'
        assert 'ignored' in _deliver_rerequest(event, body).json()
    assert JobStore(app.JOB_DB).claim() is None


def test_rerequest_lookup_failure_releases_local_slot(monkeypatch):
    import app
    import threading
    monkeypatch.setattr(app, 'MODE', 'local')
    monkeypatch.setattr(app, 'APP_ID', '123')
    monkeypatch.setattr(app, 'SCAN_SLOTS', threading.BoundedSemaphore(1))
    monkeypatch.setattr(app, '_get_installation_token', lambda *a: 'fake')
    monkeypatch.setattr(app, '_get_json', lambda *a, **k: [])
    for _ in range(2):
        assert _deliver_rerequest('check_run', _rerequest('check_run')).status_code == 502
    assert app.SCAN_SLOTS.acquire(blocking=False)
    assert _deliver_rerequest('check_run', _rerequest('check_run')).status_code == 503
    app.SCAN_SLOTS.release()


def test_rerequest_resolution_refuses_incomplete_context(monkeypatch):
    import app
    event = {'base_owner': 'owner', 'base_repo': 'repo', 'head_sha': 'a' * 40,
             'installation_id': 999, 'rerequest_event': 'event'}
    for rows in (None, {}, '', [], [None], [{}]):
        monkeypatch.setattr(app, '_get_json', lambda *a, **k: rows)
        with pytest.raises((ValueError, KeyError, TypeError)):
            app.rerequest_scan_jobs(event, 'fake')


def test_rerequest_queue_capacity_is_unchanged(monkeypatch, tmp_path):
    import app
    from job_store import JobStore
    monkeypatch.setattr(app, 'MODE', 'durable')
    monkeypatch.setattr(app, 'APP_ID', '123')
    monkeypatch.setattr(app, 'ALLOWED_REPOSITORY', 'owner/repo')
    monkeypatch.setattr(app, 'ALLOWED_INSTALLATION_ID', 999)
    monkeypatch.setattr(app, 'JOB_DB', str(tmp_path / 'jobs.db'))
    store = JobStore(app.JOB_DB)
    for index in range(100):
        store.enqueue({'test': index})
    assert _deliver_rerequest('check_run', _rerequest('check_run')).status_code == 503
    assert store.status()['counts']['queued'] == 100
