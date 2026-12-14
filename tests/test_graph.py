from __future__ import annotations

import pytest

from entra_expiry_audit.graph import GraphClient, GraphError


class FakeResponse:
    def __init__(self, status: int, payload=None, headers=None):
        self.status_code = status
        self._payload = payload if payload is not None else {}
        self.headers = headers or {}
        self.text = str(self._payload)

    def json(self):
        return self._payload


class FakeSession:
    def __init__(self, responses):
        self.responses = list(responses)
        self.urls: list[str] = []
        self.auth_headers: list[str] = []

    def get(self, url, headers, timeout):
        self.urls.append(url)
        self.auth_headers.append(headers["Authorization"])
        return self.responses.pop(0)


def make_client(responses, **kwargs):
    session = FakeSession(responses)
    sleeps: list[float] = []
    client = GraphClient(lambda: "tok", session=session, sleep=sleeps.append, **kwargs)
    return client, session, sleeps


def test_follows_next_link_across_pages():
    client, session, _ = make_client(
        [
            FakeResponse(200, {"value": [1, 2], "@odata.nextLink": "https://graph.microsoft.com/v1.0/next"}),
            FakeResponse(200, {"value": [3]}),
        ]
    )
    assert list(client.get_all("/applications", {"$top": "999"})) == [1, 2, 3]
    assert session.urls[0] == "https://graph.microsoft.com/v1.0/applications?$top=999"
    assert session.urls[1].endswith("/next")
    assert session.auth_headers == ["Bearer tok", "Bearer tok"]


def test_retries_throttling_using_retry_after():
    client, _, sleeps = make_client(
        [
            FakeResponse(429, headers={"Retry-After": "3"}),
            FakeResponse(200, {"value": ["ok"]}),
        ]
    )
    assert list(client.get_all("/applications")) == ["ok"]
    assert sleeps == [3.0]


def test_gives_up_after_max_retries():
    client, _, sleeps = make_client([FakeResponse(429)] * 3, max_retries=2)
    with pytest.raises(GraphError):
        list(client.get_all("/applications"))
    assert len(sleeps) == 2


def test_forbidden_error_mentions_required_permission():
    client, _, _ = make_client(
        [FakeResponse(403, {"error": {"code": "Authorization_RequestDenied", "message": "Insufficient privileges"}})]
    )
    with pytest.raises(GraphError, match="Application.Read.All"):
        list(client.get_all("/applications"))


def test_national_cloud_endpoint():
    client, session, _ = make_client([FakeResponse(200, {"value": []})], endpoint="https://graph.microsoft.us/")
    list(client.get_all("/servicePrincipals"))
    assert session.urls[0] == "https://graph.microsoft.us/v1.0/servicePrincipals"
