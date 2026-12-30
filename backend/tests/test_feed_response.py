from unittest.mock import Mock

import httpx
import pytest

from app import collector, feed_response, error_alert


def run_feed(monkeypatch, bodies, status=200):
    wait = Mock()
    requests = []
    stats = {}
    statuses = []

    def serve(request):
        requests.append(request)
        return httpx.Response(status, content=bodies[len(requests)-1],
                              headers={"Content-Type": "text/plain; charset=utf-8"})

    client = httpx.Client(transport=httpx.MockTransport(serve))
    monkeypatch.setattr(collector, "validate_url", lambda url: url)
    monkeypatch.setattr(httpx, "Client", lambda **kwargs: client)
    monkeypatch.setattr(feed_response.time, "sleep", wait)
    items = collector.read_feed("https://example.org/rss", "privateKey", on_status=statuses.append,
                                recovery=stats)
    return items, stats, statuses, wait


def test_retry_once_before_yield(monkeypatch, caplog):
    good = b"<rss><channel><item><title>OK</title></item></channel></rss>"
    items, stats, statuses, wait = run_feed(monkeypatch, [b"Access denied privateKey", good])
    assert [item["title"] for item in items] == ["OK"]
    assert not stats and statuses == [200, 200]
    wait.assert_called_once_with(10)
    assert "privateKey" not in caplog.text


@pytest.mark.parametrize("body,label", [
    (b"Rate limit exceeded", "限流"), (b"Access denied", "拒绝"),
    (b"<html><body>maintenance</body></html>", "HTML"),
    (b"  ", "空响应"), (b"service unavailable", "非 XML"),
    (b"<rss><channel>", "解析失败"),
])
def test_failure_alert(monkeypatch, body, label):
    items, stats, statuses, wait = run_feed(monkeypatch, [body, body])
    with pytest.raises(ValueError) as err:
        list(items)
    wait.assert_called_once_with(10)
    assert statuses == [200, 200] and not stats
    sent = Mock(return_value=True)
    monkeypatch.setattr(error_alert, "send_error_alert", sent)
    error_alert.alert_run_errors("采集", "部分失败", {"details": [
        dict(status="error", name="SANS ISC", http_status=200, error=str(err.value))]})
    message = sent.call_args.args[1]
    assert label in message and "重试后仍失败" in message
    assert "text/plain" in message and f"{len(body)} 字节" in message


@pytest.mark.parametrize("status", [401, 403, 429])
def test_http_denial(monkeypatch, status):
    items, _, statuses, wait = run_feed(monkeypatch, [b"forbidden"], status)
    with pytest.raises(ValueError, match=str(status)):
        list(items)
    assert statuses == [status]
    wait.assert_not_called()


def test_redact(monkeypatch, caplog):
    body = b'privateKey https://host/?foo=xyz a@b.com {"access_token":"hidden"}'
    items, _, _, _ = run_feed(monkeypatch, [body, body])
    with pytest.raises(ValueError) as err:
        list(items)
    for secret in ("privateKey", "xyz", "a@b.com", "hidden"):
        assert secret not in caplog.text + str(err.value)


def test_atom_on_retry(monkeypatch):
    atom = b'<feed xmlns="http://www.w3.org/2005/Atom"><entry><title>OK</title></entry></feed>'
    items, stats, _, wait = run_feed(monkeypatch, [b"", atom])
    assert [item["title"] for item in items] == ["OK"]
    wait.assert_called_once_with(10)
    assert not stats


def test_preview_limit():
    msg = feed_response._diagnostic(b"broken " * 100, "text/plain", 200, "", "bad")
    assert len(msg.split("摘要 ")[1]) == 300
