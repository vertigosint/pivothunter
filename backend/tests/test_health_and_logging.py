import logging

import pytest
from httpx import ASGITransport, AsyncClient

from tia.config.settings import Settings
from tia.logging import SecretRedactionFilter, redact_text
from tia.main import create_app


@pytest.mark.asyncio
async def test_healthz() -> None:
    app = create_app(Settings(debug=True))
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://localhost") as client:
        response = await client.get("/healthz")
    assert response.status_code == 200
    assert response.json() == {"status": "ok"}


def test_redact_api_key_in_message() -> None:
    raw = "Connecting with api_key=supersecret123 and Bearer eyJhbGciOiJIUzI1NiJ9"
    redacted = redact_text(raw)
    assert "supersecret123" not in redacted
    assert "eyJhbGci" not in redacted
    assert "[REDACTED]" in redacted


def test_logging_filter_redacts_secrets() -> None:
    filt = SecretRedactionFilter()
    record = logging.LogRecord(
        name="test",
        level=logging.INFO,
        pathname=__file__,
        lineno=1,
        msg="api_key=leaked-value",
        args=(),
        exc_info=None,
    )
    assert filt.filter(record) is True
    assert "leaked-value" not in record.msg
    assert "[REDACTED]" in record.msg


def test_redact_key_in_url_query() -> None:
    for raw in (
        "GET https://api.shodan.io/shodan/host/198.51.100.1?key=SuperSecretKey1&minify=true",
        "Client error '401' for url 'https://api.shodan.io/api-info?key=SuperSecretKey1'",
        "https://example.test/x?a=1&api_key=SuperSecretKey1",
    ):
        assert "SuperSecretKey1" not in redact_text(raw)
    assert redact_text("https://x/?q=keyboard&monkey=1") == "https://x/?q=keyboard&monkey=1"


def test_library_logger_records_are_redacted(caplog: pytest.LogCaptureFixture) -> None:
    """Regression: a filter on the root *logger* never saw propagated httpx records, and httpx
    passes the URL as an object, not a str."""
    import httpx

    from tia.logging import install_library_redaction

    install_library_redaction()
    caplog.set_level(logging.INFO)
    url = httpx.URL("https://api.shodan.io/api-info?key=SuperSecretKey1")
    logging.getLogger("httpx").info('HTTP Request: %s %s "%s"', "GET", url, "HTTP/1.1 200 OK")
    assert "SuperSecretKey1" not in caplog.text and "api-info" in caplog.text
    vt = httpx.URL(f"https://www.virustotal.com/api/v3/users/{'f' * 64}/overall_quotas")
    logging.getLogger("httpx").info('HTTP Request: %s %s "%s"', "GET", vt, "HTTP/1.1 200 OK")
    assert "f" * 64 not in caplog.text and "overall_quotas" in caplog.text
