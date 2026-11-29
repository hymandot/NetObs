import pytest

from netobs.models import TargetInput
from netobs.settings import Resolver, Settings, parse_endpoint, permitted_ip


@pytest.mark.parametrize(
    "url",
    [
        "ftp://localhost/",
        "https://secret@localhost/",
        "http://localhost/?token=1",
        "http://localhost/#fragment",
        "http://localhost:0",
        "http://localhost:65536",
        "http://localhost/a b",
        "http://localhost\\@8.8.8.8/",
        "http://[::1%eth0]/",
        "http://bad_host.netobs.test/",
        "http://bad..netobs.test/",
    ],
)
def test_url_policy_rejects_ambiguous_or_sensitive_inputs(url):
    with pytest.raises(ValueError):
        parse_endpoint(url)


def test_external_scope_and_canonicalization():
    assert parse_endpoint("HTTPS://LOCALHOST.:443").url == "https://localhost/"
    assert parse_endpoint("http://[::1]:8880").url == "http://[::1]:8880/"
    target = TargetInput(label="Authorized", url="https://example.net/data", interval=300)
    with pytest.raises(ValueError, match="operator authorization"):
        Settings().authorize(target)
    settings = Settings(
        authorized_origins=["https://EXAMPLE.NET:443"], external_dns=Resolver(host="9.9.9.9")
    )
    assert settings.authorize(target)[1]
    with pytest.raises(ValueError, match="at least 300"):
        settings.authorize(target.model_copy(update={"interval": 30}))
    with pytest.raises(ValueError, match="authorization"):
        settings.authorize(target.model_copy(update={"url": "https://example.net:9443/"}))


@pytest.mark.parametrize(
    "ip",
    [
        "127.0.0.1",
        "192.168.10.1",
        "10.0.0.1",
        "100.70.0.1",
        "169.254.169.254",
        "224.1.2.3",
        "::ffff:127.0.0.1",
        "ff02::1",
        "64:ff9b::7f00:1",
        "2002:7f00:1::",
        "2001:db8::1",
        "fe80::1%eth0",
    ],
)
def test_external_rejects_non_public_unicast_and_translation(ip):
    assert not permitted_ip(ip, external=True)
