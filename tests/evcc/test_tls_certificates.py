"""EVCC protocol-based TLS version and certificate selection regression tests."""

import asyncio
import json
import shutil
import ssl
from datetime import datetime, timedelta, timezone
from ipaddress import IPv6Address
from unittest.mock import AsyncMock, Mock

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from iso15118.evcc.comm_session_handler import CommunicationSessionHandler
from iso15118.evcc.evcc_config import EVCCConfig, load_from_file
from iso15118.evcc.transport.tcp_client import TCPClient
from iso15118.shared.security import get_ssl_context
from iso15118.shared.settings import SettingKey, shared_settings


@pytest.mark.parametrize(
    "protocols,explicit,expected",
    [
        (["ISO_15118_2"], None, "iso-2"),
        (["DIN_SPEC_70121", "ISO_15118_2"], None, "iso-2"),
        (["ISO_15118_20_AC"], None, "iso-20"),
        (["ISO_15118_20_DC"], None, "iso-20"),
        (["ISO_15118_20_AC", "ISO_15118_20_DC"], None, "iso-20"),
        (["ISO_15118_20_DC"], "iso-2", "iso-20"),
        (["ISO_15118_2"], "iso-20", "iso-2"),
        (["ISO_15118_2"], "iso-99", "iso-2"),
    ],
)
def test_certificate_selection(protocols, explicit, expected):
    config = EVCCConfig(supportedProtocols=protocols, tlsCertificateVersion=explicit)
    config.load_raw_values()
    assert config.get_tls_certificate_version() == expected
    assert "tls_certificate_version" not in config.dict()


@pytest.mark.parametrize("use_tls,enforce_tls", [(True, False), (False, True)])
@pytest.mark.parametrize("explicit", [None, "iso-2", "iso-20"])
def test_mixed_tls_offers_are_rejected(use_tls, enforce_tls, explicit):
    config = EVCCConfig(
        useTls=use_tls, enforceTls=enforce_tls, tlsCertificateVersion=explicit
    )
    with pytest.raises(ValueError, match="single protocol family"):
        config.load_raw_values()


def test_non_tls_mixed_offers_need_no_selection():
    EVCCConfig(useTls=False).load_raw_values()


def test_invalid_certificate_version_is_rejected():
    with pytest.raises(ValueError, match="tls_certificate_version"):
        get_ssl_context(False, tls_certificate_version="iso-99")


@pytest.mark.asyncio
async def test_file_loader_does_not_hide_ambiguous_tls_config(tmp_path):
    config_file = tmp_path / "evcc.json"
    config_file.write_text(json.dumps({"useTls": True}))
    with pytest.raises(ValueError, match="single protocol family"):
        await load_from_file(str(config_file))


def test_plaintext_iso20_needs_no_tls_context(monkeypatch):
    config = EVCCConfig(supportedProtocols=["ISO_15118_20_DC"], useTls=False)
    config.load_raw_values()
    context = Mock(side_effect=AssertionError("Plaintext must not load TLS material"))
    monkeypatch.setattr("iso15118.evcc.transport.tcp_client.get_ssl_context", context)
    assert TCPClient(None, 15118, False).ssl_context is None
    context.assert_not_called()


@pytest.mark.asyncio
@pytest.mark.parametrize("is_tls", [False, True])
async def test_session_passes_certificate_selection(monkeypatch, is_tls):
    config = EVCCConfig(supportedProtocols=["ISO_15118_20_DC"])
    config.load_raw_values()
    monkeypatch.setattr("iso15118.evcc.comm_session_handler.EXI", Mock())
    connect = AsyncMock(side_effect=ConnectionRefusedError)
    monkeypatch.setattr(TCPClient, "create", connect)
    handler = CommunicationSessionHandler(config, "eth0", Mock(), Mock())
    await handler.start_comm_session(IPv6Address("fe80::1"), 15118, is_tls)
    assert connect.call_args.kwargs["tls_certificate_version"] == (
        "iso-20" if is_tls else "iso-2"
    )


def _issue_certificate(name, curve, issuer=None, purpose=None):
    key = ec.generate_private_key(curve)
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)])
    now = datetime.now(timezone.utc)
    builder = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer[1].subject if issuer else subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(days=1))
        .not_valid_after(now + timedelta(days=1))
        .add_extension(
            x509.BasicConstraints(ca=purpose is None, path_length=None), True
        )
        .add_extension(
            x509.SubjectKeyIdentifier.from_public_key(key.public_key()), False
        )
    )
    if purpose is not None:
        builder = builder.add_extension(x509.ExtendedKeyUsage([purpose]), False)
    return key, builder.sign(issuer[0] if issuer else key, hashes.SHA256())


@pytest.fixture(scope="module")
def pki_root(tmp_path_factory):
    root = tmp_path_factory.mktemp("evcc-tls-pki")
    for version, curve in [(2, ec.SECP256R1()), (20, ec.SECP521R1())]:
        base = root / f"iso15118_{version}"
        certs, keys = base / "certs", base / "private_keys"
        certs.mkdir(parents=True)
        keys.mkdir()
        for identity, ca_name, chain_name, purpose in [
            ("secc", "v2g", "cpo", ExtendedKeyUsageOID.SERVER_AUTH),
            ("oem", "oem", "oem", ExtendedKeyUsageOID.CLIENT_AUTH),
        ]:
            ca = _issue_certificate(f"{version}-{ca_name}-root", curve)
            sub1 = _issue_certificate(f"{version}-{ca_name}-sub1", curve, ca)
            sub2 = _issue_certificate(f"{version}-{ca_name}-sub2", curve, sub1)
            leaf = _issue_certificate(f"{version}-{identity}", curve, sub2, purpose)
            (certs / f"{ca_name}RootCACert.pem").write_bytes(
                ca[1].public_bytes(serialization.Encoding.PEM)
            )
            (certs / f"{chain_name}CertChain.pem").write_bytes(
                b"".join(
                    cert.public_bytes(serialization.Encoding.PEM)
                    for _, cert in (leaf, sub2, sub1)
                )
            )
            password = f"{version}-{identity}-password"
            (keys / f"{identity}LeafPassword.txt").write_text(password)
            (keys / f"{identity}Leaf.key").write_bytes(
                leaf[0].private_bytes(
                    serialization.Encoding.PEM,
                    serialization.PrivateFormat.PKCS8,
                    serialization.BestAvailableEncryption(password.encode()),
                )
            )
    return root


@pytest.fixture(params=[False, True])
def tls_settings(monkeypatch, pki_root, request):
    monkeypatch.setitem(shared_settings, SettingKey.PKI_PATH, str(pki_root))
    monkeypatch.setitem(shared_settings, SettingKey.ENABLE_TLS_1_3, request.param)
    return pki_root


def _server_context(root, version, tls13=True):
    base = root / f"iso15118_{version}"
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    protocol = ssl.TLSVersion.TLSv1_3 if tls13 else ssl.TLSVersion.TLSv1_2
    context.minimum_version = context.maximum_version = protocol
    context.load_cert_chain(
        base / "certs/cpoCertChain.pem",
        base / "private_keys/seccLeaf.key",
        password=(base / "private_keys/seccLeafPassword.txt").read_text(),
    )
    context.load_verify_locations(base / "certs/oemRootCACert.pem")
    context.verify_mode = ssl.CERT_REQUIRED if tls13 else ssl.CERT_NONE
    if not tls13:
        context.set_ciphers("ECDHE-ECDSA-AES128-SHA256")
    return context


def _handshake(client_context, server_context):
    client_in, client_out, server_in, server_out = (ssl.MemoryBIO() for _ in range(4))
    client = client_context.wrap_bio(client_in, client_out, server_side=False)
    server = server_context.wrap_bio(server_in, server_out, server_side=True)
    done = [False, False]
    for _ in range(20):
        for i, peer in enumerate((client, server)):
            if not done[i]:
                try:
                    peer.do_handshake()
                    done[i] = True
                except ssl.SSLWantReadError:
                    pass
        for output, input_ in ((client_out, server_in), (server_out, client_in)):
            data = output.read()
            if data:
                input_.write(data)
        if all(done):
            return client, server
    pytest.fail("TLS handshake did not complete")


@pytest.mark.parametrize("version", [2, 20])
def test_protocol_selects_tls_version_and_identity(tls_settings, version):
    context = get_ssl_context(False, tls_certificate_version=f"iso-{version}")
    client, server = _handshake(
        context, _server_context(tls_settings, version, tls13=version == 20)
    )
    expected_version = "TLSv1.3" if version == 20 else "TLSv1.2"
    assert client.version() == server.version() == expected_version
    peers = [(client, "secc")]
    if version == 20:
        peers.append((server, "oem"))
    else:
        assert server.getpeercert() is None
    for peer, identity in peers:
        cert = x509.load_der_x509_certificate(peer.getpeercert(binary_form=True))
        assert cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)[0].value == (
            f"{version}-{identity}"
        )


def test_default_client_keeps_iso2_tls12(tls_settings):
    client, _ = _handshake(
        get_ssl_context(False), _server_context(tls_settings, 2, tls13=False)
    )
    assert client.version() == "TLSv1.2"


def test_library_secc_still_uses_iso2_pki(tls_settings):
    enabled = shared_settings[SettingKey.ENABLE_TLS_1_3]
    server_context = get_ssl_context(True)
    assert server_context.verify_mode == (
        ssl.CERT_REQUIRED if enabled else ssl.CERT_NONE
    )
    client_context = get_ssl_context(False)
    if enabled:
        # An independent client for the unchanged SECC TLS 1.3 / ISO-2 PKI setup.
        client_context.minimum_version = client_context.maximum_version = (
            ssl.TLSVersion.TLSv1_3
        )
        base = tls_settings / "iso15118_2"
        client_context.load_cert_chain(
            base / "certs/oemCertChain.pem",
            base / "private_keys/oemLeaf.key",
            password=(base / "private_keys/oemLeafPassword.txt").read_text(),
        )
    client, server = _handshake(client_context, server_context)
    expected_version = "TLSv1.3" if enabled else "TLSv1.2"
    assert client.version() == server.version() == expected_version


@pytest.mark.parametrize("version", [2, 20])
def test_other_tls_version_is_rejected(tls_settings, version):
    context = get_ssl_context(False, tls_certificate_version=f"iso-{version}")
    with pytest.raises(ssl.SSLError):
        _handshake(context, _server_context(tls_settings, version, tls13=version == 2))


def test_iso2_needs_no_oem_identity(tls_settings, tmp_path, monkeypatch):
    certs = tmp_path / "iso15118_2/certs"
    certs.mkdir(parents=True)
    shutil.copyfile(
        tls_settings / "iso15118_2/certs/v2gRootCACert.pem",
        certs / "v2gRootCACert.pem",
    )
    monkeypatch.setitem(shared_settings, SettingKey.PKI_PATH, str(tmp_path))
    client, _ = _handshake(
        get_ssl_context(False), _server_context(tls_settings, 2, tls13=False)
    )
    assert client.version() == "TLSv1.2"


def _client_hello_extensions(context):
    incoming, outgoing = ssl.MemoryBIO(), ssl.MemoryBIO()
    client = context.wrap_bio(incoming, outgoing, server_side=False)
    with pytest.raises(ssl.SSLWantReadError):
        client.do_handshake()
    record = outgoing.read()
    assert record[0] == 22  # TLS handshake record
    assert record[5] == 1  # ClientHello
    hello = record[9:]  # Skip record and handshake headers
    offset = 34  # legacy_version and random
    offset += 1 + hello[offset]  # session ID
    offset += 2 + int.from_bytes(hello[offset : offset + 2], "big")  # cipher suites
    offset += 1 + hello[offset]  # compression methods
    end = offset + 2 + int.from_bytes(hello[offset : offset + 2], "big")
    offset += 2
    extensions = {}
    while offset < end:
        kind = int.from_bytes(hello[offset : offset + 2], "big")
        length = int.from_bytes(hello[offset + 2 : offset + 4], "big")
        offset += 4
        extensions[kind] = hello[offset : offset + length]
        offset += length
    assert offset == end
    return extensions


@pytest.mark.parametrize("version", [2, 20])
def test_client_hello_supported_versions(tls_settings, version):
    context = get_ssl_context(False, tls_certificate_version=f"iso-{version}")
    extensions = _client_hello_extensions(context)
    if version == 2:
        assert 43 not in extensions  # V2G20-2063: omit supported_versions
    else:
        assert extensions[43] == b"\x02\x03\x04"  # Only TLS 1.3


def test_iso20_client_does_not_trust_iso2_root(tls_settings):
    context = get_ssl_context(False, tls_certificate_version="iso-20")
    with pytest.raises(ssl.SSLCertVerificationError):
        _handshake(context, _server_context(tls_settings, 2))


@pytest.mark.asyncio
@pytest.mark.parametrize("problem", ["missing_root", "missing_chain", "wrong_key"])
async def test_invalid_pki_never_opens_plaintext(
    tls_settings, tmp_path, monkeypatch, problem
):
    shutil.copytree(tls_settings / "iso15118_20", tmp_path / "iso15118_20")
    base = tmp_path / "iso15118_20"
    if problem == "missing_root":
        (base / "certs/v2gRootCACert.pem").unlink()
    elif problem == "missing_chain":
        (base / "certs/oemCertChain.pem").unlink()
    else:
        for suffix in (".key", "Password.txt"):
            shutil.copyfile(
                base / f"private_keys/seccLeaf{suffix}",
                base / f"private_keys/oemLeaf{suffix}",
            )
    monkeypatch.setitem(shared_settings, SettingKey.PKI_PATH, str(tmp_path))
    connect = AsyncMock()
    monkeypatch.setattr(asyncio, "open_connection", connect)
    with pytest.raises((ssl.SSLError, FileNotFoundError)):
        await TCPClient.create(
            IPv6Address("fe80::1"),
            15118,
            asyncio.Queue(),
            True,
            "eth0",
            tls_certificate_version="iso-20",
        )
    connect.assert_not_awaited()
