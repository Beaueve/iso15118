"""EVCC TLS PKI selection and mutual authentication regression tests."""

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
        (["ISO_15118_2", "ISO_15118_20_DC"], "iso-2", "iso-2"),
        (["ISO_15118_2", "ISO_15118_20_DC"], "iso-20", "iso-20"),
        (["ISO_15118_20_DC"], "iso-2", "iso-2"),
        (["ISO_15118_2"], "iso-20", "iso-20"),
    ],
)
def test_certificate_selection(protocols, explicit, expected):
    config = EVCCConfig(supportedProtocols=protocols, tlsCertificateVersion=explicit)
    config.load_raw_values()
    assert config.get_tls_certificate_version() == expected


@pytest.mark.parametrize("use_tls,enforce_tls", [(True, False), (False, True)])
def test_mixed_tls_offers_require_explicit_selection(use_tls, enforce_tls):
    config = EVCCConfig(useTls=use_tls, enforceTls=enforce_tls)
    with pytest.raises(ValueError, match="tlsCertificateVersion"):
        config.load_raw_values()


def test_non_tls_mixed_offers_need_no_selection():
    EVCCConfig(useTls=False).load_raw_values()


def test_invalid_certificate_version_is_rejected():
    with pytest.raises(ValueError, match="tlsCertificateVersion"):
        EVCCConfig(tlsCertificateVersion="iso-99")


@pytest.mark.asyncio
async def test_file_loader_does_not_hide_ambiguous_tls_config(tmp_path):
    config_file = tmp_path / "evcc.json"
    config_file.write_text(json.dumps({"useTls": True}))
    with pytest.raises(ValueError, match="tlsCertificateVersion"):
        await load_from_file(str(config_file))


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


@pytest.fixture
def tls_settings(monkeypatch, pki_root):
    monkeypatch.setitem(shared_settings, SettingKey.PKI_PATH, str(pki_root))
    monkeypatch.setitem(shared_settings, SettingKey.ENABLE_TLS_1_3, True)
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
def test_selected_pki_mutually_authenticates(tls_settings, version):
    context = get_ssl_context(False, tls_certificate_version=f"iso-{version}")
    client, server = _handshake(context, _server_context(tls_settings, version))
    assert client.version() == server.version() == "TLSv1.3"
    for peer, identity in [(client, "secc"), (server, "oem")]:
        cert = x509.load_der_x509_certificate(peer.getpeercert(binary_form=True))
        assert cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)[0].value == (
            f"{version}-{identity}"
        )


def test_default_client_keeps_iso2_tls12(tls_settings, monkeypatch):
    monkeypatch.setitem(shared_settings, SettingKey.ENABLE_TLS_1_3, False)
    client, _ = _handshake(
        get_ssl_context(False), _server_context(tls_settings, 2, tls13=False)
    )
    assert client.version() == "TLSv1.2"


def test_library_secc_still_uses_iso2_pki(tls_settings):
    client, server = _handshake(get_ssl_context(False), get_ssl_context(True))
    assert client.version() == server.version() == "TLSv1.3"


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
