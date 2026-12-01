"""Offline CLI tests for inspecting local and PyPI attestations."""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any
from urllib.parse import quote

import pytest
import urllib3
from cryptography import x509
from pretend import raiser, stub

from pypi_attestations import Attestation
from pypi_attestations import _cli as cli
from pypi_attestations._impl import Distribution, Provenance

ASSETS = Path(__file__).parent / "assets"
LOCAL = ASSETS / "pypi_attestations-0.0.19.tar.gz.publish.attestation"
PROVENANCE = ASSETS / "pypi_attestations-0.0.19.tar.gz.provenance"
SOURCE_DIGEST = "08802efe1f8e5fec4ad842d6b8ce97656092ee72"
WORKFLOW = (
    "https://github.com/trailofbits/pypi-attestations/"
    ".github/workflows/release.yml@refs/tags/v0.0.19"
)


def run_inspect(monkeypatch: pytest.MonkeyPatch, *args: str) -> None:
    monkeypatch.setattr(sys, "argv", ["pypi-attestations", "inspect", *args])
    cli.main()


def mock_metadata(
    monkeypatch: pytest.MonkeyPatch, data: bytes, status: int = 200
) -> list[tuple[str, str]]:
    calls: list[tuple[str, str]] = []

    def request(method: str, url: str) -> Any:
        calls.append((method, url))
        return stub(status=status, data=data)

    monkeypatch.setattr(urllib3, "request", request)
    # Inspection must not fetch a distribution or perform cryptographic verification.
    forbidden = raiser(AssertionError("inspect must only read provenance metadata"))
    monkeypatch.setattr(cli, "_download_file", forbidden)
    monkeypatch.setattr(Distribution, "from_file", forbidden)
    monkeypatch.setattr(Attestation, "verify", forbidden)
    return calls


@pytest.mark.parametrize(
    "filename,version",
    [
        ("pypi_attestations-0.0.19-py3-none-any.whl", "0.0.19"),
        ("pypi_attestations-0.0.19.tar.gz", "0.0.19"),
        ("pypi_attestations-0.0.19.zip", "0.0.19"),
        ("pypi_attestations-0.0.19+local.tar.gz", "0.0.19+local"),
    ],
)
def test_inspect_pypi_metadata_and_real_claims(
    filename: str,
    version: str,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    calls = mock_metadata(monkeypatch, PROVENANCE.read_bytes())
    run_inspect(monkeypatch, f"pypi:{filename}")

    assert calls == [
        (
            "GET",
            (
                f"https://pypi.org/integrity/pypi-attestations/{quote(version, safe='')}/"
                f"{quote(filename, safe='')}/provenance"
            ),
        )
    ]
    assert "not verified" in caplog.text
    assert "Publisher (unverified provenance metadata):" in caplog.text
    assert f'Source repository digest: "{SOURCE_DIGEST}"' in caplog.text
    assert f'Build config URI (workflow): "{WORKFLOW}"' in caplog.text
    assert 'OIDC issuer: "https://token.actions.githubusercontent.com"' in caplog.text
    assert "Certificate issuer (X.509):" in caplog.text
    assert "OK:" not in caplog.text


def test_inspect_pypi_all_bundles_and_attestations(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    provenance = Provenance.model_validate_json(PROVENANCE.read_bytes())
    first = provenance.attestation_bundles[0]
    second = first.model_copy(deep=True)
    first.attestations = [first.attestations[0].model_copy(deep=True) for _ in range(2)]
    second.attestations = [second.attestations[0]]
    provenance.attestation_bundles = [first, second]
    for index, attestation in enumerate([*first.attestations, *second.attestations], 1):
        attestation.envelope.signature = str(index).encode()

    def claims(attestation: Attestation) -> dict[str, str]:
        index = attestation.envelope.signature.decode()
        return {
            "1.3.6.1.4.1.57264.1.13": f"digest-{index}",
            "1.3.6.1.4.1.57264.1.18": f"https://example.org/workflow-{index}",
        }

    monkeypatch.setattr(Attestation, "certificate_claims", property(claims))
    mock_metadata(monkeypatch, provenance.model_dump_json().encode())
    run_inspect(monkeypatch, "pypi:example-1.0.tar.gz")
    output = caplog.text
    expected = [
        ("Bundle 1", "Attestation 1", 1),
        ("Bundle 1", "Attestation 2", 2),
        ("Bundle 2", "Attestation 1", 3),
    ]
    cursor = 0
    for bundle, attestation, index in expected:
        position = output.index(f"{bundle}, {attestation}", cursor)
        digest_position = output.index(f'Source repository digest: "digest-{index}"', position)
        workflow_position = output.index(f'"https://example.org/workflow-{index}"', position)
        assert position < digest_position < workflow_position
        cursor = workflow_position
    assert output.count("Publisher (unverified provenance metadata):") == 2
    assert output.count("Certificate claims (unverified):") == 3


def test_inspect_mixed_inputs_and_dump(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture, tmp_path: Path
) -> None:
    last = tmp_path / "last.attestation"
    last.write_bytes(LOCAL.read_bytes())
    mock_metadata(monkeypatch, PROVENANCE.read_bytes())
    run_inspect(monkeypatch, "--dump-bytes", str(LOCAL), "pypi:example-1.0.tar.gz", str(last))
    output = caplog.text
    assert output.index(f"File: {LOCAL}") < output.index("PyPI: pypi:example-1.0.tar.gz")
    assert output.index("PyPI: pypi:example-1.0.tar.gz") < output.index(f"File: {last}")
    provenance = Provenance.model_validate_json(PROVENANCE.read_bytes())
    count = 2 + sum(len(bundle.attestations) for bundle in provenance.attestation_bundles)
    assert output.count("Signature:") == count
    assert output.count("Certificate claims (unverified):") == count


def test_inspect_ignores_unrelated_local_arguments(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture, tmp_path: Path
) -> None:
    ignored = tmp_path / "nonexistent.txt"
    assert not ignored.exists()
    calls = mock_metadata(monkeypatch, PROVENANCE.read_bytes())
    original_read = Path.read_bytes
    reads: list[Path] = []

    def read_bytes(path: Path) -> bytes:
        assert path != ignored, "unrelated local input must not be opened"
        reads.append(path)
        return original_read(path)

    monkeypatch.setattr(Path, "read_bytes", read_bytes)
    run_inspect(monkeypatch, str(ignored), str(LOCAL), str(ignored), "pypi:example-1.0.tar.gz")
    assert reads == [LOCAL]
    assert calls == [
        ("GET", "https://pypi.org/integrity/example/1.0/example-1.0.tar.gz/provenance")
    ]
    assert caplog.text.index(f"File: {LOCAL}") < caplog.text.index("PyPI: pypi:example-1.0.tar.gz")
    assert f"File: {ignored}" not in caplog.text


def test_inspect_missing_claims_are_not_inferred(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    monkeypatch.setattr(Attestation, "certificate_claims", property(lambda _: {}))
    mock_metadata(monkeypatch, PROVENANCE.read_bytes())
    run_inspect(monkeypatch, "pypi:example-1.0.tar.gz")
    assert "Source repository digest: not present" in caplog.text
    assert "Build config URI (workflow): not present" in caplog.text
    assert SOURCE_DIGEST not in caplog.text


@pytest.mark.parametrize("empty_bundles", [True, False])
def test_inspect_empty_provenance_is_explicit(
    empty_bundles: bool, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    provenance = Provenance.model_validate_json(PROVENANCE.read_bytes())
    if empty_bundles:
        provenance.attestation_bundles = []
        expected = "No attestation bundles present"
    else:
        provenance.attestation_bundles[0].attestations = []
        expected = "No attestations present"
    mock_metadata(monkeypatch, provenance.model_dump_json().encode())
    run_inspect(monkeypatch, "pypi:example-1.0.tar.gz")
    assert expected in caplog.text
    assert "not verified" in caplog.text


@pytest.mark.parametrize(
    "status,message",
    [(403, "temporarily disabled"), (404, "was not found"), (500, "status code: 500")],
)
def test_inspect_pypi_http_errors(
    status: int, message: str, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    mock_metadata(monkeypatch, b"", status)
    with pytest.raises(SystemExit) as error:
        run_inspect(monkeypatch, "pypi:example-1.0.tar.gz")
    assert error.value.code == 1
    assert message in caplog.text


@pytest.mark.parametrize("data", [b"not-json", b"{}"])
def test_inspect_pypi_invalid_provenance(
    data: bytes, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    mock_metadata(monkeypatch, data)
    with pytest.raises(SystemExit):
        run_inspect(monkeypatch, "pypi:example-1.0.tar.gz")
    assert "Invalid provenance" in caplog.text


@pytest.mark.parametrize(
    "filename",
    [
        "",
        "example.txt",
        "bad.whl",
        "bad.tar.gz",
        "../example-1.0.tar.gz",
        "dir\\example-1.0.tar.gz",
        "example?-1.0.tar.gz",
        "example#-1.0.tar.gz",
        "example\n-1.0.tar.gz",
    ],
)
def test_inspect_pypi_invalid_filename_without_network(
    filename: str, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    monkeypatch.setattr(urllib3, "request", raiser(AssertionError("unexpected network")))
    with pytest.raises(SystemExit) as error:
        run_inspect(monkeypatch, f"pypi:{filename}")
    assert error.value.code == 1
    assert "Invalid distribution filename" in caplog.text


def test_inspect_pypi_network_error(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    monkeypatch.setattr(urllib3, "request", raiser(urllib3.exceptions.HTTPError("unavailable")))
    with pytest.raises(SystemExit):
        run_inspect(monkeypatch, "pypi:example-1.0.tar.gz")
    assert "Error downloading provenance" in caplog.text


@pytest.mark.parametrize("problem", ["certificate", "statement-json", "statement-shape", "log"])
def test_inspect_malformed_attestation_reports_position(
    problem: str, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    provenance = Provenance.model_validate_json(PROVENANCE.read_bytes())
    attestation = provenance.attestation_bundles[0].attestations[0]
    if problem == "certificate":
        attestation.verification_material.certificate = b"not DER"
    elif problem == "statement-json":
        attestation.envelope.statement = b"not JSON"
    elif problem == "statement-shape":
        attestation.envelope.statement = b"[]"
    else:
        attestation.verification_material.transparency_entries[0].pop("logIndex")
    mock_metadata(monkeypatch, provenance.model_dump_json().encode())
    with pytest.raises(SystemExit) as error:
        run_inspect(monkeypatch, "pypi:example-1.0.tar.gz")
    assert error.value.code == 1
    assert "Invalid attestation (pypi:example-1.0.tar.gz, Bundle 1, Attestation 1)" in caplog.text
    assert "OK:" not in caplog.text


@pytest.mark.parametrize(
    "original,replacement",
    [
        # Change Build Config URI's OID to the already present Source Repository Digest OID.
        ("060a2b0601040183bf300112", "060a2b0601040183bf30010d"),
        # Change SAN to an unknown extension; the real certificate parser then finds no SAN.
        ("0603551d11", "0603551d63"),
        # Keep the Source Repository Digest extension, but change its UTF8String tag to INTEGER.
        ("060a2b0601040183bf30010d042a0c28", "060a2b0601040183bf30010d042a0228"),
        # Locate the SAN below and change its URI tag to unsupported x400Address.
        (None, None),
    ],
    ids=["duplicate-extension", "missing-san", "invalid-claim-der", "unsupported-general-name"],
)
def test_inspect_malformed_certificate_extensions(
    original: str | None,
    replacement: str | None,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    provenance = Provenance.model_validate_json(PROVENANCE.read_bytes())
    material = provenance.attestation_bundles[0].attestations[0].verification_material
    if original is None:
        certificate = x509.load_der_x509_certificate(material.certificate)
        old = certificate.extensions.get_extension_for_class(
            x509.SubjectAlternativeName
        ).value.public_bytes()
        offset = 2 if old[1] < 128 else 2 + (old[1] & 127)
        assert old[0] == 0x30 and old[offset] == 0x86
        new = old[:offset] + b"\xa3" + old[offset + 1 :]
    else:
        assert replacement is not None
        old, new = bytes.fromhex(original), bytes.fromhex(replacement)
    assert len(old) == len(new)
    assert material.certificate.count(old) == 1
    # Equal-length mutations of a public fixture need no key or signature generation.
    # The resulting signature is invalid, but inspection never verifies it.
    material.certificate = material.certificate.replace(old, new)
    mock_metadata(monkeypatch, provenance.model_dump_json().encode())
    with pytest.raises(SystemExit) as error:
        run_inspect(monkeypatch, "pypi:example-1.0.tar.gz")
    assert error.value.code == 1
    assert "Invalid attestation (pypi:example-1.0.tar.gz, Bundle 1, Attestation 1)" in caplog.text
    assert "OK:" not in caplog.text


@pytest.mark.parametrize(
    "publisher",
    [
        {"kind": "GitLab", "repository": "example/project", "workflow_filepath": ".gitlab-ci.yml"},
        {"kind": "Google", "email": "test@example.org"},
        {"kind": "CircleCI", "project_id": "example-project", "pipeline_definition_id": "pipeline"},
    ],
)
def test_inspect_other_publisher_metadata_is_separate(
    publisher: dict[str, str], monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    data = json.loads(PROVENANCE.read_bytes())
    data["attestation_bundles"][0]["publisher"] = publisher
    mock_metadata(monkeypatch, json.dumps(data).encode())
    run_inspect(monkeypatch, "pypi:example-1.0.tar.gz")
    assert f'"kind": "{publisher["kind"]}"' in caplog.text
    # Inspect shows the certificate's actual claims even if publisher metadata differs.
    assert f'Build config URI (workflow): "{WORKFLOW}"' in caplog.text
    assert "Publisher (unverified provenance metadata):" in caplog.text
    assert "OK:" not in caplog.text


def test_inspect_claims_and_publisher_escape_control_characters(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    injected = "value\nOK: forged\x1b[2J\u202e"
    monkeypatch.setattr(
        Attestation, "certificate_claims", property(lambda _: {"1.3.6.1.4.1.57264.1.13": injected})
    )
    data = json.loads(PROVENANCE.read_bytes())
    data["attestation_bundles"][0]["publisher"]["repository"] = injected
    mock_metadata(monkeypatch, json.dumps(data).encode())
    run_inspect(monkeypatch, "pypi:example-1.0.tar.gz")
    assert injected not in caplog.text
    assert json.dumps(injected) in caplog.text


def test_inspect_stops_after_invalid_input(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture, tmp_path: Path
) -> None:
    last = tmp_path / "not-reached.attestation"
    last.write_bytes(LOCAL.read_bytes())
    mock_metadata(monkeypatch, b"invalid JSON")
    with pytest.raises(SystemExit):
        run_inspect(monkeypatch, str(LOCAL), "pypi:example-1.0.tar.gz", str(last))
    assert f"File: {LOCAL}" in caplog.text
    assert "Invalid provenance" in caplog.text
    assert f"File: {last}" not in caplog.text


def test_inspect_invalid_local_input(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture, tmp_path: Path
) -> None:
    path = tmp_path / "bad.attestation"
    path.write_text("not JSON", encoding="utf-8")
    with pytest.raises(SystemExit):
        run_inspect(monkeypatch, str(path))
    assert "Invalid attestation" in caplog.text
    caplog.clear()
    with pytest.raises(SystemExit):
        run_inspect(monkeypatch, str(tmp_path / "missing.attestation"))
    assert "is not a file" in caplog.text
