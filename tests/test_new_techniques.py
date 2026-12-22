"""Smoke tests for the techniques added to the public tool."""
import io
import json
import zipfile

import pytest

from upload_arsenal import core, generator


def _run(profile, target, **kw):
    t = core.TARGETS[target]
    ctx = core.Context(
        profile=core.PROFILES[profile], target=t,
        languages=kw.pop("languages", t.languages), **kw)
    res = generator.run(ctx)
    return {a.relpath: a for a in res.artifacts}, res


# --------------------------------------------------------------------------- #
# Defaults: bug bounty is safe-only, nothing destructive or active leaks out.
# --------------------------------------------------------------------------- #
def test_bugbounty_is_safe_only():
    arts, _ = _run("bugbounty", "apache-php")
    assert arts, "bugbounty should still produce artifacts"
    assert all(a.risk == "safe" for a in arts.values())


def test_poc_default_has_no_working_shell():
    arts, _ = _run("bugbounty", "apache-php")
    blob = b"".join(a.data for a in arts.values())
    assert b"proc_open" not in blob and b"shell_exec" not in blob


# --------------------------------------------------------------------------- #
# 1. Server-config uploads
# --------------------------------------------------------------------------- #
def test_server_config_probe_is_safe_and_exec_is_active():
    arts, _ = _run("pentest", "apache-php", languages=("php",),
                   callback_host="cb.test")
    assert arts["server-config/probe/.htaccess"].risk == "safe"
    exec_ht = arts["server-config/exec/.htaccess"].data.decode()
    assert "x-httpd-php" in exec_ht.lower()
    assert arts["server-config/exec/.htaccess"].risk == "active"


def test_webconfig_for_iis():
    arts, _ = _run("pentest", "iis-aspnet", languages=("aspx",),
                   callback_host="cb.test")
    assert "server-config/exec/web.config" in arts


# --------------------------------------------------------------------------- #
# 2. Filename injection (operator command flows through)
# --------------------------------------------------------------------------- #
def test_filename_command_injection_uses_operator_command():
    arts, _ = _run("pentest", "apache-php", languages=("php",),
                   callback_host="cb.test", command="whoami")
    body = arts["filename-injection/command.txt"].data.decode()
    assert "whoami" in body and "$(whoami)" in body


def test_filename_injection_sets_are_safe_lists():
    arts, _ = _run("bugbounty", "generic")
    for name in ("xss", "sqli", "traversal", "windows"):
        assert arts[f"filename-injection/{name}.txt"].risk == "safe"


# --------------------------------------------------------------------------- #
# 3. Stored XSS
# --------------------------------------------------------------------------- #
def test_metadata_jpeg_is_valid_and_carries_payload():
    arts, _ = _run("bugbounty", "generic")
    jpg = arts["stored-xss/exif_script.jpg"].data
    assert jpg[:2] == b"\xff\xd8" and jpg[-2:] == b"\xff\xd9"
    assert b"alert(document.domain)" in jpg


def test_markup_upload_present():
    arts, _ = _run("bugbounty", "generic")
    assert "stored-xss/stored.html" in arts
    assert b"<script>" in arts["stored-xss/stored.html"].data


# --------------------------------------------------------------------------- #
# 4. Magic prefix
# --------------------------------------------------------------------------- #
def test_magic_prefix_starts_with_signature():
    arts, _ = _run("pentest", "apache-php", languages=("php",),
                   callback_host="cb.test")
    gif = arts["php/magic-prefix/gif8.poc.php"].data
    assert gif.startswith(b"GIF8") and b"<?php" in gif


# --------------------------------------------------------------------------- #
# 5. Matrix plan
# --------------------------------------------------------------------------- #
def test_matrix_plan_references_existing_bodies():
    arts, _ = _run("bugbounty", "apache-php", languages=("php",))
    plan = json.loads(arts["matrix/cases.json"].data)
    assert plan["count"] == len(plan["cases"]) > 0
    for case in plan["cases"]:
        assert case["body"] in arts


# --------------------------------------------------------------------------- #
# 6. OOB — real host baked in when provided, placeholder otherwise
# --------------------------------------------------------------------------- #
def test_oob_uses_real_callback_host():
    arts, _ = _run("pentest", "apache-php", languages=("php",),
                   callback_host="oob.example.com")
    svg = arts["oob/remote_image.svg"].data.decode()
    assert "oob.example.com" in svg and "ATTACKER_HOST" not in svg


# --------------------------------------------------------------------------- #
# 8. Office XXE — valid OOXML zip carrying the entity
# --------------------------------------------------------------------------- #
def test_office_xxe_is_a_valid_zip_with_entity():
    arts, _ = _run("pentest", "apache-php", languages=("php",),
                   callback_host="oob.example.com")
    z = zipfile.ZipFile(io.BytesIO(arts["documents/xxe.docx"].data))
    assert "[Content_Types].xml" in z.namelist()
    assert b"oob.example.com" in z.read("word/document.xml")


# --------------------------------------------------------------------------- #
# 9. DoS — destructive, tiny on disk, sized by the operator
# --------------------------------------------------------------------------- #
def test_pixel_flood_is_destructive_and_tiny():
    arts, _ = _run("ctf", "generic", lhost="1.1.1.1", lport=9,
                   bomb_size=64 << 20)
    png = arts["dos/pixel_flood.png"]
    assert png.risk == "destructive"
    assert png.data[:8] == b"\x89PNG\r\n\x1a\n"
    assert len(png.data) < 4096       # the point: big declared, small on disk


def test_dos_absent_without_authorization():
    arts, _ = _run("bugbounty", "generic")
    assert not any(p.startswith("dos/") for p in arts)


def test_oversized_is_opt_in():
    arts, _ = _run("ctf", "generic", lhost="1.1.1.1", lport=9)
    assert "dos/oversized.bin" not in arts          # off by default
    arts2, _ = _run("ctf", "generic", lhost="1.1.1.1", lport=9,
                    oversize=1 << 20)
    assert "dos/oversized.bin" in arts2
    assert len(arts2["dos/oversized.bin"].data) == 1 << 20


# --------------------------------------------------------------------------- #
# Requirements: reverse shell needs LHOST/LPORT up front
# --------------------------------------------------------------------------- #
def test_revshell_skipped_without_lhost():
    arts, res = _run("pentest", "apache-php", languages=("php",))
    assert not any("revshell" in p for p in arts)
    assert any("revshell" in name for name, _ in res.skipped)

    arts2, _ = _run("pentest", "apache-php", languages=("php",),
                    lhost="10.0.0.1", lport=4444)
    assert any("revshell" in p for p in arts2)


# --------------------------------------------------------------------------- #
# New targets register
# --------------------------------------------------------------------------- #
@pytest.mark.parametrize("target", ["coldfusion", "perl-cgi", "wordpress"])
def test_new_targets_generate(target):
    arts, _ = _run("bugbounty", target)
    assert arts
