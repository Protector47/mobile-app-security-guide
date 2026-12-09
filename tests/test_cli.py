import json

from mobsec.__main__ import main


def test_examples_dir_passes(capsys):
    assert main(["examples", "--format", "json"]) == 0
    out = json.loads(capsys.readouterr().out)
    assert out["errors"] == []
    assert all(f["severity"] == "info" for f in out["findings"])


def test_bad_files_fail(capsys):
    rc = main(["tests/fixtures/bad_manifest.xml", "tests/fixtures/bad_Info.plist"])
    assert rc == 1
    assert "AND-DEBUGGABLE" in capsys.readouterr().out


def test_fail_on_threshold(capsys):
    # bad_nsc has high findings; with --fail-on critical it should pass
    assert main(["tests/fixtures/bad_nsc.xml", "--fail-on", "critical"]) == 0


def test_unsafe_xml_is_error(capsys):
    assert main(["tests/fixtures/xxe_manifest.xml", "--fail-on", "critical"]) == 1
    assert "DOCTYPE" in capsys.readouterr().err


def test_sarif_shape(capsys):
    main(["tests/fixtures/bad_Info.plist", "--format", "sarif"])
    sarif = json.loads(capsys.readouterr().out)
    run = sarif["runs"][0]
    assert sarif["version"] == "2.1.0"
    assert run["tool"]["driver"]["name"] == "mobsec"
    assert {r["ruleId"] for r in run["results"]} >= {"IOS-ATS-ARBITRARY", "IOS-URL-SCHEME"}
    assert {r["level"] for r in run["results"]} <= {"error", "warning", "note"}


def test_unknown_file_reported(tmp_path, capsys):
    p = tmp_path / "notes.xml"
    p.write_text("<root/>")
    assert main([str(p)]) == 1
