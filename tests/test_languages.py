import pytest

from cryptogrep.languages import available_languages, load_plugin


def test_go_is_available():
    assert "go" in available_languages()


def test_load_plugin_reads_language_config():
    plugin = load_plugin("go")
    assert (plugin.name, plugin.extensions) == ("go", {"go"})
    assert len(plugin.fingerprint) == 64


def test_unknown_language_is_rejected():
    with pytest.raises(ValueError, match="unsupported language: cobol"):
        load_plugin("cobol")
