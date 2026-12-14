from app.scanners.base import clean_version


def test_clean_version_banners():
    assert clean_version("Version: 0.69.3\nVulnerability DB:\n  Version: 2\n") == "0.69.3"
    assert clean_version("Application:   syft\nVersion:       1.38.0\nBuildDate: x\n") == "1.38.0"
    assert clean_version("v8.28.0\n") == "8.28.0"
    assert clean_version("1.187.0\n") == "1.187.0"
    assert clean_version("version is set by build process\n") == "installed (no version reported)"
    assert clean_version("Version: dev\nVulnerability DB:\n  Version: 2\n") == "installed (no version reported)"
    assert clean_version("") is None


def test_clean_version_ignores_go_version():
    banner = "Application:   syft\nVersion:       [not provided]\nBuildDate:     [not provided]\nGoVersion:     go1.26.11\n"
    assert clean_version(banner) == "installed (no version reported)"
