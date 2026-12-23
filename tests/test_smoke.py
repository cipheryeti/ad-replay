def test_package_imports_and_has_version():
    import ad_replay

    assert isinstance(ad_replay.__version__, str)
    assert ad_replay.__version__
