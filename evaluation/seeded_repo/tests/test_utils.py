from shopapp.utils import add_tag


def test_add_tag():
    assert add_tag("a") == ["a"]
