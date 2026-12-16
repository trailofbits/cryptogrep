from cryptogrep.languages.cpp.branches import groups, variants
from cryptogrep.treesitter import Grammar

C = Grammar("c")


def test_groups_pair_directives() -> None:
    data = b"#ifdef A\na\n#elif B \\\n  && C\nb\n#else\nc\n#endif\n"
    [group] = groups(data) or []
    assert [data[s:e] for s, e in group.branches] == [b"a\n", b"b\n", b"c\n"]
    # The continued #elif line is one directive.
    assert data[slice(*group.directives[1])] == b"#elif B \\\n  && C\n"


def test_groups_that_do_not_pair_up() -> None:
    assert groups(b"#endif\n") is None
    assert groups(b"#if A\n") is None


def test_directives_in_comments_are_not_directives() -> None:
    data = b"/*\n#if 0\n*/\n// #endif\n#ifdef A\na\n#endif\n"
    assert groups(data) is None
    [group] = groups(data, C.parse(data).root_node) or []
    assert data[slice(*group.directives[0])] == b"#ifdef A\n"


def test_no_copies_of_a_file_that_parses() -> None:
    data = b"int x =\n#ifdef A\n1;\n#else\n2;\n#endif\n"
    assert variants(data, C.parse(data).root_node) == []


def test_copies_keep_every_branch_once_and_every_position() -> None:
    data = (
        b"void f(void) {\n  int v =\n#ifdef B\n#ifdef C\n    X\n#else\n    Y\n"
        b"#endif\n#else\n    Z\n#endif\n    ;\n}\n"
    )
    copies = variants(data, C.parse(data).root_node)
    assert all(len(copy) == len(data) for copy in copies)
    assert all(copy.count(b"\n") == data.count(b"\n") for copy in copies)
    kept = [sorted(n for n in (b"X", b"Y", b"Z") if n in copy) for copy in copies]
    assert sorted(kept) == [[b"X"], [b"Y"], [b"Z"]]
