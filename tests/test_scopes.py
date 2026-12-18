from collections import UserDict

from cryptogrep.catalog import Catalog
from cryptogrep.model import Literal, SiteValue, Symbol
from cryptogrep.scopes import (
    UNKNOWN,
    Binding,
    JumpGraph,
    JumpPaths,
    LocalFunction,
    LocalType,
    Module,
    Namespace,
    Scope,
    Value,
    find_member,
    join_bindings,
    join_types,
    names_between,
)


def ref(module: str, name: str) -> dict[str, str]:
    return {"module": module, "name": name}


def test_inner_scopes_shadow_outer_ones() -> None:
    outer = Scope()
    outer.bind("sha256", Module(frozenset({"crypto/sha256"})))
    inner = Scope(outer)
    assert inner.lookup("sha256") == Module(frozenset({"crypto/sha256"}))
    inner.bind("sha256", Value(None))
    assert inner.lookup("sha256") == Value(None)
    assert outer.lookup("sha256") == Module(frozenset({"crypto/sha256"}))
    assert inner.lookup("missing") is None


def test_find_member_searches_base_types() -> None:
    catalog = Catalog()
    catalog.add_symbols(
        {
            "library": "lib",
            "version": 3,
            "modules": {
                "lib": {
                    "version": "1",
                    "symbols": ["Base", "Base.update", "Hash", "SHA256", "SHA256.copy"],
                    "types": {
                        "Base": [ref("lib", "Hash")],
                        "Hash": [ref("lib", "Base")],
                        "SHA256": [ref("lib", "Hash")],
                    },
                    "fields": {"Hash.state": ref("lib", "Base")},
                }
            },
        },
        "test",
    )
    sha256 = Symbol("SHA256", frozenset({"lib"}))
    assert find_member(catalog, sha256, "copy", "::") is None
    assert find_member(catalog, sha256, "copy", ".") == Symbol(
        "SHA256.copy", frozenset({"lib"})
    )
    assert find_member(catalog, sha256, "update", ".") == Symbol(
        "Base.update", frozenset({"lib"})
    )
    # A field that catalogs type but do not list is a member too.
    assert find_member(catalog, sha256, "state", ".") == Symbol(
        "Hash.state", frozenset({"lib"})
    )
    # The bases form a cycle, which ends the search.
    assert find_member(catalog, sha256, "missing", ".") is None


def test_namespace_bindings() -> None:
    outer = Scope()
    outer.bind("B", Namespace("Botan"))
    assert Scope(outer).lookup("B") == Namespace("Botan")


HASH = Symbol("HASH", frozenset({"hashlib"}))
CONTEXT = Symbol("SSLContext", frozenset({"ssl"}))


def test_join_types() -> None:
    assert join_types(HASH, HASH) == HASH
    # Same-named catalog types from two modules (an import fallback).
    assert join_types(
        Symbol("SHA256", frozenset({"Crypto.Hash"})),
        Symbol("SHA256", frozenset({"Cryptodome.Hash"})),
    ) == Symbol("SHA256", frozenset({"Crypto.Hash", "Cryptodome.Hash"}))
    assert join_types(HASH, CONTEXT) is None
    assert join_types(HASH, LocalType("HASH")) is None
    assert join_types(HASH, None) is None
    local = LocalType("K")
    assert join_types(local, local) is local
    assert join_types(local, LocalType("K")) is None


def test_join_bindings() -> None:
    a = Module(frozenset({"a"}))
    b = Module(frozenset({"b"}))
    assert join_bindings(a, b) == Module(frozenset({"a", "b"}))
    assert join_bindings(HASH, HASH) == HASH
    assert join_bindings(HASH, CONTEXT) == UNKNOWN
    assert join_bindings(HASH, Value(HASH)) == UNKNOWN
    assert join_bindings(Value(HASH), Value(HASH)) == Value(HASH)
    assert join_bindings(Value(HASH), Value(CONTEXT)) == UNKNOWN
    function = LocalFunction((HASH,))
    assert join_bindings(function, function) == function
    assert join_bindings(function, Value(HASH)) == UNKNOWN


def test_join_bindings_keeps_known_values_only_if_equal() -> None:
    assert join_bindings(
        Value(None, Literal(2048)), Value(None, Literal(2048))
    ) == Value(None, Literal(2048))
    assert join_bindings(Value(None, Literal(2048)), Value(None, Literal(1024))) == (
        UNKNOWN
    )
    assert join_bindings(Value(HASH, SiteValue(1)), Value(HASH, SiteValue(2))) == (
        Value(HASH)
    )


def test_fork_is_independent_and_join_merges() -> None:
    scope = Scope()
    scope.bind("h", Value(HASH))
    scope.bind("before", Value(HASH))
    first = scope.fork()
    second = scope.fork()
    first.bind("h", Value(CONTEXT))
    first.bind("one", Value(HASH))
    second.bind("both", Value(HASH))
    first.bind("both", Value(HASH))
    second.bind("differs", Value(HASH))
    first.bind("differs", Value(CONTEXT))
    # Forks do not see each other's bindings, and do not change the scope.
    assert second.lookup("h") == Value(HASH)
    assert scope.lookup("one") is None
    scope.join([first, second])
    assert scope.lookup("h") == UNKNOWN
    assert scope.lookup("before") == Value(HASH)
    # Bound on one path only: using it on the other path would raise.
    assert scope.lookup("one") == Value(HASH)
    assert scope.lookup("both") == Value(HASH)
    assert scope.lookup("differs") == UNKNOWN


def test_join_of_no_branches_unbinds_everything() -> None:
    # Every path ended (each branch returned): nothing is bound after it.
    scope = Scope()
    scope.bind("h", Value(HASH))
    scope.join([])
    assert scope.lookup("h") is None


def test_unbind() -> None:
    outer = Scope()
    outer.bind("h", Value(HASH))
    inner = Scope(outer)
    inner.bind("h", Value(CONTEXT))
    inner.unbind("h")
    assert inner.lookup("h") == Value(HASH)
    inner.unbind("missing")


def test_closure_lookups_read_the_history() -> None:
    module = Scope()
    module.bind("h", Value(HASH))
    module.bind("h", Value(HASH))
    function = Scope(module, closure=True)
    assert function.lookup("h") == Value(HASH)
    module.bind("g", Value(HASH))
    module.bind("g", Value(CONTEXT))
    assert function.lookup("g") == UNKNOWN
    # Bound after the function was defined: seen, since the body runs later.
    module.bind("later", Value(HASH))
    assert function.lookup("later") == Value(HASH)
    # Unbinding (`x = None`) does not remove a name from the history.
    module.unbind("later")
    assert function.lookup("later") == Value(HASH)
    # A nested scope that is not a closure (a block of the function) sees
    # the function's current names, and the module's history.
    block = Scope(function)
    function.bind("local", Value(HASH))
    function.bind("local", Value(CONTEXT))
    assert block.lookup("local") == Value(CONTEXT)
    assert block.lookup("g") == UNKNOWN


def test_local_names_do_not_fall_through() -> None:
    module = Scope()
    module.bind("h", Value(HASH))
    function = Scope(module, closure=True, local_names=frozenset({"h"}))
    assert function.lookup("h") is None
    function.bind("h", Value(CONTEXT))
    assert function.lookup("h") == Value(CONTEXT)


def test_forks_share_history() -> None:
    module = Scope()
    branch = module.fork()
    branch.bind("h", Value(HASH))
    other = module.fork()
    other.bind("h", Value(CONTEXT))
    function = Scope(module, closure=True)
    assert function.lookup("h") == UNKNOWN
    assert Scope(branch, closure=True).lookup("h") == UNKNOWN


def test_forks_keep_closure_and_local_names() -> None:
    module = Scope()
    module.bind("h", Value(HASH))
    function = Scope(module, closure=True, local_names=frozenset({"h"}))
    branch = function.fork()
    assert branch.lookup("h") is None
    module.bind("g", Value(HASH))
    assert branch.lookup("g") == Value(HASH)


def test_forget_keeps_the_history() -> None:
    # A loop's entry: the name may hold any value it was given.
    module = Scope()
    module.bind("h", Value(HASH))
    module.forget("h")
    assert module.lookup("h") == UNKNOWN
    assert Scope(module, closure=True).lookup("h") == Value(HASH)


def test_names_are_those_of_the_current_path() -> None:
    outer = Scope()
    outer.bind("g", Value(HASH))
    scope = Scope(outer)
    scope.bind("h", Value(HASH))
    scope.bind("i", Value(HASH))
    scope.unbind("i")
    assert scope.names() == {"h": Value(HASH)}


def test_narrow_keeps_the_history() -> None:
    # After a type check: the same value, of a known type.
    module = Scope()
    module.bind("k", Value(None))
    module.narrow("k", Value(HASH))
    assert module.lookup("k") == Value(HASH)
    assert Scope(module, closure=True).lookup("k") == Value(None)


def test_a_tracing_fork_joins_its_bindings() -> None:
    scope = Scope()
    scope.bind("before", Value(HASH))
    body = scope.fork(trace=True)
    body.bind("h", Value(HASH))
    branch = body.fork()
    branch.bind("h", Value(HASH))
    branch.bind("g", Value(HASH))
    body.bind("g", Value(CONTEXT))
    assert body.trace() == {"h": Value(HASH), "g": UNKNOWN}
    assert scope.fork().trace() == {}


def test_a_nested_tracing_fork_also_records_into_the_enclosing_trace() -> None:
    outer = Scope().fork(trace=True)
    inner = outer.fork(trace=True)
    inner.bind("h", Value(HASH))
    assert inner.trace() == {"h": Value(HASH)}
    assert outer.trace() == {"h": Value(HASH)}


def test_branch_in_block() -> None:
    scope = Scope()
    first = Value(None, Literal(1))
    scope.bind("x", first)
    inner = scope.block()
    branch = inner.fork()
    branch.assign("x", Literal(2))
    assert inner.lookup("x") == first
    inner.join([inner.fork(), branch])
    assert scope.lookup("x") == UNKNOWN
    inner.bind("x", first)
    inner.assign("x", Literal(3))
    assert inner.lookup("x") == Value(None, Literal(3))
    assert scope.lookup("x") == UNKNOWN


def test_deep_block_fork() -> None:
    root = Scope()
    root.bind("x", Value(None, Literal(1)))
    inner = root
    for _ in range(1200):
        inner = inner.block()
    branch = inner.fork()
    branch.assign("x", Literal(2))
    inner.join([inner.fork(), branch])
    assert root.lookup("x") == UNKNOWN


def test_label_inputs() -> None:
    scope = Scope()
    scope.bind("h", Value(HASH, SiteValue(7)))
    scope.bind("module", HASH)
    assert not scope.join_incoming([])
    assert scope.lookup("h") == Value(HASH, SiteValue(7))
    first = scope.fork()
    first.assign("h", SiteValue(1))
    first.bind("inner", UNKNOWN)
    second = first.fork()
    assert scope.join_incoming([first])
    assert scope.names() == {"h": Value(HASH, SiteValue(1)), "module": HASH}
    assert scope.join_incoming([second, first])
    assert scope.lookup("h") == Value(HASH, SiteValue(1))
    second.assign("h", SiteValue(2))
    for paths in [[first, second], [second, first]]:
        assert scope.join_incoming(paths)
        assert scope.lookup("h") == Value(HASH)
    assert second.lookup("h") == Value(HASH, SiteValue(2))


def test_skipped_local() -> None:
    outer = Scope()
    outer.bind("n", Value(None, Literal(1)))
    inner = outer.block()
    before = inner.fork()
    inner.bind("n", Value(HASH, Literal(1)))
    assert inner.join_incoming([before, inner.fork()])
    assert inner.lookup("n") == Value(HASH)
    assert outer.lookup("n") == Value(None, Literal(1))


def test_jump_snapshot() -> None:
    scope = Scope()
    scope.bind("n", Value(None, Literal(1)))
    paths = JumpPaths()
    key = (1, "L")
    paths.jump(key, scope.fork().block())
    scope.assign("n", Literal(2))
    assert paths.arrive(key, scope, fallthrough=False)
    assert scope.lookup("n") == Value(None, Literal(1))
    assert not paths.arrive(key, scope, fallthrough=False)
    paths.jump(key, scope)
    scope.assign("n", Literal(2))
    assert paths.arrive(key, scope, fallthrough=True)
    assert scope.lookup("n") == Value(None)


def test_skipped_edges() -> None:
    for edge in [(4, 2), (3, 4)]:
        for sources in [[4, 6], [6, 4]]:
            graph = JumpGraph()
            graph.predecessors = {4: {3}, 6: {5}}
            graph.skipped[edge] = 1
            graph.written = {3: 3, 5: 3}
            graph.targets = {(3, 1): 30, (3, 2): 31, (5, 1): 50, (5, 2): 51}
            assert graph.search(2, sources, 3) == ({1: {50}, 2: {31, 51}}, 1)


def test_late_bit_on_cycle() -> None:
    graph = JumpGraph()
    graph.predecessors = {6: {4}, 5: {4}, 4: {3, 6}, 3: {1}}
    graph.written = {6: 1, 5: 2, 3: 3}
    graph.targets = {(6, 1): 60, (5, 2): 50, (3, 1): 30, (3, 2): 31}
    assert graph.search(2, [5, 6], 3) == ({1: {30, 60}, 2: {31, 50}}, 0)


class CountEdges(dict[int, set[int]]):
    visits = 0

    def __getitem__(self, pos: int) -> set[int]:
        edges = super().__getitem__(pos)
        self.visits += len(edges)
        return edges


class CountPops(UserDict[int, int]):
    pops = 0

    def __getitem__(self, key: int) -> int:
        self.pops += 1
        return super().__getitem__(key)


def test_search_cost() -> None:
    for n in (100, 200):
        graph = JumpGraph()
        scope = Scope()
        graph.block(5 * n)
        for i in range(n):
            graph.edge(i - 1, i)
            graph.declare(i, str(i), i)
            scope.bind(str(i), Value(None, Literal(i)))
            graph.save(scope, str(i), i)
        prev = n - 1
        for label in range(n, 4 * n, 3):
            graph.edge(prev, label)
            graph.edge(label, label + 1)
            graph.edge(label + 1, label + 2)
            graph.jump(label + 2, label)
            prev = label + 1
        graph.prepare()
        pops = CountPops(graph.written)
        edges = CountEdges(graph.predecessors)
        graph.written = pops
        graph.predecessors = edges
        for label in range(n, 4 * n, 3):
            assert graph.backward(scope, label) is not None
        assert pops.pops == edges.visits == 0
        for label in range(n, 4 * n, 3):
            definitions, unknown = graph.search(label, [label + 2], (1 << n) - 1)
            assert not unknown and len(definitions) == n
        assert 0 < pops.pops <= n * 4 * n
        assert 0 < edges.visits <= n * 5 * n


def test_write_ranges() -> None:
    start = len("ä".encode())
    writes = [
        (1, "before"),
        (start, "x"),
        (start, "y"),
        (start + 1, "x"),
        (start + 2, "after"),
    ]
    assert not names_between([], 0, 1)
    assert not names_between(writes, start, start)
    assert names_between(writes, start, start + 1) == {"x", "y"}
    assert names_between(writes, start, start + 2) == {"x", "y"}
    assert names_between(writes, start + 1, start + 2) == {"x"}


def test_repeated_jumps() -> None:
    for size in (100, 200):
        scope = Scope()
        jumps = JumpPaths()
        graph = JumpGraph()
        jumps.graph = graph
        graph.block(5 * size)
        for i in range(size):
            graph.edge(i - 1, i)
            graph.declare(i, str(i), i)
            scope.bind(str(i), Value(None, Literal(i)))
            graph.save(scope, str(i), i)
        graph.edge(size - 1, size)
        graph.write(size, "0", size)
        scope.assign("0", Literal(42))
        graph.save(scope, "0", size)
        prev = size
        for i in range(size):
            label = size + 1 + i * 3
            jumps.labels[0, str(i)] = label
            graph.edge(prev, label)
            graph.edge(label, label + 1)
            graph.edge(label + 1, label + 2)
            graph.jump(label + 2, label)
            prev = label + 1
        graph.prepare()
        edges = CountEdges(graph.predecessors)
        graph.predecessors = edges
        original = scope._names
        copied = merged = 0

        def merge(left: Binding, right: Binding) -> Binding:
            nonlocal merged
            merged += 1
            return join_bindings(left, right)

        scope.merge = merge
        for i in range(size):
            assert jumps.arrive((0, str(i)), scope, fallthrough=True)
            branch = scope.fork()
            if branch._names is not original:
                copied += len(branch._names)
            scope.join([branch])
        assert copied == merged == 0
        assert scope.get("0") == Value(None, Literal(42))
        assert edges.visits <= 5 * size
        assert scope._names is original


def test_merge_work_on_single_write() -> None:
    merges = 0

    def merge(left: Binding, right: Binding) -> Binding:
        nonlocal merges
        merges += 1
        return join_bindings(left, right)

    scope = Scope(merge=merge)
    for i in range(400):
        scope.bind(str(i), Value(None, Literal(i)))
    taken = scope.fork()
    taken.assign("0", Literal(42))
    merges = 0
    scope.join([scope, taken])
    assert scope.lookup("0") == Value(None)
    assert scope.lookup("399") == Value(None, Literal(399))
    assert merges == 1
