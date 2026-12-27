import json
from pathlib import Path
from typing import Any

from cryptogrep.build import build_catalog
from cryptogrep.languages import load_plugin


def build(root: Path, source: str) -> dict[str, Any]:
    (root / "lib.rs").write_text(source)
    result = build_catalog(load_plugin("rust"), root, "demo", "1", prefix="demo")
    assert not result.unreadable
    return json.loads(result.catalog)["modules"]


def test_root_factories_and_methods(tmp_path: Path) -> None:
    modules = build(
        tmp_path,
        """
        pub struct Context;
        impl Context {
            pub fn new() -> Self { Self }
            pub fn copy(&self) -> Context { Self }
            pub(crate) fn internal(&self) {}
        }
        pub fn create() -> Context { Context::new() }
        struct Local;
        impl Local { pub fn hidden() {} }
        """,
    )
    entry = modules["demo"]
    assert entry["symbols"] == ["Context", "Context::copy", "Context::new", "create"]
    result = [{"module": "demo", "name": "Context"}]
    assert entry["returns"] == {
        "Context::copy": result,
        "Context::new": result,
        "create": result,
    }


def test_inherent_methods_belong_to_the_type_across_files(tmp_path: Path) -> None:
    (tmp_path / "ctx.rs").write_text("pub struct Context;")
    (tmp_path / "ops.rs").write_text(
        """
        use crate::ctx::Context as Local;
        impl Local {
            pub fn new() -> Self { Local }
            pub fn update(&mut self) {}
        }
        """
    )
    (tmp_path / "more.rs").write_text(
        """
        use crate::ctx::Context;
        pub struct Output;
        impl Context { pub fn finish(self) -> Output { Output } }
        """
    )
    modules = build(
        tmp_path,
        """
        pub mod ctx;
        mod ops;
        pub mod more;
        impl crate::ctx::Context { pub fn reset(&mut self) {} }
        """,
    )
    assert set(modules) == {"demo/ctx", "demo/more"}
    assert modules["demo/more"]["symbols"] == ["Output"]
    entry = modules["demo/ctx"]
    assert entry["symbols"] == [
        "Context",
        "Context::finish",
        "Context::new",
        "Context::reset",
        "Context::update",
    ]
    assert entry["returns"] == {
        "Context::new": [{"module": "demo/ctx", "name": "Context"}],
        "Context::finish": [{"module": "demo/more", "name": "Output"}],
    }


def test_methods_follow_type_reexports(tmp_path: Path) -> None:
    modules = build(
        tmp_path,
        """
        mod internal { pub struct State; }
        pub use internal::State as Context;
        mod ops {
            impl super::Context { pub fn new() -> Self { Self } }
            impl super::internal::State { pub fn update(&mut self) {} }
        }
        """,
    )
    assert set(modules) == {"demo"}
    assert modules["demo"]["symbols"] == ["Context", "Context::new", "Context::update"]
    assert modules["demo"]["returns"] == {
        "Context::new": [{"module": "demo", "name": "Context"}]
    }


def test_reexport_from_private_inline_module(tmp_path: Path) -> None:
    modules = build(
        tmp_path,
        """
        mod inner {
            pub struct State;
            impl State {
                pub fn new() -> Self { Self }
                pub fn update(&mut self) {}
                fn debug(&self) {}
            }
            pub fn hidden() {}
            pub fn start() -> State { State }
        }
        pub use self::inner::{State as Context, start};
        """,
    )
    assert set(modules) == {"demo"}
    entry = modules["demo"]
    assert entry["symbols"] == ["Context", "Context::new", "Context::update", "start"]
    result = [{"module": "demo", "name": "Context"}]
    assert entry["returns"] == {"Context::new": result, "start": result}


def test_nested_public_modules(tmp_path: Path) -> None:
    modules = build(
        tmp_path,
        """
        pub mod api {
            pub struct State;
            pub mod nested {
                pub fn make() -> super::State { super::State }
                pub const SIZE: usize = 32;
                pub(super) fn internal() {}
            }
            pub use nested::make as start;
        }
        pub fn create() -> crate::api::State { api::State }
        """,
    )
    result = [{"module": "demo/api", "name": "State"}]
    assert modules["demo"]["returns"] == {"create": result}
    assert modules["demo/api"]["returns"] == {"start": result}
    assert modules["demo/api/nested"]["returns"] == {"make": result}
    assert modules["demo/api/nested"]["symbols"] == ["SIZE", "make"]


def test_directory_module_and_glob_reexport(tmp_path: Path) -> None:
    api = tmp_path / "api"
    api.mkdir()
    (api / "mod.rs").write_text("pub mod api_types; pub use self::api_types::*;")
    (api / "api_types.rs").write_text("pub struct State; fn hidden() {}")
    modules = build(tmp_path, "pub mod api;")
    assert modules["demo/api"]["symbols"] == ["State"]
    assert modules["demo/api"]["paths"] == ["demo/api", "demo/api/api_types"]


def test_private_file_module_exposes_only_reexports(tmp_path: Path) -> None:
    (tmp_path / "internal.rs").write_text(
        "pub fn hidden() {} pub fn run() {} pub struct State;"
    )
    modules = build(tmp_path, "mod internal; pub use internal::run;")
    assert set(modules) == {"demo"}
    assert modules["demo"]["symbols"] == ["run"]


def test_glob_does_not_export_private_types(tmp_path: Path) -> None:
    modules = build(
        tmp_path,
        """
        mod inner {
            pub struct State;
            struct Local;
            impl Local { pub fn hidden() {} }
        }
        pub use inner::*;
        """,
    )
    assert modules["demo"]["symbols"] == ["State"]


def test_root_factory_returning_reexported_type(tmp_path: Path) -> None:
    modules = build(
        tmp_path,
        """
        mod inner { pub struct State; }
        pub use inner::State as Context;
        pub fn create() -> Context { Context }
        pub fn label() -> String { String::new() }
        """,
    )
    assert modules["demo"]["returns"] == {
        "create": [{"module": "demo", "name": "Context"}]
    }


def test_reexport_through_an_imported_module_and_return_alias(tmp_path: Path) -> None:
    modules = build(
        tmp_path,
        """
        mod api {
            pub struct State;
            pub fn create() -> State { State }
        }
        use crate::api as engine;
        use engine::State as Local;
        pub use engine::{State as Context, create as new};
        pub fn init() -> Local { Local }
        """,
    )
    result = [{"module": "demo", "name": "Context"}]
    assert modules["demo"]["symbols"] == ["Context", "init", "new"]
    assert modules["demo"]["returns"] == {"init": result, "new": result}


def test_nested_module_named_lib(tmp_path: Path) -> None:
    nested = tmp_path / "network"
    nested.mkdir()
    (nested / "lib.rs").write_text("pub struct Client;")
    modules = build(tmp_path, "pub mod network { pub mod lib; }")
    assert modules["demo/network/lib"]["symbols"] == ["Client"]


def test_cycles_in_imported_modules(tmp_path: Path) -> None:
    assert not build(tmp_path, "use b as a; use a as b; pub use a::Thing;")


def test_dependency_lookup_rejects_unrelated_paths(tmp_path: Path) -> None:
    plugin = load_plugin("rust")
    assert not plugin.module_files(tmp_path, "../api")
    assert not plugin.module_files(tmp_path, "/api")
    assert not plugin.module_files(tmp_path, "api//unused")


def test_dependency_lookup_skips_symlinks(tmp_path: Path) -> None:
    from filesystem import symlink

    types = tmp_path / "types"
    types.mkdir()
    other = tmp_path / "other"
    other.mkdir()
    (other / "mod.rs").write_text("pub struct Hidden;")
    symlink(types / "api", other)
    assert not load_plugin("rust").module_files(types, "api")


def test_build_with_type_sources(tmp_path: Path) -> None:
    src = tmp_path / "src"
    src.mkdir()
    (src / "lib.rs").write_text(
        "pub use api::State as Context; pub use aux::options::Config;"
        "pub use extras::Settings;"
    )
    types = tmp_path / "types"
    (types / "aux" / "src").mkdir(parents=True)
    (types / "api.rs").write_text(
        "pub struct State; impl State { pub fn new() -> Self { Self } }"
    )
    (types / "aux" / "src" / "lib.rs").write_text("pub mod options;")
    (types / "aux" / "src" / "options.rs").write_text("pub struct Config;")
    (types / "extras").mkdir()
    (types / "extras" / "mod.rs").write_text("pub struct Settings;")
    result = build_catalog(
        load_plugin("rust"), src, "demo", "1", prefix="demo", type_roots=[types]
    )
    assert not result.unreadable
    entry = json.loads(result.catalog)["modules"]["demo"]
    assert entry["symbols"] == ["Config", "Context", "Context::new", "Settings"]
    assert entry["returns"] == {"Context::new": [{"module": "demo", "name": "Context"}]}


def test_nested_module_reexports_dependency(tmp_path: Path) -> None:
    src = tmp_path / "src"
    src.mkdir()
    (src / "lib.rs").write_text(
        """
        pub mod bar {
            pub use gear::Model as NestedModel;
            pub use gear::f as nested_f;
            pub fn create() -> gear::Model { gear::Model }
        }
        pub mod baz {
            pub mod gear { pub fn local() {} }
            pub use gear::local as nested_local;
        }
        """
    )
    deps = tmp_path / "deps"
    (deps / "gear" / "src").mkdir(parents=True)
    (deps / "gear" / "src" / "lib.rs").write_text(
        "pub struct Model; pub fn f() -> Model { Model }"
    )
    result = build_catalog(
        load_plugin("rust"), src, "demo", "1", prefix="demo", type_roots=[deps]
    )
    assert not result.unreadable
    modules = json.loads(result.catalog)["modules"]
    assert modules["demo/bar"]["symbols"] == ["NestedModel", "create", "nested_f"]
    model = [{"module": "demo/bar", "name": "NestedModel"}]
    assert modules["demo/bar"]["returns"] == {"create": model, "nested_f": model}
    assert modules["demo/baz"]["symbols"] == ["nested_local"]


def test_public_module_aliases(tmp_path: Path) -> None:
    (tmp_path / "api.rs").write_text("pub fn run() {} fn local() {}")
    modules = build(
        tmp_path,
        """
        pub mod foo { pub fn f() {} }
        pub use foo as renamed;
        pub mod api;
        pub use self::api as other;
        """,
    )
    assert modules["demo/foo"]["symbols"] == ["f"]
    assert modules["demo/foo"]["paths"] == ["demo/foo", "demo/renamed"]
    assert modules["demo/api"]["symbols"] == ["run"]
    assert modules["demo/api"]["paths"] == ["demo/api", "demo/other"]


def test_reexport_nested_module_through_private_parent(tmp_path: Path) -> None:
    modules = build(
        tmp_path,
        """
        mod implementation {
            pub mod algorithms {
                pub fn hash() {}
                pub struct State;
                impl State { pub fn new() -> Self { Self } }
            }
            pub fn hidden() {}
        }
        pub use implementation::algorithms;
        pub use implementation::algorithms as hashing;
        """,
    )
    assert set(modules) == {"demo/algorithms"}
    entry = modules["demo/algorithms"]
    assert entry["paths"] == ["demo/algorithms", "demo/hashing"]
    assert entry["symbols"] == ["State", "State::new", "hash"]
    assert entry["returns"] == {
        "State::new": [{"module": "demo/algorithms", "name": "State"}]
    }


def test_module_alias_includes_public_descendants(tmp_path: Path) -> None:
    (tmp_path / "api").mkdir()
    (tmp_path / "api" / "mod.rs").write_text(
        "pub mod message; mod private { pub fn hidden() {} }"
    )
    (tmp_path / "api" / "message.rs").write_text(
        "pub fn hash() {} pub mod nested { pub fn run() {} }"
    )
    modules = build(
        tmp_path,
        "pub mod api; pub use api as interface; pub use api::message as msg;",
    )
    assert set(modules) == {"demo/msg", "demo/msg/nested"}
    assert modules["demo/msg"]["paths"] == [
        "demo/api/message",
        "demo/interface/message",
        "demo/msg",
    ]
    assert modules["demo/msg/nested"]["paths"] == [
        "demo/api/message/nested",
        "demo/interface/message/nested",
        "demo/msg/nested",
    ]


def test_module_reexported_by_a_second_file(tmp_path: Path) -> None:
    backend = tmp_path / "backend"
    backend.mkdir()
    (backend / "mod.rs").write_text(
        "mod implementation; pub use implementation::digest;"
    )
    (backend / "implementation.rs").write_text(
        "pub mod digest { pub fn hash() {} pub mod nested { pub fn run() {} } }"
    )
    modules = build(
        tmp_path,
        """
        mod backend;
        pub use backend::digest;
        pub use backend::digest::nested as extra;
        """,
    )
    assert set(modules) == {"demo/digest", "demo/extra"}
    assert modules["demo/digest"]["symbols"] == ["hash"]
    assert modules["demo/extra"]["symbols"] == ["run"]
    assert modules["demo/extra"]["paths"] == ["demo/digest/nested", "demo/extra"]


def test_module_alias_follows_explicit_reexports_without_looping(
    tmp_path: Path,
) -> None:
    modules = build(
        tmp_path,
        """
        mod backend { pub mod digest { pub fn hash() {} } }
        pub mod api {
            pub use crate::backend::digest as hashing;
            pub use crate::api as again;
        }
        pub use api as facade;
        """,
    )
    assert modules["demo/api/hashing"]["symbols"] == ["hash"]
    assert "demo/facade/hashing" in modules["demo/api/hashing"]["paths"]


def test_only_declared_module_files_contribute(tmp_path: Path) -> None:
    (tmp_path / "obsolete.rs").write_text("pub fn hidden() {}")
    (tmp_path / "api.rs").write_text("pub fn run() {}")
    (tmp_path / "api").mkdir()
    (tmp_path / "api" / "old.rs").write_text("pub fn unused() {}")
    (tmp_path / "main.rs").write_text("pub fn cli() {}")
    (tmp_path / "bin").mkdir()
    (tmp_path / "bin" / "helper.rs").write_text("pub fn helper() {}")
    (tmp_path / "inline.rs").write_text("pub fn stale() {}")
    modules = build(tmp_path, "pub mod api; pub mod inline { pub fn keep() {} }")
    assert set(modules) == {"demo/api", "demo/inline"}
    assert modules["demo/api"]["symbols"] == ["run"]
    assert modules["demo/inline"]["symbols"] == ["keep"]


def test_mod_rs_as_root(tmp_path: Path) -> None:
    (tmp_path / "mod.rs").write_text("pub mod sub;")
    (tmp_path / "sub.rs").write_text("pub fn keep() {}")
    (tmp_path / "stale.rs").write_text("pub fn stale() {}")
    result = build_catalog(load_plugin("rust"), tmp_path, "demo", "1", prefix="demo")
    assert set(json.loads(result.catalog)["modules"]) == {"demo/sub"}
