from briefing import resolve


def pairs(deps):
    return sorted((d["name"], d["version"]) for d in deps)


def test_pins():
    out = resolve.parse_pins("open-webui==0.1\nuvicorn[standard]==0.3 ; x\n# c\n", "open-webui")
    assert pairs(out) == [("open-webui", "0.1"), ("uvicorn", "0.3")]
    assert [d["self"] for d in out] == [True, False]


def test_go_mod():
    text = """module github.com/a/app
go 1.24.0
toolchain go1.24.3
require golang.org/x/net v0.17.0
require (
\tgithub.com/x/y v1.2.3 // indirect
\tgithub.com/local/z v0.0.0
\tgo.uber.org/zap v1.1.0
)
replace (
\tgithub.com/x/y => github.com/fork/y v1.2.4
\tgithub.com/local/z => ./z
)
"""
    assert pairs(resolve.parse_go_mod(text, "v9.0.0")) == [
        ("github.com/a/app", "v9.0.0"), ("github.com/fork/y", "v1.2.4"), ("go.uber.org/zap", "v1.1.0"),
        ("golang.org/x/net", "v0.17.0"), ("stdlib", "1.24.3")]


def test_cargo_lock_skips_the_projects_own_crates():
    text = '''[[package]]
name = "app"
version = "1.0.0"
[[package]]
name = "serde"
version = "1.0.2"
source = "registry+https://github.com/rust-lang/crates.io-index"
'''
    assert pairs(resolve.parse_cargo_lock(text)) == [("serde", "1.0.2")]


def test_npm_lock_skips_dev():
    lock = {"packages": {"": {}, "node_modules/@a/b": {"version": "1.0.0"}, "node_modules/x": {"version": "2.0.0", "dev": True},
                         "node_modules/@a/b/node_modules/c": {"version": "3.0.0"}}}
    assert pairs(resolve.parse_npm_lock(lock)) == [("@a/b", "1.0.0"), ("c", "3.0.0")]


def test_pnpm_lock_follows_runtime_only():
    text = """
importers:
  web:
    dependencies:
      '@s/shared': {specifier: 'workspace:*', version: 'link:../packages/shared'}
      react: {specifier: ^1, version: 1.0.0(peer@2.0.0)}
    devDependencies:
      jest: {specifier: ^1, version: 9.0.0}
  packages/shared:
    dependencies:
      zod: {specifier: ^3, version: 3.0.0}
snapshots:
  react@1.0.0(peer@2.0.0):
    dependencies: {peer: 2.0.0, alias: '@real/name@4.0.0'}
  peer@2.0.0: {}
  '@real/name@4.0.0': {}
  zod@3.0.0: {}
  jest@9.0.0: {}
"""
    assert pairs(resolve.parse_pnpm_lock(text, ["web"])) == [
        ("@real/name", "4.0.0"), ("peer", "2.0.0"), ("react", "1.0.0"), ("zod", "3.0.0")]
