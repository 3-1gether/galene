# Galène's own tests, ported

Every `*_test.go` file of Galène is ported here as one Rust file at the same relative path
(`codecs/codecs_test.go` → `codecs/codecs_test.rs`), with one Rust test per Go test
(`TestKeyframe` → `test_keyframe`), the same inputs and the same expected results.

**Rules**

- These tests are the specification. Once a file is ported, it is never edited, weakened
  or deleted. When one fails, fix the code under test, not the test. Only `cargo fmt` may
  touch them: it changes the layout, never what a test does.
- New tests are welcome, but they go elsewhere (next to the code), not in this directory.
- A port may translate Go-only mechanics (types, helpers, `t.TempDir()`, goroutines) into
  their Rust equivalents, but never the checked values. Where Galène has a function the Rust
  code lacked, the function was added to the Rust code.

**How they run**

Each file is compiled inside the Rust module that implements the Go package, so it sees
that module's private items as a Go in-package test does. For example, in
`crates/rtputil/src/codecs.rs`:

```rust
#[cfg(test)]
#[path = "../../../tests/galene/codecs/codecs_test.rs"]
mod galene_codecs_test;
```

`cargo test --workspace` runs them all.

| Go file | Tests | Rust module that includes it |
|---|---|---|
| codecs/codecs_test.go | 9 | `galene-rtputil` `codecs` |
| estimator/estimator_test.go | 3 | `galene-rtputil` `estimator` |
| jitter/jitter_test.go | 1 | `galene-rtputil` `jitter` |
| packetcache/packetcache_test.go | 15 | `galene-rtputil` `packetcache` |
| packetmap/packetmap_test.go | 6 | `galene-rtputil` `packetmap` |
| rtptime/rtptime_test.go | 4 | `galene-rtputil` `rtptime` |
| group/client_test.go | 4 | `galene-config` |
| group/description_test.go | 7 | `galene-config` |
| token/jwt_test.go | 5 | `galene-config` |
| token/stateful_test.go | 3 | `galene-config` |
| token/token_test.go | 1 | `galene-config` |
| ice/ice_test.go | 4 | `galene-ice` |
| diskwriter/diskwriter_test.go | 6 | `galene-diskwriter` |
| galenectl/galenectl_test.go | 4 | `galenectl` |
| group/group_test.go | 9 | server `group` |
| rtpconn/rtpconn_test.go | 2 | server `media` |
| rtpconn/webclient_test.go | 1 | server `config` (where `parse_token` lives) |
| sdpfrag/sdpfrag_test.go | 4 | server |
| unbounded/unbounded_test.go | 1 | server |
| webserver/api_test.go | 2 | server `api` |
| webserver/precondition_test.go | 2 | server `precondition` |
| webserver/util_test.go | 1 | server |
| webserver/webserver_test.go | 6 | server `web` / `whip` |

Go benchmarks (`func Benchmark…`) are not tests and are not ported.
