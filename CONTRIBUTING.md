# Contributing

## Checks

`make fmt-check`, `make clippy`, `make doc` and `make test` must pass; the release workflow runs
them. `make doc` fails on any rustdoc warning, and `make test` runs the doc tests too.
Also check the builds without default features: `cargo clippy -p galene --no-default-features
--features <feature> --all-targets -- -D warnings`, for none and for each feature alone.

## Galène's tests

`tests/galene` holds Galène's Go tests, ported one for one. They are the specification: never
change what they do (inputs, expected values, assertions), and never delete or weaken one.
`cargo fmt` is the only change they get. They are mounted into `src` modules with
`#[cfg(test)] #[path = "..."] mod`, so every item they call keeps its name and shape. To give
such an item a better form, add the new API and keep the old one as a thin wrapper marked
`#[deprecated]`. Silence a lint in a ported test with an `#[expect(..., reason = "...")]` on its
`#[path]` mod, never in the test file.

## Documentation

Documentation follows the guide's "When and how to write documentation", and these rules are
lint-enforced (`[workspace.lints]` in `Cargo.toml`, all denied):

- Every public item has a doc comment, struct fields and enum variants included (`missing_docs`;
  galenectl, a binary, exports none).
- A public function that returns a `Result` has an `# Errors` section saying when it fails, one
  that can panic a `# Panics` section, and only unsafe ones a `# Safety` section.
- The first paragraph is a short summary, and every paragraph ends in punctuation.
- Markdown is well-formed: identifiers in backticks, links that resolve to public items, valid
  HTML, code blocks rustdoc understands, URLs as links. Every crate has a `//!` overview.
- Doc tests have no needless `fn main` and no `#[test]`.

These are checked in review:

- A doc says what the item is for and what the code doesn't show: units, ranges, who holds a
  lock, what may block, what is thread-safe, what a field means in the protocol (RTP, RTCP, SDP,
  ICE, TURN, Galène's). It doesn't restate the name or explain the language; where an item
  mirrors Galène's Go code, it may name the Go function.
- Each crate's overview has an example, and so do its main entry points. Examples are doc tests
  that run: `no_run` only where running needs the network or files outside a temporary directory,
  never `ignore`. They use `?`, not `unwrap`, with a hidden `# Ok::<(), E>(())`.
- Examples use only documentation addresses (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24,
  2001:db8::/32) or loopback, and no real names.
- `///` documents the item after it, before its attributes; `//!` the crate or module, at the top
  of its file; `//` is for notes to whoever changes the code, beside a doc comment if need be.
- Lifetimes are documented only when they carry a contract the signature doesn't show, under
  `# Lifetimes`.

## Style

Style: [Google's Rust style guide](https://google.github.io/styleguide/rustguide.html), enforced
by the lints in `Cargo.toml` (`[workspace.lints]`, settings in `clippy.toml`); every lint is
denied. An `#[expect]` names its reason; one on a public item is for an item Galène's tests or
another crate's struct literals pin. These rules are checked in review:

- Modules
  - A source file and a leaf module are named after their primary item.
  - `lib.rs` and `mod.rs` hold modules and re-exports only; APIs live in leaf modules.
- Imports
  - A `use` imports from one module. `use a::{b, c::D}` is two statements:
    `use a::b; use a::c::D;`.
  - A trait used once is imported in the function that uses it.
  - Types are imported and used unqualified. Functions are called through their module:
    `fs::read(..)`, not `read(..)`. The exception is a `#[cfg(test)] use` of a function that a
    ported test calls bare.
- Ownership
  - Borrows over copies, and plain references over `Rc` and `Arc` where a lifetime does.
- Functions
  - Parameters borrow (`&str`, `&[T]`, `&Path`) what the function only reads. Library code that
    only iterates its input takes `impl IntoIterator`, unless callers always have a slice.
  - Library code returns an iterator rather than a `Vec`, unless callers need an owned or
    indexed collection, or the function exists to build one.
  - `impl Into<T>` parameters only where call-site ergonomics are paramount.
  - No `bool` parameter: an enum, or two functions (`max-fn-params-bools = 0`). The exception
    is a bool whose meaning is a value, as the RTP marker bit is; it gets an `#[expect]`.
- Errors
  - `Option` for a failure whose cause is obvious.
  - `Result` for a failure the caller may recover from. In a library, its error type lets the
    caller tell the causes apart: an enum implementing `Error`, not a `&'static str`.
  - A panic only for a bug, a broken invariant, with `expect` saying which.
- Types
  - Named fields, not tuples or tuple structs, for anything with more than one meaning; a
    newtype has one field.
  - A newtype when the type has rules of its own, an alias only to shorten a name.
- Traits
  - Standard traits (`From`, `TryFrom`, `Display`, `FromStr`, `Default`, `IntoIterator`)
    instead of look-alike methods, derived when possible.
  - An important `From` comes with a named constructor.
  - An options struct implements `Default`.
  - A trait only for more than one implementation or for dynamic dispatch; generics over
    `dyn Trait` unless code size or heterogeneous collections call for `dyn`.
- Naming
  - No `get_` prefix on getters, and a setter is `set_x`.
  - Constructors are `new`, or `new_with_x` for more than one; one returning a `Result` is
    `try_new`. A value-to-value conversion is `from_x` with a `From` impl.
  - `as_`, `to_` and `into_` follow the cost conventions.
  - Generic parameters have short names that say what they stand for; `T` and `U` where any
    type will do.
  - Lifetimes are descriptive, and extension traits end in `Ext`.
  - No abbreviations someone outside the project wouldn't know; the protocols' own terms (SDP,
    ICE, RTP, SSRC, NTP, `mid`) are fine.
- API
  - Public enums and structs with public fields are `#[non_exhaustive]`. The exceptions are
    two-state enums and structs that callers build with literals or `..Default::default()`;
    these get an `#[expect]` with that reason.
  - A `match` on another crate's `#[non_exhaustive]` enum lists the variants it means and adds
    `| _` to one arm (`Kind::Audio | _ => ...`), rather than hiding them behind a bare `_`.
  - `#[must_use]` on functions whose result is the point of calling them.
  - Related methods come together (`len` with `is_empty`, `iter` with `IntoIterator`).
  - No code runs before `main`.
- Implementation
  - Match on the value rather than checking and then unwrapping.
  - A plain `for` loop when the body has effects or the chain needs more than one short
    closure.
  - Type annotations where the type isn't obvious from the line.
  - Macros only where a function can't do the job.
