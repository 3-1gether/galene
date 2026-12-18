//! Galène alone: the server with no app on top. Its web client comes from `-static`.
fn main() {
    galene::main(galene::App::default());
}
