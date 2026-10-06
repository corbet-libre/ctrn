//! Fixture-only tracing subscriber for Arti init failure categories.
//! Captures `ctrn::arti_init` WARN events (static phase + kind only) on
//! stderr; every other target stays off. No ANSI codes or timestamps, so the
//! existing stderr contract capture keeps working unchanged.
pub fn init() {
    let _ = tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .with_ansi(false)
        .without_time()
        .with_env_filter("off,ctrn::arti_init=warn")
        .try_init();
}
