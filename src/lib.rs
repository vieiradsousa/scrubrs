//! Core of the `scrubrs` Python package.

pub mod checks;
mod context;
pub mod engine;
mod fold;
#[cfg_attr(not(feature = "python"), allow(dead_code))]
mod lock;
#[cfg(feature = "python")]
mod python;
pub mod replace;

/// Run `f`, turning a panic into `None`. What it panicked about is dropped: a
/// panic message can quote the text being scrubbed.
pub fn contain<T>(f: impl FnOnce() -> T) -> Option<T> {
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(f)).ok()
}

#[cfg(test)]
mod tests {
    #[test]
    fn panics_are_contained() {
        assert_eq!(super::contain(|| 1), Some(1));
        assert_eq!(super::contain(|| -> i32 { panic!("simulated") }), None);
    }
}
