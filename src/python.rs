//! Python bindings. The public classes live in `python/scrubrs`.

use crate::contain;
use crate::engine::{self, CustomRule, Engine, Options};
use crate::lock::{self, Guard, Lock};
use crate::replace::{Mode, Scrubber, Stream, Vault};
use pyo3::exceptions::{PyRuntimeError, PyValueError};
use pyo3::prelude::*;
use pyo3::types::PyString;
use std::borrow::Cow;
use std::sync::Arc;

/// Inputs of at least this many bytes are processed without the GIL.
const RELEASE_GIL_AT: usize = 2048;

/// The text of a Python string. Lone surrogates, which UTF-8 cannot express,
/// become U+FFFD: one code point for one, so indices stay right.
fn text<'a>(s: &'a Bound<'_, PyString>) -> PyResult<Cow<'a, str>> {
    if let Ok(t) = s.to_str() {
        return Ok(Cow::Borrowed(t));
    }
    let utf32: Vec<u8> = s.call_method1("encode", ("utf-32-le", "surrogatepass"))?.extract()?;
    let chars = utf32
        .as_chunks::<4>()
        .0
        .iter()
        .map(|b| char::from_u32(u32::from_le_bytes(*b)).unwrap_or(char::REPLACEMENT_CHARACTER));
    Ok(Cow::Owned(chars.collect()))
}

/// Run without the GIL if the input is large. A bug that makes the core panic
/// becomes a RuntimeError, which callers can catch, unlike PyO3's own
/// PanicException.
///
/// Everything that takes a lock goes through here: during a fork it has to
/// wait, and with the GIL held the forking thread could not finish.
fn run<T: Send>(py: Python<'_>, size: usize, f: impl FnOnce() -> T + Send) -> PyResult<T> {
    let result = if size >= RELEASE_GIL_AT || lock::forking() {
        py.detach(|| contain(f))
    } else {
        contain(f)
    };
    result.ok_or_else(|| PyRuntimeError::new_err("internal error in scrubrs"))
}

#[pyclass(name = "Vault", module = "scrubrs", frozen)]
struct PyVault(Arc<Vault>);

#[pymethods]
impl PyVault {
    #[new]
    fn new() -> Self {
        PyVault(Arc::default())
    }

    fn restore(&self, py: Python<'_>, text: &Bound<'_, PyString>) -> PyResult<String> {
        let t = self::text(text)?;
        run(py, t.len(), || self.0.restore(&t))
    }

    fn clear(&self, py: Python<'_>) -> PyResult<()> {
        run(py, 0, || self.0.clear())
    }

    fn __len__(&self, py: Python<'_>) -> PyResult<usize> {
        run(py, 0, || self.0.len())
    }

    // An empty vault is still a vault.
    fn __bool__(&self) -> bool {
        true
    }

    fn __repr__(&self, py: Python<'_>) -> PyResult<String> {
        Ok(format!("<Vault with {} tokens>", self.__len__(py)?))
    }
}

#[pyclass(frozen)]
struct ScrubberCore(Arc<Scrubber>);

#[pymethods]
impl ScrubberCore {
    #[new]
    #[pyo3(signature = (kinds, custom, rfc_check_digit, ssn_context, *, mask=None, key=None, vault=None))]
    fn new(
        kinds: Vec<String>,
        custom: Vec<(String, String, usize)>,
        rfc_check_digit: bool,
        ssn_context: bool,
        mask: Option<(usize, char)>,
        key: Option<&[u8]>,
        vault: Option<&Bound<'_, PyVault>>,
    ) -> PyResult<Self> {
        let mode = match (mask, key, vault) {
            (Some((keep_last, with)), _, _) => Mode::Mask { keep_last, with },
            (_, Some(key), _) => Mode::pseudonym(key),
            (_, _, Some(vault)) => Mode::Tokens(vault.get().0.clone()),
            _ => Mode::Label,
        };
        let options = Options {
            kinds,
            custom: custom
                .into_iter()
                .map(|(kind, pattern, max_len)| CustomRule { kind, pattern, max_len })
                .collect(),
            rfc_check_digit,
            ssn_context,
            literals: matches!(mode, Mode::Tokens(_)),
        };
        let engine = Engine::new(&options).map_err(PyValueError::new_err)?;
        Ok(ScrubberCore(Arc::new(Scrubber { engine, mode })))
    }

    fn scrub(&self, py: Python<'_>, text: &Bound<'_, PyString>) -> PyResult<String> {
        let t = self::text(text)?;
        run(py, t.len(), || self.0.scrub(&t))
    }

    fn scrub_named(
        &self,
        py: Python<'_>,
        name: &Bound<'_, PyString>,
        text: &Bound<'_, PyString>,
    ) -> PyResult<String> {
        let (n, t) = (self::text(name)?, self::text(text)?);
        run(py, t.len(), || self.0.scrub_named(&n, &t))
    }

    fn find(
        &self,
        py: Python<'_>,
        text: &Bound<'_, PyString>,
    ) -> PyResult<Vec<(&str, usize, usize)>> {
        let t = self::text(text)?;
        run(py, t.len(), || self.0.find(&t))
    }

    #[getter]
    fn max_match_bytes(&self) -> usize {
        self.0.engine.max_match()
    }

    fn stream(&self) -> StreamCore {
        StreamCore(Lock::new(Stream::new(self.0.clone())))
    }
}

#[pyclass(frozen)]
struct StreamCore(Lock<Stream>);

impl StreamCore {
    fn lock(&self) -> Guard<'_, Stream> {
        self.0.lock()
    }
}

#[pymethods]
impl StreamCore {
    fn feed(&self, py: Python<'_>, chunk: &Bound<'_, PyString>, fin: bool) -> PyResult<String> {
        let t = text(chunk)?;
        // Always without the GIL: waiting for the lock while holding it could
        // deadlock with a thread that has the lock and wants the GIL.
        run(py, usize::MAX, || self.lock().feed(&t, fin))?
            .ok_or_else(|| PyValueError::new_err("this stream is already finished"))
    }

    #[getter]
    fn pending_bytes(&self, py: Python<'_>) -> PyResult<usize> {
        run(py, usize::MAX, || self.lock().pending())
    }
}

/// The longest match, in UTF-8 bytes, of a built-in detector.
#[pyfunction]
fn max_len(kind: &str) -> Option<usize> {
    engine::max_len(kind)
}

#[pyfunction]
fn before_fork() {
    lock::before_fork();
}

#[pyfunction]
fn after_fork(child: bool) {
    lock::after_fork(child);
}

#[pymodule]
fn _core(m: &Bound<'_, PyModule>) -> PyResult<()> {
    // Panics are caught in `run`. The default hook would first print the panic
    // message to stderr, and that can quote the text being scrubbed.
    std::panic::set_hook(Box::new(|_| {}));
    m.add_class::<PyVault>()?;
    m.add_class::<ScrubberCore>()?;
    m.add_class::<StreamCore>()?;
    m.add_function(wrap_pyfunction!(max_len, m)?)?;
    m.add_function(wrap_pyfunction!(before_fork, m)?)?;
    m.add_function(wrap_pyfunction!(after_fork, m)?)?;
    m.add("KINDS", engine::KINDS[..engine::KINDS.len() - 1].to_vec())
}
