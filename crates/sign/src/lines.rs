//! What a record and a key file share: a first line that names the format version, and lines
//! of `name value`.

use crate::LineProblem;

pub(crate) enum FirstLine {
    /// A version other than 1; the digits as found.
    Unknown(String),
    /// Not `<magic><digits>`.
    Malformed(LineProblem),
}

/// Checks the first line only (up to the first LF, or all the bytes when there is none), before
/// anything else, the size included. `magic` is the line up to the version's digits.
pub(crate) fn check_version(bytes: &[u8], magic: &[u8]) -> Result<(), FirstLine> {
    let end = bytes.iter().position(|&b| b == b'\n').unwrap_or(bytes.len());
    let first = bytes.get(..end).unwrap_or_default();
    // A carriage return is its own refusal, found after the size; it is not a bad version.
    let first = first.strip_suffix(b"\r").unwrap_or(first);
    let Some(digits) = first.strip_prefix(magic) else {
        return Err(FirstLine::Malformed(LineProblem::WrongName));
    };
    if digits.is_empty() || digits.len() > 20 || !digits.iter().all(u8::is_ascii_digit) {
        return Err(FirstLine::Malformed(LineProblem::BadSeparator));
    }
    if digits != b"1" {
        return Err(FirstLine::Unknown(String::from_utf8_lossy(digits).into_owned()));
    }
    Ok(())
}

/// Exactly `N` lines, each ended by LF; a line number is 1-based.
pub(crate) fn split_lines<const N: usize>(text: &str) -> Result<[&str; N], (usize, LineProblem)> {
    let mut out = [""; N];
    let mut rest = text;
    for (i, slot) in out.iter_mut().enumerate() {
        match rest.split_once('\n') {
            Some((line, after)) => {
                *slot = line;
                rest = after;
            }
            None => return Err((i + 1, LineProblem::Missing)),
        }
    }
    if rest.is_empty() { Ok(out) } else { Err((N + 1, LineProblem::Extra)) }
}

/// `name`, one space, then the value.
pub(crate) fn value_of<'a>(line: &'a str, name: &str) -> Result<&'a str, LineProblem> {
    let rest = line.strip_prefix(name).ok_or(LineProblem::WrongName)?;
    if rest.is_empty() {
        return Err(LineProblem::BadSeparator);
    }
    rest.strip_prefix(' ').ok_or(LineProblem::WrongName)
}

/// A value of a line whose value has no space at all.
pub(crate) fn no_space(value: &str) -> Result<&str, LineProblem> {
    if value.contains(' ') { Err(LineProblem::BadSeparator) } else { Ok(value) }
}
