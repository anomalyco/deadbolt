//! Hiding values in a stream: the patterns to hide, and what of a read must
//! wait for the next one because it may be the start of a longer pattern (a
//! value split across reads).

use zeroize::Zeroizing;

/// Patterns to hide in a stream, longest first, and what of the last read is
/// held back because a longer pattern may go on.
#[derive(Clone, Default)]
pub struct StreamingMatcher {
    /// Longest first, so the longest match wins.
    patterns: Vec<Zeroizing<Vec<u8>>>,
    held: Zeroizing<Vec<u8>>,
}

impl StreamingMatcher {
    /// A matcher for `patterns`, whatever order they come in.
    pub fn new(mut patterns: Vec<Zeroizing<Vec<u8>>>) -> Self {
        patterns.sort_by_key(|p| std::cmp::Reverse(p.len()));
        Self {
            patterns,
            held: Zeroizing::new(Vec::new()),
        }
    }

    /// What of `chunk` (after what was held) can go out now: each whole match
    /// is passed to `replace` instead.
    pub fn push(&mut self, chunk: &[u8], replace: impl Fn(&mut Vec<u8>, &[u8])) -> Vec<u8> {
        self.held.extend_from_slice(chunk);
        self.scan(false, replace)
    }

    /// The rest, at the end of the stream (or after a quiet spell).
    pub fn finish(&mut self, replace: impl Fn(&mut Vec<u8>, &[u8])) -> Vec<u8> {
        self.scan(true, replace)
    }

    /// Whether output is held back, waiting for the next read.
    pub fn holding(&self) -> bool {
        !self.held.is_empty()
    }

    /// Forgets what was held, as for a fresh stream.
    pub fn clear_held(&mut self) {
        self.held = Zeroizing::new(Vec::new());
    }

    fn scan(&mut self, end: bool, replace: impl Fn(&mut Vec<u8>, &[u8])) -> Vec<u8> {
        let buf = std::mem::replace(&mut self.held, Zeroizing::new(Vec::new()));
        let mut out = Vec::with_capacity(buf.len());
        let mut i = 0;
        while i < buf.len() {
            let rest = &buf[i..];
            // A value that may go on in the next read: wait for it, so a
            // shorter value inside it can't leave the rest showing.
            if !end
                && self
                    .patterns
                    .iter()
                    .any(|p| p.len() > rest.len() && p.starts_with(rest))
            {
                self.held.extend_from_slice(rest);
                break;
            }
            match self.patterns.iter().find(|p| rest.starts_with(p)) {
                Some(pattern) => {
                    replace(&mut out, pattern);
                    i += pattern.len();
                }
                None => {
                    out.push(buf[i]);
                    i += 1;
                }
            }
        }
        out
    }
}
