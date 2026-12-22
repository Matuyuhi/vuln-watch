/// Largest response body a request accepts, counted after decompression.
///
/// Parsing needs many times the memory of the body: a feed of tiny items about 20 times,
/// and the systemd unit runs with `MemoryMax=256M`. A run that exceeds it is killed before
/// it can send what is queued or report the source, so a body over the limit is an ordinary
/// source error instead.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BodyLimit(u64);

impl BodyLimit {
    /// RSS / Atom feeds, served by any host the owner adds. The oss-security feed is 15 KB.
    pub const FEED: Self = Self::mib(4);
    /// One JSON document or page of an API. The largest is the KEV catalog, about 2 MB.
    pub const DOCUMENT: Self = Self::mib(8);
    /// cvelistV5 `delta.json` / `deltaLog.json`. The log is about 28 MB, but it is parsed
    /// without keeping the entries that are not needed.
    pub const CVE_DELTAS: Self = Self::mib(64);

    const fn mib(n: u64) -> Self {
        const BYTES_PER_MIB: u64 = 1024 * 1024;
        Self(n * BYTES_PER_MIB)
    }

    pub const fn bytes(self) -> u64 {
        self.0
    }
}
