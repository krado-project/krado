//! Length-delimited frames over a byte stream (normally a
//! [`crate::transport::PeerStream`]).
//!
//! Wire format of one frame:
//!
//! ```text
//! len: u32 little-endian | payload: len bytes
//! ```
//!
//! Rules enforced on reading (all input is untrusted):
//!
//! - `len` is checked against the hard maximum [`MAX_FRAME_LEN`] (or the
//!   smaller configured maximum) **before** anything is allocated, and
//!   additionally against a per-message limit supplied by a
//!   [`FrameSizePolicy`] (the hook for per-message-type maxima).
//! - The payload is received into chunks of at most [`READ_CHUNK`] bytes,
//!   each allocated only when the previous one is full, so a peer that
//!   declares a large frame and then stalls or disconnects makes us allocate
//!   at most one chunk beyond what it really sent. Chunks are never
//!   reallocated; a complete frame is joined once (linear, not quadratic,
//!   copying).
//! - Waiting for the next frame is bounded by an idle timeout; once a frame
//!   has started, the rest of it must arrive within a frame timeout (no
//!   slow-loris trickling), or, with [`FramingConfig::min_rate`], at a minimum
//!   average rate after that time as a grace (a large frame over a slow link
//!   gets the time it needs, a stalled one does not). Writes are bounded by a
//!   write timeout.
//! - With a [`FrameBudget`] ([`FrameReader::read_frame_budgeted`]), a large
//!   payload is held against shared memory pools while it is received, and a
//!   [`FrameSizePolicy`] may have a frame discarded unread
//!   ([`FrameAction::Discard`]): its bytes are consumed and dropped, nothing is
//!   buffered.
//! - Every malformed input yields a [`FrameError`]; nothing panics.
//!
//! Reading and writing are **not cancel-safe**: dropping a pending
//! `read_frame`/`write_frame` future may leave the stream mid-frame. After
//! any error (including timeouts) the reader/writer is *poisoned* and every
//! later call fails with [`FrameError::Poisoned`]; the connection must be
//! dropped.

use std::fmt;
use std::io;
use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadHalf, WriteHalf};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tokio::time::Instant;

/// Hard upper bound on a frame payload: 32 MiB. No configuration can raise
/// it. It must hold the largest message of spec 06 "Message encoding" whose
/// structural bound is below it (a transaction with a maximal witness is
/// ~16 MiB, an epoch proof ≤ 2 004 083 B); block-sized messages are bounded
/// by it alone, every other type far more tightly by
/// [`crate::message::MessageSizePolicy`].
pub const MAX_FRAME_LEN: u32 = 32 * 1024 * 1024;

/// Size of the length prefix.
pub const LEN_PREFIX_SIZE: usize = 4;

/// Allocation step while reading a payload.
pub const READ_CHUNK: usize = 64 * 1024;

/// Maximum number of leading payload bytes a [`FrameSizePolicy`] may inspect
/// to classify a frame (for example a message-type tag).
pub const MAX_CLASSIFY_LEN: usize = 16;

/// Framing errors.
#[derive(Debug, thiserror::Error)]
pub enum FrameError {
    /// Underlying I/O error.
    #[error("i/o error: {0}")]
    Io(#[from] io::Error),
    /// The peer closed the stream cleanly between frames.
    #[error("connection closed")]
    Closed,
    /// The stream ended in the middle of a frame.
    #[error("truncated frame: {received} of {expected} bytes")]
    Truncated {
        /// Bytes expected (prefix or declared payload length).
        expected: usize,
        /// Bytes actually received.
        received: usize,
    },
    /// The declared payload length exceeds the applicable maximum.
    #[error("frame of {len} bytes exceeds the maximum of {max} bytes")]
    TooLarge {
        /// Declared (or attempted) length.
        len: u64,
        /// Applicable maximum.
        max: u32,
    },
    /// No frame started within the idle timeout.
    #[error("idle timeout")]
    IdleTimeout,
    /// A started frame was not completed within the frame timeout.
    #[error("frame read timeout")]
    FrameTimeout,
    /// A frame could not be written within the write timeout.
    #[error("write timeout")]
    WriteTimeout,
    /// An earlier error left the stream in an unknown state.
    #[error("stream poisoned by an earlier error")]
    Poisoned,
}

/// Framing parameters.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FramingConfig {
    /// Maximum payload length; clamped to [`MAX_FRAME_LEN`].
    pub max_frame_len: u32,
    /// Maximum wait for the first bytes of the next frame.
    pub idle_timeout: Duration,
    /// Maximum time to receive the rest of a frame once it started; with
    /// [`FramingConfig::min_rate`], the grace before the rate applies.
    pub frame_timeout: Duration,
    /// Maximum time to write and flush one frame.
    pub write_timeout: Duration,
    /// Minimum average receiving rate of a frame in bytes per second, `0` for
    /// none: the first `n` payload bytes must have arrived within
    /// `frame_timeout + n / min_rate` of the frame's start (time spent waiting
    /// for a [`FrameBudget`] not counted). A large frame over a slow link gets
    /// the time it needs; a stalled one fails after the grace.
    pub min_rate: u32,
}

impl Default for FramingConfig {
    fn default() -> Self {
        Self {
            max_frame_len: MAX_FRAME_LEN,
            idle_timeout: Duration::from_secs(300),
            frame_timeout: Duration::from_secs(120),
            write_timeout: Duration::from_secs(120),
            min_rate: 0,
        }
    }
}

impl FramingConfig {
    /// The effective maximum payload length.
    pub fn effective_max(&self) -> u32 {
        self.max_frame_len.min(MAX_FRAME_LEN)
    }
}

/// Per-message size limits: the hook through which the message codec
/// bounds each message type more tightly than [`MAX_FRAME_LEN`].
///
/// The reader first reads the length prefix and checks it against the
/// configured maximum, then reads the first `min(len, classify_len())`
/// payload bytes and asks [`FrameSizePolicy::max_len`] for the limit of a
/// frame starting with them. Only then is the rest of the payload read.
pub trait FrameSizePolicy {
    /// How many leading payload bytes are needed to classify a frame
    /// (clamped to [`MAX_CLASSIFY_LEN`]). Default: none.
    fn classify_len(&self) -> usize {
        0
    }

    /// Maximum payload length for a frame starting with `head`
    /// (`head.len() == min(len, classify_len())`). The configured maximum
    /// still applies on top of this.
    fn max_len(&self, head: &[u8]) -> u32;

    /// Whether a frame of `len` bytes starting with `head`, within the limits,
    /// is received or discarded unread. Only
    /// [`FrameReader::read_frame_budgeted`] asks; default: received.
    fn action(&self, _head: &[u8], _len: u32) -> FrameAction {
        FrameAction::Keep
    }
}

/// What a reader does with a frame once its length and classification bytes are
/// known and within the limits ([`FrameSizePolicy::action`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FrameAction {
    /// Receive the payload.
    Keep,
    /// Consume the payload and drop it as it arrives, buffering nothing (a frame
    /// the receiver does not want now, such as a large reply it did not ask for).
    Discard,
}

/// A memory budget for the payloads of received frames: pools of permits of
/// 1 KiB each, shared by many readers. A payload above
/// [`FrameBudget::threshold`] takes `factor × ⌈len / 1 KiB⌉` permits of every
/// pool (in order, all at once, so that readers cannot deadlock over partly
/// held budgets) once its first chunk has arrived, and holds them until the
/// [`FramePermit`] returned with it is dropped. Smaller payloads are bounded
/// by the number of connections.
#[derive(Clone, Debug)]
pub struct FrameBudget {
    /// Payloads up to this many bytes are not budgeted.
    pub threshold: u32,
    /// Permits per KiB of payload (2: room for the copy made while decoding).
    pub factor: u32,
    /// The pools and their capacities in permits (a request is capped at a
    /// pool's capacity).
    pub pools: Vec<(Arc<Semaphore>, u32)>,
}

/// Budget permits held for a received payload ([`FrameBudget`]); released when
/// dropped.
#[derive(Debug, Default)]
pub struct FramePermit {
    permits: Vec<OwnedSemaphorePermit>,
}

impl FramePermit {
    /// Permits held (in KiB), summed over the pools.
    pub fn held(&self) -> usize {
        self.permits
            .iter()
            .map(OwnedSemaphorePermit::num_permits)
            .sum()
    }
}

/// A frame received with [`FrameReader::read_frame_budgeted`].
#[derive(Debug)]
pub enum Received {
    /// The payload, with the budget it holds (if it was budgeted).
    Payload {
        /// The payload.
        payload: Vec<u8>,
        /// Budget permits, if the payload was above the threshold.
        permit: Option<FramePermit>,
    },
    /// A frame consumed and dropped ([`FrameAction::Discard`]).
    Discarded {
        /// Its classification bytes.
        head: Vec<u8>,
        /// Its declared length.
        len: u32,
    },
}

/// The same limit for every frame.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UniformLimit(pub u32);

impl FrameSizePolicy for UniformLimit {
    fn max_len(&self, _head: &[u8]) -> u32 {
        self.0
    }
}

fn usize_len(len: u32) -> usize {
    // u32 -> usize is lossless on every supported (>= 32-bit) target.
    usize::try_from(len).unwrap_or(usize::MAX)
}

/// Reads exactly `buf.len()` bytes before `deadline`. Returns the number of
/// bytes read; fewer than `buf.len()` means end of stream.
async fn read_full<R: AsyncRead + Unpin>(
    io: &mut R,
    buf: &mut [u8],
    deadline: Instant,
    on_timeout: fn() -> FrameError,
) -> Result<usize, FrameError> {
    let mut filled = 0;
    while filled < buf.len() {
        let read = tokio::time::timeout_at(deadline, io.read(&mut buf[filled..]))
            .await
            .map_err(|_| on_timeout())??;
        if read == 0 {
            break;
        }
        filled += read;
    }
    Ok(filled)
}

async fn read_frame_from<R: AsyncRead + Unpin, P: FrameSizePolicy + ?Sized>(
    io: &mut R,
    config: &FramingConfig,
    policy: &P,
) -> Result<Vec<u8>, FrameError> {
    match read_frame_inner(io, config, policy, None, false).await? {
        Received::Payload { payload, .. } => Ok(payload),
        // Not reached: actions are not asked for here.
        Received::Discarded { .. } => Ok(Vec::new()),
    }
}

/// The deadline of a frame's bytes: the first `covered` payload bytes must
/// have arrived by then ([`FramingConfig::min_rate`]).
#[derive(Clone, Copy, Debug)]
struct FrameClock {
    start: Instant,
    grace: Duration,
    min_rate: u32,
}

impl FrameClock {
    fn deadline(&self, covered: usize) -> Instant {
        if self.min_rate == 0 {
            return self.start + self.grace;
        }
        let ms = u64::try_from(covered)
            .unwrap_or(u64::MAX)
            .saturating_mul(1000)
            / u64::from(self.min_rate);
        self.start + self.grace + Duration::from_millis(ms)
    }
}

/// Takes the budget of a payload of `len` bytes from every pool, in order.
async fn acquire_budget(budget: &FrameBudget, len: usize) -> Result<FramePermit, FrameError> {
    let kib = u32::try_from(len.div_ceil(1024)).unwrap_or(u32::MAX);
    let want = kib.saturating_mul(budget.factor.max(1));
    let mut permits = Vec::with_capacity(budget.pools.len());
    for (pool, capacity) in &budget.pools {
        let p = Arc::clone(pool)
            .acquire_many_owned(want.min(*capacity).max(1))
            .await
            .map_err(|_| FrameError::Io(io::Error::other("frame budget closed")))?;
        permits.push(p);
    }
    Ok(FramePermit { permits })
}

async fn read_frame_inner<R: AsyncRead + Unpin, P: FrameSizePolicy + ?Sized>(
    io: &mut R,
    config: &FramingConfig,
    policy: &P,
    budget: Option<&FrameBudget>,
    actions: bool,
) -> Result<Received, FrameError> {
    let hard_max = config.effective_max();

    // Length prefix: the first byte may take up to the idle timeout; the
    // remaining bytes count against the frame timeout.
    let mut prefix = [0u8; LEN_PREFIX_SIZE];
    let idle_deadline = Instant::now() + config.idle_timeout;
    let first = read_full(io, &mut prefix[..1], idle_deadline, || {
        FrameError::IdleTimeout
    })
    .await?;
    if first == 0 {
        return Err(FrameError::Closed);
    }
    let mut clock = FrameClock {
        start: Instant::now(),
        grace: config.frame_timeout,
        min_rate: config.min_rate,
    };
    let rest = read_full(io, &mut prefix[1..], clock.deadline(0), || {
        FrameError::FrameTimeout
    })
    .await?;
    if rest < LEN_PREFIX_SIZE - 1 {
        return Err(FrameError::Truncated {
            expected: LEN_PREFIX_SIZE,
            received: 1 + rest,
        });
    }
    let declared = u32::from_le_bytes(prefix);
    if declared > hard_max {
        return Err(FrameError::TooLarge {
            len: u64::from(declared),
            max: hard_max,
        });
    }
    let len = usize_len(declared);

    // Classification bytes for the per-message limit.
    let mut head = [0u8; MAX_CLASSIFY_LEN];
    let head_len = policy.classify_len().min(MAX_CLASSIFY_LEN).min(len);
    let got = read_full(io, &mut head[..head_len], clock.deadline(head_len), || {
        FrameError::FrameTimeout
    })
    .await?;
    if got < head_len {
        return Err(FrameError::Truncated {
            expected: len,
            received: got,
        });
    }
    let limit = policy.max_len(&head[..head_len]).min(hard_max);
    if declared > limit {
        return Err(FrameError::TooLarge {
            len: u64::from(declared),
            max: limit,
        });
    }

    if actions && policy.action(&head[..head_len], declared) == FrameAction::Discard {
        // Consume the payload in pieces, keeping nothing.
        let mut sink = vec![0u8; READ_CHUNK.min(len.saturating_sub(head_len)).max(1)];
        let mut covered = head_len;
        while covered < len {
            let want = (len - covered).min(sink.len());
            let got = read_full(
                io,
                &mut sink[..want],
                clock.deadline(covered + want),
                || FrameError::FrameTimeout,
            )
            .await?;
            if got < want {
                return Err(FrameError::Truncated {
                    expected: len,
                    received: covered + got,
                });
            }
            covered += want;
        }
        return Ok(Received::Discarded {
            head: head[..head_len].to_vec(),
            len: declared,
        });
    }

    // Payload, allocated chunk by chunk as it arrives; a budgeted payload takes
    // its budget once its first chunk is in (a peer pays with data before it
    // holds any budget).
    let budgeted = budget.filter(|b| declared > b.threshold);
    let mut permit = None;
    let mut payload = PayloadBuffer::new(len, &head[..head_len]);
    // Payload bytes received so far (the head is already in).
    let mut filled = head_len;
    while let Some(chunk) = payload.next_chunk() {
        let want = chunk.len();
        let got = read_full(io, chunk, clock.deadline(filled + want), || {
            FrameError::FrameTimeout
        })
        .await?;
        if got < want {
            return Err(FrameError::Truncated {
                expected: len,
                received: filled + got,
            });
        }
        filled += want;
        if permit.is_none()
            && let Some(b) = budgeted
        {
            let waited = Instant::now();
            permit = Some(acquire_budget(b, len).await?);
            // Waiting for the budget is not the peer's slowness.
            clock.start += waited.elapsed();
        }
    }
    Ok(Received::Payload {
        payload: payload.into_vec(),
        permit,
    })
}

/// Receive buffer for one payload of a known declared length.
///
/// The payload is received into separate chunks of at most [`READ_CHUNK`]
/// bytes; a chunk is allocated only once the previous one is full, and no
/// chunk is ever reallocated. When the frame is complete the chunks are
/// joined into one buffer of exactly `len` bytes. Hence:
///
/// - while a frame is incomplete, at most one chunk is allocated beyond the
///   bytes actually received (a peer that declares 32 MiB and stalls costs us
///   what it sent plus one chunk);
/// - every byte is copied at most once after it was read (a single join),
///   instead of a reallocation per chunk with growing copies.
#[derive(Debug)]
struct PayloadBuffer {
    len: usize,
    chunks: Vec<Vec<u8>>,
    /// Total length of `chunks` (bytes received or being received).
    covered: usize,
    /// The head bytes not yet placed into a chunk.
    head: Vec<u8>,
}

impl PayloadBuffer {
    /// `head` (the classification bytes, `head.len() <= MAX_CLASSIFY_LEN`
    /// and `<= len`) is the start of the payload.
    fn new(len: usize, head: &[u8]) -> Self {
        Self {
            len,
            chunks: Vec::new(),
            covered: 0,
            head: head.to_vec(),
        }
    }

    /// Allocates the next chunk and returns the part of it still to be
    /// filled from the stream, or `None` once the whole payload is covered.
    /// The returned slice must be filled completely before the next call.
    fn next_chunk(&mut self) -> Option<&mut [u8]> {
        if self.covered >= self.len {
            return None;
        }
        let size = (self.len - self.covered).min(READ_CHUNK);
        let mut chunk = Vec::with_capacity(size);
        let prefix = std::mem::take(&mut self.head);
        chunk.extend_from_slice(&prefix);
        let start = chunk.len();
        chunk.resize(size, 0);
        self.covered += size;
        self.chunks.push(chunk);
        self.chunks.last_mut().map(|c| &mut c[start..])
    }

    /// Bytes covered by the chunks handed out so far (received, or to be
    /// received into the last chunk).
    #[cfg(test)]
    fn covered(&self) -> usize {
        self.covered
    }

    /// Total capacity currently allocated for the payload.
    #[cfg(test)]
    fn allocated(&self) -> usize {
        self.chunks.iter().map(Vec::capacity).sum::<usize>() + self.head.capacity()
    }

    /// Joins the chunks (only after every chunk was filled).
    fn into_vec(mut self) -> Vec<u8> {
        if self.chunks.is_empty() {
            return self.head;
        }
        if self.chunks.len() == 1 {
            return self.chunks.pop().unwrap_or_default();
        }
        let mut out = Vec::with_capacity(self.len);
        for chunk in self.chunks {
            out.extend_from_slice(&chunk);
        }
        out
    }
}

async fn write_frame_to<W: AsyncWrite + Unpin>(
    io: &mut W,
    config: &FramingConfig,
    payload: &[u8],
) -> Result<(), FrameError> {
    let max = config.effective_max();
    let len = u32::try_from(payload.len())
        .ok()
        .filter(|&l| l <= max)
        .ok_or(FrameError::TooLarge {
            len: u64::try_from(payload.len()).unwrap_or(u64::MAX),
            max,
        })?;
    tokio::time::timeout(config.write_timeout, async {
        if payload.len() <= READ_CHUNK {
            // One buffer, so that prefix and payload share TLS records.
            let mut buf = Vec::with_capacity(LEN_PREFIX_SIZE + payload.len());
            buf.extend_from_slice(&len.to_le_bytes());
            buf.extend_from_slice(payload);
            io.write_all(&buf).await?;
        } else {
            // A large payload is not copied (Q1 of the 2026-11-15 audit: the copy
            // doubled the memory of every 32 MiB frame); the prefix costs one
            // small record.
            io.write_all(&len.to_le_bytes()).await?;
            io.write_all(payload).await?;
        }
        io.flush().await
    })
    .await
    .map_err(|_| FrameError::WriteTimeout)??;
    Ok(())
}

/// Reads frames from `R`.
pub struct FrameReader<R> {
    io: R,
    config: FramingConfig,
    poisoned: bool,
}

impl<R> fmt::Debug for FrameReader<R> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FrameReader")
            .field("config", &self.config)
            .field("poisoned", &self.poisoned)
            .finish_non_exhaustive()
    }
}

impl<R: AsyncRead + Unpin> FrameReader<R> {
    /// Wraps a reader.
    pub fn new(io: R, config: FramingConfig) -> Self {
        Self {
            io,
            config,
            poisoned: false,
        }
    }

    /// Reads one frame bounded by the configured maximum.
    pub async fn read_frame(&mut self) -> Result<Vec<u8>, FrameError> {
        let max = self.config.effective_max();
        self.read_frame_with(&UniformLimit(max)).await
    }

    /// Reads one frame bounded by `max` (and the configured maximum).
    pub async fn read_frame_max(&mut self, max: u32) -> Result<Vec<u8>, FrameError> {
        self.read_frame_with(&UniformLimit(max)).await
    }

    /// Reads one frame bounded by `policy` (and the configured maximum).
    pub async fn read_frame_with<P: FrameSizePolicy + ?Sized>(
        &mut self,
        policy: &P,
    ) -> Result<Vec<u8>, FrameError> {
        if self.poisoned {
            return Err(FrameError::Poisoned);
        }
        let result = read_frame_from(&mut self.io, &self.config, policy).await;
        if result.is_err() {
            self.poisoned = true;
        }
        result
    }

    /// Reads one frame bounded by `policy` (and the configured maximum),
    /// honouring its [`FrameSizePolicy::action`] and holding a payload above
    /// the threshold of `budget` against it ([`FrameBudget`]).
    pub async fn read_frame_budgeted<P: FrameSizePolicy + ?Sized>(
        &mut self,
        policy: &P,
        budget: Option<&FrameBudget>,
    ) -> Result<Received, FrameError> {
        if self.poisoned {
            return Err(FrameError::Poisoned);
        }
        let result = read_frame_inner(&mut self.io, &self.config, policy, budget, true).await;
        if result.is_err() {
            self.poisoned = true;
        }
        result
    }

    /// The underlying reader.
    pub fn into_inner(self) -> R {
        self.io
    }
}

/// Writes frames to `W`.
pub struct FrameWriter<W> {
    io: W,
    config: FramingConfig,
    poisoned: bool,
}

impl<W> fmt::Debug for FrameWriter<W> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FrameWriter")
            .field("config", &self.config)
            .field("poisoned", &self.poisoned)
            .finish_non_exhaustive()
    }
}

impl<W: AsyncWrite + Unpin> FrameWriter<W> {
    /// Wraps a writer.
    pub fn new(io: W, config: FramingConfig) -> Self {
        Self {
            io,
            config,
            poisoned: false,
        }
    }

    /// Writes and flushes one frame. A payload above the configured maximum
    /// is refused without writing anything (and does not poison the writer).
    pub async fn write_frame(&mut self, payload: &[u8]) -> Result<(), FrameError> {
        if self.poisoned {
            return Err(FrameError::Poisoned);
        }
        let result = write_frame_to(&mut self.io, &self.config, payload).await;
        if matches!(result, Err(ref e) if !matches!(e, FrameError::TooLarge { .. })) {
            self.poisoned = true;
        }
        result
    }

    /// Shuts down the write side (for TLS: sends `close_notify`).
    pub async fn shutdown(&mut self) -> Result<(), FrameError> {
        self.io.shutdown().await?;
        Ok(())
    }

    /// The underlying writer.
    pub fn into_inner(self) -> W {
        self.io
    }
}

/// A framed bidirectional stream. Use [`Framed::split`] to read and write
/// concurrently from different tasks.
pub struct Framed<S> {
    reader: FrameReader<S>,
    write_poisoned: bool,
}

impl<S> fmt::Debug for Framed<S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Framed")
            .field("config", &self.reader.config)
            .field("read_poisoned", &self.reader.poisoned)
            .field("write_poisoned", &self.write_poisoned)
            .finish_non_exhaustive()
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> Framed<S> {
    /// Wraps a stream.
    pub fn new(io: S, config: FramingConfig) -> Self {
        Self {
            reader: FrameReader::new(io, config),
            write_poisoned: false,
        }
    }

    /// The framing parameters.
    pub fn config(&self) -> &FramingConfig {
        &self.reader.config
    }

    /// See [`FrameReader::read_frame`].
    pub async fn read_frame(&mut self) -> Result<Vec<u8>, FrameError> {
        self.reader.read_frame().await
    }

    /// See [`FrameReader::read_frame_max`].
    pub async fn read_frame_max(&mut self, max: u32) -> Result<Vec<u8>, FrameError> {
        self.reader.read_frame_max(max).await
    }

    /// See [`FrameReader::read_frame_with`].
    pub async fn read_frame_with<P: FrameSizePolicy + ?Sized>(
        &mut self,
        policy: &P,
    ) -> Result<Vec<u8>, FrameError> {
        self.reader.read_frame_with(policy).await
    }

    /// See [`FrameWriter::write_frame`].
    pub async fn write_frame(&mut self, payload: &[u8]) -> Result<(), FrameError> {
        if self.write_poisoned {
            return Err(FrameError::Poisoned);
        }
        let result = write_frame_to(&mut self.reader.io, &self.reader.config, payload).await;
        if matches!(result, Err(ref e) if !matches!(e, FrameError::TooLarge { .. })) {
            self.write_poisoned = true;
        }
        result
    }

    /// Marks both directions as poisoned (used when an outer timeout
    /// cancelled a read or write in the middle of a frame).
    pub fn poison(&mut self) {
        self.reader.poisoned = true;
        self.write_poisoned = true;
    }

    /// Shuts down the write side (for TLS: sends `close_notify`).
    pub async fn shutdown(&mut self) -> Result<(), FrameError> {
        self.reader.io.shutdown().await?;
        Ok(())
    }

    /// A reference to the underlying stream.
    pub fn get_ref(&self) -> &S {
        &self.reader.io
    }

    /// The underlying stream.
    pub fn into_inner(self) -> S {
        self.reader.io
    }

    /// Splits into independent reader and writer halves (poison state is
    /// carried over).
    pub fn split(self) -> (FrameReader<ReadHalf<S>>, FrameWriter<WriteHalf<S>>) {
        let config = self.reader.config.clone();
        let read_poisoned = self.reader.poisoned;
        let (r, w) = tokio::io::split(self.reader.io);
        (
            FrameReader {
                io: r,
                config: config.clone(),
                poisoned: read_poisoned,
            },
            FrameWriter {
                io: w,
                config,
                poisoned: self.write_poisoned,
            },
        )
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;

    fn cfg() -> FramingConfig {
        FramingConfig {
            idle_timeout: Duration::from_millis(200),
            frame_timeout: Duration::from_millis(200),
            write_timeout: Duration::from_millis(200),
            ..FramingConfig::default()
        }
    }

    #[tokio::test]
    async fn round_trip_including_empty_and_max() {
        let (a, b) = tokio::io::duplex(1 << 16);
        let mut w = FrameWriter::new(a, cfg());
        let mut r = FrameReader::new(b, cfg());
        let big = vec![0xA5u8; usize_len(MAX_FRAME_LEN)];
        let big2 = big.clone();
        let writer = tokio::spawn(async move {
            w.write_frame(b"").await.unwrap();
            w.write_frame(b"hello").await.unwrap();
            w.write_frame(&big2).await.unwrap();
            w
        });
        assert_eq!(r.read_frame().await.unwrap(), b"");
        assert_eq!(r.read_frame().await.unwrap(), b"hello");
        assert_eq!(r.read_frame().await.unwrap(), big);
        drop(writer.await.unwrap());
        assert!(matches!(r.read_frame().await, Err(FrameError::Closed)));
    }

    #[tokio::test]
    async fn writer_refuses_oversize_without_writing() {
        let (a, mut b) = tokio::io::duplex(64);
        let mut w = FrameWriter::new(a, cfg());
        let too_big = vec![0u8; usize_len(MAX_FRAME_LEN) + 1];
        assert!(matches!(
            w.write_frame(&too_big).await,
            Err(FrameError::TooLarge { .. })
        ));
        // Not poisoned, nothing written.
        w.write_frame(b"x").await.unwrap();
        let mut buf = [0u8; 5];
        b.read_exact(&mut buf).await.unwrap();
        assert_eq!(buf, [1, 0, 0, 0, b'x']);
    }

    /// Fills the buffer the way `read_frame_from` does, checking the
    /// allocation bound after every chunk.
    fn fill(len: usize, head: &[u8]) -> Vec<u8> {
        let mut buf = PayloadBuffer::new(len, head);
        let mut next = head.len();
        while let Some(chunk) = buf.next_chunk() {
            for b in chunk.iter_mut() {
                *b = u8::try_from(next % 251).unwrap();
                next += 1;
            }
            // Received bytes plus at most one chunk: here everything handed
            // out is filled, so the allocation is exactly what was covered.
            assert!(buf.allocated() <= buf.covered() + MAX_CLASSIFY_LEN);
            assert!(buf.chunks.iter().all(|c| c.capacity() == c.len()));
            assert!(buf.chunks.iter().all(|c| c.len() <= READ_CHUNK));
        }
        assert_eq!(buf.covered(), len);
        let out = buf.into_vec();
        assert_eq!(out.capacity(), len, "joined buffer has no slack");
        out
    }

    #[test]
    fn payload_buffer_layout_and_bounds() {
        for len in [
            0,
            1,
            5,
            READ_CHUNK - 1,
            READ_CHUNK,
            READ_CHUNK + 1,
            3 * READ_CHUNK,
            3 * READ_CHUNK + 7,
            usize_len(MAX_FRAME_LEN),
        ] {
            for head_len in [0, 1, 5] {
                let head_len = head_len.min(len);
                let head: Vec<u8> = (0..head_len).map(|i| u8::try_from(i).unwrap()).collect();
                let out = fill(len, &head);
                assert_eq!(out.len(), len);
                assert!(
                    out.iter()
                        .enumerate()
                        .all(|(i, &b)| usize::from(b) == i % 251),
                    "len {len} head {head_len}"
                );
            }
        }
    }

    #[test]
    fn payload_buffer_allocates_one_chunk_ahead_only() {
        // A peer declaring the maximum frame: before any byte of a chunk
        // arrives only that one chunk is allocated on top of what came in.
        let mut buf = PayloadBuffer::new(usize_len(MAX_FRAME_LEN), &[1, 2, 3]);
        assert!(buf.allocated() <= MAX_CLASSIFY_LEN);
        let first = buf.next_chunk().unwrap().len();
        assert_eq!(first, READ_CHUNK - 3);
        assert_eq!(buf.allocated(), READ_CHUNK);
        // Pretend the first chunk was filled; asking for more allocates
        // exactly one more chunk.
        buf.next_chunk().unwrap();
        assert_eq!(buf.allocated(), 2 * READ_CHUNK);
        assert_eq!(buf.chunks.len(), 2);
    }

    #[tokio::test]
    async fn multi_chunk_frame_with_head_round_trips() {
        struct Head;
        impl FrameSizePolicy for Head {
            fn classify_len(&self) -> usize {
                3
            }
            fn max_len(&self, _head: &[u8]) -> u32 {
                MAX_FRAME_LEN
            }
        }
        let (a, b) = tokio::io::duplex(1 << 12);
        let mut w = FrameWriter::new(a, cfg());
        let mut r = FrameReader::new(b, cfg());
        let payload: Vec<u8> = (0..5 * READ_CHUNK + 11)
            .map(|i| u8::try_from(i % 253).unwrap())
            .collect();
        let sent = payload.clone();
        let writer = tokio::spawn(async move { w.write_frame(&sent).await.unwrap() });
        assert_eq!(r.read_frame_with(&Head).await.unwrap(), payload);
        writer.await.unwrap();
    }

    #[tokio::test]
    async fn configured_max_is_clamped_to_hard_max() {
        let c = FramingConfig {
            max_frame_len: u32::MAX,
            ..cfg()
        };
        assert_eq!(c.effective_max(), MAX_FRAME_LEN);
    }
}
