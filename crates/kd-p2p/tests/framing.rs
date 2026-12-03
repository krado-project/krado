//! Framing tests: bounds, bounded allocation, truncation, timeouts.

#![allow(clippy::unwrap_used)]

use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::task::{Context, Poll};
use std::time::Duration;

use kd_p2p::framing::{
    FrameError, FrameReader, FrameSizePolicy, Framed, FramingConfig, MAX_FRAME_LEN, READ_CHUNK,
};
use kd_p2p::transport::Transport;
use tokio::io::{AsyncRead, AsyncWriteExt, ReadBuf};

fn cfg() -> FramingConfig {
    FramingConfig {
        idle_timeout: Duration::from_millis(300),
        frame_timeout: Duration::from_millis(300),
        write_timeout: Duration::from_millis(300),
        ..FramingConfig::default()
    }
}

/// A reader that serves fixed bytes, then EOF, and records the largest read
/// buffer it was ever offered and how many bytes it handed out.
#[derive(Debug)]
struct Recording {
    data: Vec<u8>,
    pos: usize,
    max_offered: Arc<AtomicUsize>,
}

impl AsyncRead for Recording {
    fn poll_read(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let me = self.get_mut();
        me.max_offered.fetch_max(buf.remaining(), Ordering::Relaxed);
        let n = buf.remaining().min(me.data.len() - me.pos);
        buf.put_slice(&me.data[me.pos..me.pos + n]);
        me.pos += n;
        Poll::Ready(Ok(()))
    }
}

fn recording(data: Vec<u8>) -> (Recording, Arc<AtomicUsize>) {
    let max = Arc::new(AtomicUsize::new(0));
    (
        Recording {
            data,
            pos: 0,
            max_offered: Arc::clone(&max),
        },
        max,
    )
}

#[tokio::test]
async fn oversize_frame_rejected_before_any_payload_read() {
    for declared in [MAX_FRAME_LEN + 1, u32::MAX] {
        let mut data = declared.to_le_bytes().to_vec();
        data.extend_from_slice(&[0u8; 100]);
        let (r, max) = recording(data);
        let mut reader = FrameReader::new(r, cfg());
        match reader.read_frame().await {
            Err(FrameError::TooLarge { len, max }) => {
                assert_eq!(len, u64::from(declared));
                assert_eq!(max, MAX_FRAME_LEN);
            }
            other => panic!("unexpected {other:?}"),
        }
        // Only the prefix was requested.
        assert!(max.load(Ordering::Relaxed) <= 4);
        assert!(matches!(
            reader.read_frame().await,
            Err(FrameError::Poisoned)
        ));
    }
}

#[tokio::test]
async fn configured_smaller_max_is_enforced() {
    let c = FramingConfig {
        max_frame_len: 1000,
        ..cfg()
    };
    let mut data = 1001u32.to_le_bytes().to_vec();
    data.extend_from_slice(&[0u8; 1001]);
    let (r, _) = recording(data);
    assert!(matches!(
        FrameReader::new(r, c).read_frame().await,
        Err(FrameError::TooLarge {
            len: 1001,
            max: 1000
        })
    ));
}

#[tokio::test]
async fn declared_large_frame_with_little_data_allocates_one_chunk_at_most() {
    // Declares the maximum frame but sends only 10 bytes, then EOF.
    let mut data = MAX_FRAME_LEN.to_le_bytes().to_vec();
    data.extend_from_slice(&[7u8; 10]);
    let (r, max) = recording(data);
    let mut reader = FrameReader::new(r, cfg());
    match reader.read_frame().await {
        Err(FrameError::Truncated { expected, received }) => {
            assert_eq!(expected, 32 * 1024 * 1024);
            assert_eq!(received, 10);
        }
        other => panic!("unexpected {other:?}"),
    }
    // The reader never offered a buffer larger than one chunk.
    assert!(max.load(Ordering::Relaxed) <= READ_CHUNK);
}

#[tokio::test]
async fn truncated_prefix_and_clean_close() {
    let (r, _) = recording(vec![1, 2]);
    assert!(matches!(
        FrameReader::new(r, cfg()).read_frame().await,
        Err(FrameError::Truncated {
            expected: 4,
            received: 2
        })
    ));
    let (r, _) = recording(vec![]);
    assert!(matches!(
        FrameReader::new(r, cfg()).read_frame().await,
        Err(FrameError::Closed)
    ));
}

#[tokio::test]
async fn garbage_streams_never_panic() {
    let mut state = 0x2545_F491_4F6C_DD1Du64;
    for len in 0..300usize {
        let data: Vec<u8> = (0..len)
            .map(|_| {
                state ^= state << 13;
                state ^= state >> 7;
                state ^= state << 17;
                // Keep length prefixes small sometimes so frames complete.
                let b = state.to_le_bytes()[0];
                if state.is_multiple_of(3) { b % 8 } else { b }
            })
            .collect();
        let (r, _) = recording(data);
        let mut reader = FrameReader::new(r, cfg());
        for _ in 0..50 {
            if reader.read_frame().await.is_err() {
                break;
            }
        }
    }
}

#[tokio::test]
async fn idle_timeout() {
    let (_a, b) = tokio::io::duplex(64);
    let mut reader = FrameReader::new(b, cfg());
    assert!(matches!(
        reader.read_frame().await,
        Err(FrameError::IdleTimeout)
    ));
}

#[tokio::test]
async fn slow_frame_hits_frame_timeout() {
    let (mut a, b) = tokio::io::duplex(64);
    let mut reader = FrameReader::new(b, cfg());
    let writer = tokio::spawn(async move {
        // Starts a 100-byte frame, then trickles one byte at a time.
        a.write_all(&100u32.to_le_bytes()).await.unwrap();
        for _ in 0..100 {
            if a.write_all(&[0]).await.is_err() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    });
    assert!(matches!(
        reader.read_frame().await,
        Err(FrameError::FrameTimeout)
    ));
    writer.abort();
}

/// Per-message-type limits keyed by the first payload byte.
struct TagLimits;

impl FrameSizePolicy for TagLimits {
    fn classify_len(&self) -> usize {
        1
    }
    fn max_len(&self, head: &[u8]) -> u32 {
        match head.first() {
            Some(0x01) => 8,       // e.g. Ping
            Some(0x02) => 1 << 20, // e.g. a bulk message
            _ => 0,                // unknown tags (and empty frames) rejected
        }
    }
}

#[tokio::test]
async fn per_message_type_limits() {
    let frame = |payload: &[u8]| {
        let mut v = u32::try_from(payload.len()).unwrap().to_le_bytes().to_vec();
        v.extend_from_slice(payload);
        v
    };
    let ok = [frame(&[1, 2, 3]), frame(&[2; 5000])].concat();
    let (r, _) = recording(ok);
    let mut reader = FrameReader::new(r, cfg());
    assert_eq!(
        reader.read_frame_with(&TagLimits).await.unwrap(),
        vec![1, 2, 3]
    );
    assert_eq!(
        reader.read_frame_with(&TagLimits).await.unwrap().len(),
        5000
    );

    let (r, max) = recording(frame(&[1; 9]));
    assert!(matches!(
        FrameReader::new(r, cfg()).read_frame_with(&TagLimits).await,
        Err(FrameError::TooLarge { len: 9, max: 8 })
    ));
    // Only prefix and tag were requested before rejecting.
    assert!(max.load(Ordering::Relaxed) <= 4);

    let (r, _) = recording(frame(&[9, 0]));
    assert!(matches!(
        FrameReader::new(r, cfg()).read_frame_with(&TagLimits).await,
        Err(FrameError::TooLarge { len: 2, max: 0 })
    ));
    // An empty frame has no tag; the policy sees an empty head (the message
    // codec rejects empty messages itself).
    let (r, _) = recording(frame(&[]));
    assert_eq!(
        FrameReader::new(r, cfg())
            .read_frame_with(&TagLimits)
            .await
            .unwrap(),
        Vec::<u8>::new()
    );
}

#[tokio::test]
async fn oversize_frame_over_tls_is_rejected() {
    let server_t = Transport::new().unwrap();
    let mut listener = server_t.bind("127.0.0.1:0".parse().unwrap()).await.unwrap();
    let addr = listener.local_addr();
    let client_t = Transport::new().unwrap();
    let (c, s) = tokio::join!(client_t.connect(addr), listener.accept());
    let mut c = c.unwrap();
    let mut s = Framed::new(s.unwrap(), FramingConfig::default());
    // Raw bytes, bypassing the writer's own check.
    c.write_all(&u32::MAX.to_le_bytes()).await.unwrap();
    c.flush().await.unwrap();
    assert!(matches!(
        s.read_frame().await,
        Err(FrameError::TooLarge { .. })
    ));
    // Truncated frame: the peer closes mid-frame.
    let (c, s) = tokio::join!(client_t.connect(addr), listener.accept());
    let mut c = c.unwrap();
    let mut s = Framed::new(s.unwrap(), FramingConfig::default());
    c.write_all(&1000u32.to_le_bytes()).await.unwrap();
    c.write_all(&[0u8; 10]).await.unwrap();
    c.shutdown().await.unwrap();
    drop(c);
    assert!(matches!(
        s.read_frame().await,
        Err(FrameError::Truncated { .. } | FrameError::Io(_))
    ));
}

/// Two-byte frame classification for the tests below: byte 0 = 1 keep, 2 discard.
struct Sorting;
impl FrameSizePolicy for Sorting {
    fn classify_len(&self) -> usize {
        1
    }
    fn max_len(&self, _head: &[u8]) -> u32 {
        MAX_FRAME_LEN
    }
    fn action(&self, head: &[u8], _len: u32) -> kd_p2p::FrameAction {
        if head.first() == Some(&2) {
            kd_p2p::FrameAction::Discard
        } else {
            kd_p2p::FrameAction::Keep
        }
    }
}

/// F1/M4 of the 2026-11-15 audit: a frame the policy discards is consumed without being
/// buffered (the reader offers it at most one chunk-sized buffer at a time) and the stream
/// stays usable for the next frame.
#[tokio::test]
async fn discarded_frames_are_consumed_unbuffered() {
    let big = 5 * READ_CHUNK + 3;
    let mut data = u32::try_from(big).unwrap().to_le_bytes().to_vec();
    data.push(2);
    data.extend(std::iter::repeat_n(7u8, big - 1));
    data.extend_from_slice(&3u32.to_le_bytes());
    data.extend_from_slice(&[1, 9, 9]);
    let (r, largest) = recording(data);
    let mut r = FrameReader::new(r, cfg());
    match r.read_frame_budgeted(&Sorting, None).await.unwrap() {
        kd_p2p::Received::Discarded { head, len } => {
            assert_eq!(head, vec![2]);
            assert_eq!(usize::try_from(len).unwrap(), big);
        }
        other => panic!("{other:?}"),
    }
    assert!(largest.load(Ordering::SeqCst) <= READ_CHUNK);
    match r.read_frame_budgeted(&Sorting, None).await.unwrap() {
        kd_p2p::Received::Payload { payload, permit } => {
            assert_eq!(payload, vec![1, 9, 9]);
            assert!(permit.is_none());
        }
        other => panic!("{other:?}"),
    }
}

/// F1/M4: a payload above the threshold holds `factor × KiB` permits of every pool while it
/// lives; a second large frame waits for them; small frames never do.
#[tokio::test]
async fn large_payloads_hold_the_frame_budget() {
    let pool = Arc::new(tokio::sync::Semaphore::new(300));
    let budget = kd_p2p::FrameBudget {
        threshold: 64 * 1024,
        factor: 2,
        pools: vec![(Arc::clone(&pool), 300)],
    };
    let frame = |n: usize| {
        let mut d = u32::try_from(n).unwrap().to_le_bytes().to_vec();
        d.push(1);
        d.extend(std::iter::repeat_n(0u8, n - 1));
        d
    };
    let mut data = frame(100 * 1024);
    data.extend(frame(100 * 1024));
    data.extend(frame(10));
    let (r, _) = recording(data);
    let mut r = FrameReader::new(r, cfg());
    let first = match r
        .read_frame_budgeted(&Sorting, Some(&budget))
        .await
        .unwrap()
    {
        kd_p2p::Received::Payload { permit, .. } => permit.expect("budgeted"),
        other => panic!("{other:?}"),
    };
    assert_eq!(first.held(), 200);
    assert_eq!(pool.available_permits(), 100);
    // The second large frame cannot take its 200 permits while the first holds them.
    let second = tokio::time::timeout(
        Duration::from_millis(100),
        r.read_frame_budgeted(&Sorting, Some(&budget)),
    )
    .await;
    assert!(second.is_err(), "the budget was not waited for");
    drop(first);
    // (The timed-out read left the reader mid-frame; a fresh reader shows the release.)
    assert_eq!(pool.available_permits(), 300);
    let mut d = frame(10);
    d.extend(frame(100 * 1024));
    let (r, _) = recording(d);
    let mut r = FrameReader::new(r, cfg());
    match r
        .read_frame_budgeted(&Sorting, Some(&budget))
        .await
        .unwrap()
    {
        kd_p2p::Received::Payload { permit, .. } => assert!(permit.is_none(), "small frame"),
        other => panic!("{other:?}"),
    }
    match r
        .read_frame_budgeted(&Sorting, Some(&budget))
        .await
        .unwrap()
    {
        kd_p2p::Received::Payload { permit, .. } => assert_eq!(permit.unwrap().held(), 200),
        other => panic!("{other:?}"),
    }
    assert_eq!(pool.available_permits(), 300, "released with the payload");
}

/// M6 of the 2026-11-15 audit: with a minimum rate, a frame trickling in above the rate is
/// received even though it takes longer than the grace, and a stalled frame fails after the
/// grace. Before, a fixed frame timeout failed every large frame over a slow (Tor) link.
#[tokio::test]
async fn frames_get_time_in_proportion_to_their_size() {
    let c = FramingConfig {
        frame_timeout: Duration::from_millis(200),
        min_rate: 64 * 1024,
        ..cfg()
    };
    let (a, b) = tokio::io::duplex(1 << 12);
    let mut w = a;
    let mut r = FrameReader::new(b, c.clone());
    let n = 128 * 1024;
    let writer = tokio::spawn(async move {
        w.write_all(&u32::try_from(n).unwrap().to_le_bytes())
            .await
            .unwrap();
        // 128 KiB at ~400 KiB/s: about 320 ms, longer than the 200 ms grace but well within
        // grace + n / rate (2.2 s).
        for _ in 0..32 {
            w.write_all(&[5u8; 4096]).await.unwrap();
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        w
    });
    let p = r.read_frame().await.unwrap();
    assert_eq!(p.len(), n);
    drop(writer.await.unwrap());
    // A stalled frame: only the prefix and a few bytes.
    let (a, b) = tokio::io::duplex(1 << 12);
    let mut w = a;
    let mut r = FrameReader::new(b, c);
    w.write_all(&u32::try_from(n).unwrap().to_le_bytes())
        .await
        .unwrap();
    w.write_all(&[5u8; 10]).await.unwrap();
    let t0 = tokio::time::Instant::now();
    assert!(matches!(
        r.read_frame().await,
        Err(FrameError::FrameTimeout)
    ));
    // The first chunk (64 KiB) was due at 200 ms + 1 s; the whole frame only at 2.2 s.
    assert!(t0.elapsed() < Duration::from_millis(1900));
    drop(w);
}
