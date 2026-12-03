//! Decode an own test pool's append-only public share store after the process stopped.
//! JSON records join byte-level arrival observations to canonical share ids and the DAG.

use std::error::Error;
use std::io::Read;

use kd_p2pool::share::{MAX_SHARE_BYTES, Share};
use serde_json::json;
use sha3::{Digest, Sha3_256};

fn run() -> Result<(), Box<dyn Error>> {
    let path = std::env::args()
        .nth(1)
        .ok_or("usage: share_store_report SHARES.DAT")?;
    let mut input = std::fs::File::open(path)?;
    let mut offset = 0u64;
    loop {
        let mut size = [0u8; 4];
        let n = input.read(&mut size[..1])?;
        if n == 0 {
            break;
        }
        input.read_exact(&mut size[1..])?;
        let size = usize::try_from(u32::from_le_bytes(size))?;
        if size == 0 || size > MAX_SHARE_BYTES {
            return Err("invalid record size".into());
        }
        let mut bytes = vec![0u8; size];
        input.read_exact(&mut bytes)?;
        let share = Share::decode(&bytes)?;
        println!(
            "{}",
            json!({
                "offset":offset, "record_sha3":hex::encode(Sha3_256::digest(&bytes)),
                "id":hex::encode(share.id()), "parent":hex::encode(share.side.parent),
                "uncles":share.side.uncles.iter().map(hex::encode).collect::<Vec<_>>(),
                "side_height":share.side.side_height, "difficulty":share.side.difficulty.to_string(),
                "main_height":share.header.height, "timestamp":share.header.timestamp,
            })
        );
        offset = offset
            .checked_add(u64::try_from(size)? + 4)
            .ok_or("offset overflow")?;
    }
    Ok(())
}

fn main() {
    if let Err(error) = run() {
        eprintln!("share_store_report: {error}");
        std::process::exit(1);
    }
}
