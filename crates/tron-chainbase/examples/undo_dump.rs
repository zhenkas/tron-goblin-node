//! Print what a block replaced, as recorded in a node's block-undo store: one line per
//! written key with its store, the key and the value it had before the block. The store is
//! opened read-only, so this can run beside a live node.
//!
//! Two nodes that executed the same block from the same state print identical output; a
//! line that differs names the key in which their states had already diverged.
//!
//!   undo_dump --db DIR --height N [--to M]
use rocksdb::{Options, DB};
use std::path::PathBuf;
type Result<T> = std::result::Result<T, Box<dyn std::error::Error + Send + Sync>>;

fn main() -> Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let value = |name: &str| {
        args.iter()
            .position(|a| a == name)
            .and_then(|i| args.get(i + 1))
            .cloned()
    };
    let db: PathBuf = value("--db").ok_or("usage: undo_dump --db DIR --height N [--to M]")?.into();
    let from: i64 = value("--height").ok_or("--height required")?.parse()?;
    let to: i64 = value("--to").map(|v| v.parse()).transpose()?.unwrap_or(from);

    let mut opts = Options::default();
    opts.create_if_missing(false);
    opts.set_max_open_files(64);
    if let Some((label, compare)) = tron_chainbase::comparator_for_store("block-undo") {
        opts.set_comparator(label, Box::new(compare));
    }
    let store = DB::open_for_read_only(&opts, db.join("block-undo"), false)?;
    for height in from..=to {
        let Some(bytes) = store.get(height.to_be_bytes())? else {
            println!("{height}\tmissing");
            continue;
        };
        let record = tron_chainbase::BlockUndoRecord::decode(&bytes)
            .map_err(|e| format!("undo record {height}: {e:?}"))?;
        for entry in &record.entries {
            let name = entry.store.db_name();
            let before = match &entry.before {
                Some(v) => hex::encode(v),
                None => "-".into(),
            };
            println!("{height}\t{name}\t{}\t{before}", hex::encode(&entry.key));
        }
    }
    Ok(())
}
