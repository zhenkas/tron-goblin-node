//! Print the current value of the rows named on standard input, in the line format of
//! `undo_dump` (height, store, key, value), so that the state of one node can be compared
//! with what a block replaced on another. Stores are opened read-only: this can run beside
//! a live node.
//!
//!   undo_dump --db A --height N | rows_dump --db B
//!
//! A line that differs from the input names a row in which node B, standing just before
//! block N, does not hold what node A held there.
use rocksdb::{Options, DB};
use std::collections::HashMap;
use std::io::BufRead;
use std::path::PathBuf;
type Result<T> = std::result::Result<T, Box<dyn std::error::Error + Send + Sync>>;

fn main() -> Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let db: PathBuf = args
        .iter()
        .position(|a| a == "--db")
        .and_then(|i| args.get(i + 1))
        .ok_or("usage: rows_dump --db DIR < undo_dump output")?
        .into();
    let mut stores: HashMap<String, DB> = HashMap::new();
    for line in std::io::stdin().lock().lines() {
        let line = line?;
        let mut fields = line.split('\t');
        let (Some(height), Some(name), Some(key)) = (fields.next(), fields.next(), fields.next())
        else {
            continue;
        };
        if !stores.contains_key(name) {
            let mut opts = Options::default();
            opts.create_if_missing(false);
            opts.set_max_open_files(64);
            if let Some((label, compare)) = tron_chainbase::comparator_for_store(name) {
                opts.set_comparator(label, Box::new(compare));
            }
            stores.insert(
                name.to_string(),
                DB::open_for_read_only(&opts, db.join(name), false)?,
            );
        }
        let value = match stores[name].get(hex::decode(key)?)? {
            Some(v) => hex::encode(v),
            None => "-".into(),
        };
        println!("{height}\t{name}\t{key}\t{value}");
    }
    Ok(())
}
