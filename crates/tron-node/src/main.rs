//! `tron-node` daemon entry point.
//!
//! ```text
//! tron-node start      [--config FILE] [--data-dir DIR] [--rpc-port N]
//!                      [--rpc-host HOST] [--peer HOST:PORT] [--max-blocks N]
//!                      [--no-rpc] [--no-sync]
//! tron-node init       [--data-dir DIR]
//! tron-node dump-state [--data-dir DIR]
//! ```
//!
//! `start` opens the storage tree, optionally bootstraps from genesis,
//! starts the JSON-RPC server, and runs one sync coordinator per
//! configured peer until Ctrl-C.
//!
//! `init` does the storage open + genesis write and exits — useful
//! for setting up a data directory before starting the daemon proper.
//!
//! `dump-state` emits a JSON snapshot of the consensus-critical chain
//! state (head pointers, chain-wide resource totals, fee accumulators,
//! witness summary) so it can be diffed against a reference java-tron
//! node during first-mainnet-sync triage.

use std::path::PathBuf;
use std::process::ExitCode;

// Multi-threaded allocator. The block-apply path (especially Block-STM parallel
// execution, but also the serial loop's per-tx session fork) allocates heavily,
// and glibc's malloc serializes concurrent allocations across cores — a hard
// scaling ceiling at ~4-8 threads. mimalloc's per-thread heaps remove it, which
// helps parallel catch-up the most but also speeds the serial path. Allocator
// choice never affects committed bytes.
#[global_allocator]
static GLOBAL: mimalloc::MiMalloc = mimalloc::MiMalloc;

use tron_node::{
    export_to_tarball, import_live, import_snapshot, run, verify_snapshot, Compression,
    ImportMode, NodeConfig,
    OpenedStores, RunError, ShutdownSignal,
};

const USAGE: &str = "\
usage:
  tron-node start            [--config FILE] [--data-dir DIR] [--rpc-port N]
                             [--rpc-host HOST] [--peer HOST:PORT] [--max-blocks N]
                             [--chain-id N] [--no-rpc] [--no-sync]
                             [--progress-log-interval N]
  tron-node init             [--data-dir DIR]
  tron-node dump-state       [--data-dir DIR]
  tron-node import-snapshot  --from PATH [--data-dir DIR]
                             [--mode copy|move|symlink] [--force]
  tron-node import-live      --from PATH [--data-dir DIR]
                             [--secondary-cache DIR] [--force]
  tron-node export-snapshot  --to PATH [--data-dir DIR]
                             [--compression gzip|none]
  tron-node verify-snapshot  [--data-dir DIR]
  tron-node replay-blocks    --blocks FILE [--data-dir DIR] [--to N] [--verify]
                             [--config FILE]
  tron-node dump-blocks      --out FILE --from N --to M [--data-dir DIR]
                             [--config FILE]
  tron-node bench-decode     --blocks FILE [--count N]

start:            open the storage tree, bootstrap genesis if needed, then run
                  the JSON-RPC server + one sync coordinator per configured peer
                  until interrupted.

init:             open the storage tree, apply the genesis block, exit. Useful
                  for preparing a data directory ahead of `start`.

dump-state:       open the storage tree read-only and emit a JSON snapshot of
                  head, chain-wide resource totals, fee accumulators, and witness
                  counters. Designed for divergence triage against java-tron.

diag:             read-only per-row state inspection for java-tron parity diffing.
                  `diag account <addr>` / `diag delegation <from> <to>` /
                  `diag dynprop <key>` — decode one store row and diff against
                  java's getaccount / getdelegatedresourcev2. --data-dir to point
                  at any (stopped) data-dir or a snapshot. See `diag --help`.

import-snapshot:  plant a java-tron snapshot into data_dir/database/. --from accepts
                  either a directory of per-store subdirs (account/, witness/,
                  properties/, ...) or a tarball (.tar / .tar.gz / .tgz) —
                  tarballs are auto-extracted to a temp dir, layout-detected,
                  imported, and cleaned up. --mode copy is safest (default);
                  --mode symlink is instant; --mode move is fastest within one
                  FS. --force replaces an existing data_dir/db/. Mainnet
                  snapshots are typically 100+ GiB.

import-live:      copy a java-tron database tree while the source node keeps
                  running. Opens each per-store subdir under --from as a
                  RocksDB secondary (RocksDB lets multiple secondaries coexist
                  with one primary), scans every key, writes into our
                  data_dir/db/<store>. No copy of SST files — strictly
                  key-by-key streaming. --secondary-cache holds the per-store
                  secondary metadata (writable scratch dir, defaults to
                  data_dir/.live-import-cache, cleaned up on success). Consistency
                  is per-store, not chain-wide — different stores end up at
                  slightly different heights (within a few blocks of each
                  other); the daemon catches up on first run.

export-snapshot:  bundle data_dir/db/* into a tarball at --to. --compression
                  gzip (default) writes .tar.gz; --compression none writes
                  plain .tar. Atomic — writes to a .tmp sibling first, renames
                  on success. The node must NOT be running during export (RocksDB
                  WAL writes during a live tar would capture an inconsistent
                  state).

verify-snapshot:  open an existing data_dir/db/ and print the same report as
                  import-snapshot — head pointer, witness count, store list.
                  Use after a manual copy to confirm everything is readable.

replay-blocks:    network-free block apply, for a fair throughput benchmark
                  against java-tron's offline OracleReplay. Reads blocks from
                  a local --blocks FILE (length-prefixed protobuf: repeated
                  [int32 big-endian length][Block bytes], ascending order) and
                  applies each through the SAME production apply path as live
                  sync (validate + execute + commit), with NO p2p — so the
                  timed window is pure apply, not fetch. Blocks at or below the
                  data-dir head are skipped; replay stops after --to (default:
                  EOF). Honors [vm] parallel_exec / pipelined_apply from
                  --config (or ./config.toml). The data-dir must already hold an
                  imported snapshot. Prints `replay-blocks: applied=N head=M`.
                  --verify also runs the contractRet success/failure tripwire
                  (logs CONTRACTRET DIVERGENCE), for narrow fix-verification
                  from a checkpoint near a divergence block.

dump-blocks:      read blocks --from N --to M out of an already-synced data-dir's
                  BlockStore and write them to --out FILE in the length-prefixed
                  format replay-blocks consumes — NO network. Run once after a
                  sync to capture a range, then drive repeated offline replays /
                  narrow fix-verifications from disk at CPU speed (deterministic,
                  no peer fetch). Prints `dump-blocks: written=N first=A last=B`.

bench-decode:     pure DECODE-throughput microbenchmark — no state, no RocksDB,
                  no execution. Loads the first --count blocks of the same
                  length-prefixed --blocks FILE into memory (untimed), then in a
                  tight loop deserializes each Block protobuf, iterates its
                  transactions, and decodes each contract's parameters (the same
                  protobuf-unpack + 4-byte-selector + USDT-ABI decode the
                  --mempool / --explore dashboards use). I/O is excluded from the
                  timed window so the number is parse/decode CPU only. Prints
                  `bench-decode: blocks=N txs=M elapsed_s=S blocks_per_sec=..
                  txs_per_sec=..`. Used by bench/decode/ours.sh.

Each --peer flag accepts a HOST:PORT and may be repeated to add more
peers. --no-rpc / --no-sync disable the respective subsystem.

If no --peer is given (and --no-sync is not set), the daemon finds peers
on its own via discovery — the DNS tree (trondisco.net) and the Kademlia
DHT. Peer dial order is randomized per-session.

--progress-log-interval N  during sync, emit a heartbeat every N applied
                           blocks (default 100; set 1 to log every block).
--explore                  live mainnet dashboard. Discovers the current tip
                           from peers over p2p (no setup), follows the live
                           block tail, and paints a self-updating terminal
                           dashboard of real mainnet activity (decode-only --
                           no execution, no state, no snapshot). Try ./try.sh.
--mempool                  live mempool dashboard. Same self-bootstrapping
                           tip-follow as --explore, but watches PENDING (not-
                           yet-mined) txs streaming in from peers: decodes each
                           (TRX/USDT/contract calls with method names) and shows
                           arrival rate, pending volume, hot contracts, DEX
                           swaps, and whale alerts. MEV/ops visibility java-tron
                           does not expose. Decode-only.
--mempool-json PATH        with --mempool, also write one JSON object per
                           pending tx to PATH (append) or stdout when PATH is -.
--metrics-port N           Prometheus /metrics listen port (default 9090).
--metrics-host HOST        Prometheus /metrics bind host (default 127.0.0.1).
--no-metrics               disable the Prometheus metrics endpoint.
--no-http                  disable the HTTP REST API (port 8090).
--no-grpc                  disable the gRPC server (port 50051).

Set RUST_LOG to control log verbosity:
  RUST_LOG=info                  (default — startup head, sync progress, warnings)
  RUST_LOG=debug                 verbose per-peer + per-block activity
  RUST_LOG=tron_node=debug,info  module-targeted: tron-node only

At the default `info` level the node prints its startup head (height + UTC
block time + how far behind real time) and a throttled sync-progress line,
e.g. `syncing #83,344,101 · 06-05 14:23:09 (3d 2h behind) · 142 blk/s · via
8.217.215.241`, then `caught up to chain tip …` once it's following live
blocks. On a terminal each line is prefixed with a compact `HH:MM:SS`; in a
redirected/file capture the prefix keeps the full `YYYY-MM-DD HH:MM:SS.mmm`.
";

fn main() -> ExitCode {
    let result = execute();
    if result != ExitCode::SUCCESS {
        tron_node::critical_notifications::terminal_failure("unsuccessful node command");
    }
    #[cfg(unix)]
    if std::env::args().nth(1).as_deref() == Some("start") {
        // A failed start leaves the same threads behind as a finished run;
        // its own exit status must reach the supervisor, not an abort's.
        leave_running_threads_behind(if result == ExitCode::SUCCESS { 0 } else { 1 });
    }
    result
}

/// End a node that has shut down without the C runtime's exit handlers.
///
/// The runtime was dropped in the background: network tasks, samplers and
/// the stores' own background threads are still alive at this point, and
/// returning from `main` destroys the storage library's process-wide objects
/// underneath them — the process then dies of an abort instead of exiting 0.
/// Everything durable is already down: no block is being applied (`run`
/// holds the apply lock), and the log appender was flushed when `execute`
/// returned.
#[cfg(unix)]
fn leave_running_threads_behind(status: i32) -> ! {
    use std::io::Write;
    let _ = std::io::stdout().flush();
    let _ = std::io::stderr().flush();
    // SAFETY: `_exit` only ends the process; it runs no handlers and touches
    // no memory.
    unsafe { libc::_exit(status) }
}

fn execute() -> ExitCode {
    let args: Vec<String> = std::env::args().collect();

    // Answer the pure queries before init_tracing(), which creates ./logs in
    // the working directory and panics outright when that is not writable.
    // `--version` in particular is what packaging and orchestration run from
    // arbitrary or read-only directories, and it must neither fail there nor
    // leave a log file behind as the side effect of a question.
    match args.get(1).map(String::as_str) {
        Some("--help" | "-h" | "help") => {
            print!("{USAGE}");
            return ExitCode::SUCCESS;
        }
        Some("--version" | "-V" | "version") => {
            println!("{} ({})", tron_types::CODE_VERSION, env!("GOBLIN_GIT_SHA"));
            return ExitCode::SUCCESS;
        }
        None => {
            eprint!("{USAGE}");
            return ExitCode::from(2);
        }
        _ => {}
    }

    // Held for the process lifetime so the non-blocking file appender flushes.
    let _log_guard = init_tracing();
    let cmd = &args[1];

    match cmd.as_str() {
        "start" => run_start(&args[2..]),
        "init" => run_init(&args[2..]),
        "dump-state" => run_dump_state(&args[2..]),
        "import-snapshot" => run_import_snapshot(&args[2..]),
        "import-live" => run_import_live(&args[2..]),
        "export-snapshot" => run_export_snapshot(&args[2..]),
        "verify-snapshot" => run_verify_snapshot(&args[2..]),
        "replay-blocks" => run_replay_blocks(&args[2..]),
        "dump-blocks" => run_dump_blocks(&args[2..]),
        "bench-decode" => run_bench_decode(&args[2..]),
        "admin" => run_admin(&args[2..]),
        "diag" => tron_node::diag::run_diag(&args[2..]),
        other => {
            eprintln!("unknown subcommand: {other}");
            eprint!("{USAGE}");
            ExitCode::from(2)
        }
    }
}

fn run_import_snapshot(args: &[String]) -> ExitCode {
    let mut from: Option<PathBuf> = None;
    let mut mode = ImportMode::Copy;
    let mut force = false;
    let mut data_dir = PathBuf::from("./tron-data");
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--from" => {
                i += 1;
                from = Some(PathBuf::from(match args.get(i) {
                    Some(s) => s,
                    None => {
                        eprintln!("--from needs PATH");
                        return ExitCode::from(2);
                    }
                }));
            }
            "--mode" => {
                i += 1;
                let s = match args.get(i) {
                    Some(s) => s,
                    None => {
                        eprintln!("--mode needs copy|move|symlink");
                        return ExitCode::from(2);
                    }
                };
                mode = match ImportMode::from_str(s) {
                    Some(m) => m,
                    None => {
                        eprintln!("--mode must be one of: copy, move, symlink");
                        return ExitCode::from(2);
                    }
                };
            }
            "--force" => force = true,
            "--data-dir" => {
                i += 1;
                data_dir = PathBuf::from(match args.get(i) {
                    Some(s) => s,
                    None => {
                        eprintln!("--data-dir needs PATH");
                        return ExitCode::from(2);
                    }
                });
            }
            other => {
                eprintln!("unknown flag: {other}");
                eprintln!("usage: tron-node import-snapshot --from PATH [--data-dir DIR] [--mode copy|move|symlink] [--force]");
                return ExitCode::from(2);
            }
        }
        i += 1;
    }
    let Some(from) = from else {
        eprintln!("--from is required");
        return ExitCode::from(2);
    };
    match import_snapshot(&from, &data_dir, mode, force) {
        Ok(report) => {
            print_import_report(&report, &from, &data_dir, mode);
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("tron-node: import failed: {e}");
            ExitCode::FAILURE
        }
    }
}

fn run_export_snapshot(args: &[String]) -> ExitCode {
    let mut to: Option<PathBuf> = None;
    let mut compression = Compression::Gzip;
    let mut data_dir = PathBuf::from("./tron-data");
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--to" => {
                i += 1;
                to = Some(PathBuf::from(match args.get(i) {
                    Some(s) => s,
                    None => {
                        eprintln!("--to needs PATH");
                        return ExitCode::from(2);
                    }
                }));
            }
            "--compression" => {
                i += 1;
                let s = match args.get(i) {
                    Some(s) => s,
                    None => {
                        eprintln!("--compression needs gzip|none");
                        return ExitCode::from(2);
                    }
                };
                compression = match Compression::from_str(s) {
                    Some(c) => c,
                    None => {
                        eprintln!("--compression must be one of: gzip, none");
                        return ExitCode::from(2);
                    }
                };
            }
            "--data-dir" => {
                i += 1;
                data_dir = PathBuf::from(match args.get(i) {
                    Some(s) => s,
                    None => {
                        eprintln!("--data-dir needs PATH");
                        return ExitCode::from(2);
                    }
                });
            }
            other => {
                eprintln!("unknown flag: {other}");
                eprintln!("usage: tron-node export-snapshot --to PATH [--data-dir DIR] [--compression gzip|none]");
                return ExitCode::from(2);
            }
        }
        i += 1;
    }
    let Some(to) = to else {
        eprintln!("--to is required");
        return ExitCode::from(2);
    };
    match export_to_tarball(&data_dir, &to, compression) {
        Ok(report) => {
            let mib = report.bytes_written as f64 / (1024.0 * 1024.0);
            println!("snapshot exported:");
            println!("  data dir:       {data_dir:?}");
            println!("  output:         {:?}", report.output_path);
            println!("  compression:    {compression:?}");
            println!("  stores:         {}", report.stores_exported);
            println!("  bytes written:  {:.2} MiB", mib);
            println!("  store list:     {}", report.stores.join(", "));
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("tron-node: export failed: {e}");
            ExitCode::FAILURE
        }
    }
}

fn run_verify_snapshot(args: &[String]) -> ExitCode {
    let config = match parse_args(args) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("config error: {e}");
            return ExitCode::from(2);
        }
    };
    match verify_snapshot(&config.data_dir) {
        Ok(report) => {
            print_import_report(&report, &config.data_dir, &config.data_dir, ImportMode::Copy);
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("tron-node: verify failed: {e}");
            ExitCode::FAILURE
        }
    }
}

/// `tron-node replay-blocks --blocks FILE [--data-dir DIR] [--to N] [--config FILE]`
///
/// Pulls out the replay-only flags (`--blocks`, `--to`), then hands the
/// rest (`--config`, `--data-dir`) to the shared `parse_args` so the
/// `[vm]` config — and thus `parallel_exec` / `pipelined_apply` — is
/// resolved exactly as the daemon resolves it.
fn run_replay_blocks(args: &[String]) -> ExitCode {
    const USAGE_LINE: &str =
        "usage: tron-node replay-blocks --blocks FILE [--data-dir DIR] [--to N] [--verify] [--config FILE]";
    let mut blocks: Option<PathBuf> = None;
    let mut to: i64 = i64::MAX;
    // Run the success/failure (contractRet) tripwire during the offline
    // apply, so a narrow fix-verification reports a divergence the same way
    // the live sync does. Off by default (a pure throughput benchmark).
    let mut verify = false;
    // Everything not consumed here is forwarded to parse_args.
    let mut passthrough: Vec<String> = Vec::new();
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--verify" => verify = true,
            "--blocks" => {
                i += 1;
                let Some(s) = args.get(i) else {
                    eprintln!("--blocks needs FILE");
                    return ExitCode::from(2);
                };
                blocks = Some(PathBuf::from(s));
            }
            "--to" => {
                i += 1;
                let Some(s) = args.get(i) else {
                    eprintln!("--to needs N");
                    return ExitCode::from(2);
                };
                to = match s.parse() {
                    Ok(n) => n,
                    Err(e) => {
                        eprintln!("--to parse: {e}");
                        return ExitCode::from(2);
                    }
                };
            }
            other => passthrough.push(other.to_string()),
        }
        i += 1;
    }
    let Some(blocks) = blocks else {
        eprintln!("--blocks is required");
        eprintln!("{USAGE_LINE}");
        return ExitCode::from(2);
    };
    let config = match parse_args(&passthrough) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("config error: {e}");
            return ExitCode::from(2);
        }
    };
    match tron_node::run_replay(&config, &blocks, to, verify) {
        Ok(report) => {
            // Machine-parseable final line for the bench script.
            println!(
                "replay-blocks: applied={} head={} (skipped={})",
                report.applied, report.head, report.skipped
            );
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("tron-node: replay-blocks failed: {e}");
            ExitCode::FAILURE
        }
    }
}

/// `tron-node dump-blocks --out FILE --from N --to M [--data-dir DIR] [--config FILE]`
///
/// Read blocks `from..=to` out of an already-synced data-dir's `BlockStore`
/// and write them as the length-prefixed `Block` archive `replay-blocks`
/// consumes — a network-free way to capture a block range once and then drive
/// repeated offline replays / narrow fix-verifications from disk at CPU speed.
fn run_dump_blocks(args: &[String]) -> ExitCode {
    const USAGE_LINE: &str =
        "usage: tron-node dump-blocks --out FILE --from N --to M [--data-dir DIR] [--config FILE]";
    let mut out: Option<PathBuf> = None;
    let mut from: Option<i64> = None;
    let mut to: Option<i64> = None;
    let mut passthrough: Vec<String> = Vec::new();
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--out" => {
                i += 1;
                let Some(s) = args.get(i) else {
                    eprintln!("--out needs FILE");
                    return ExitCode::from(2);
                };
                out = Some(PathBuf::from(s));
            }
            "--from" => {
                i += 1;
                let Some(s) = args.get(i) else {
                    eprintln!("--from needs N");
                    return ExitCode::from(2);
                };
                from = Some(match s.parse() {
                    Ok(n) => n,
                    Err(e) => {
                        eprintln!("--from parse: {e}");
                        return ExitCode::from(2);
                    }
                });
            }
            "--to" => {
                i += 1;
                let Some(s) = args.get(i) else {
                    eprintln!("--to needs N");
                    return ExitCode::from(2);
                };
                to = Some(match s.parse() {
                    Ok(n) => n,
                    Err(e) => {
                        eprintln!("--to parse: {e}");
                        return ExitCode::from(2);
                    }
                });
            }
            other => passthrough.push(other.to_string()),
        }
        i += 1;
    }
    let (Some(out), Some(from), Some(to)) = (out, from, to) else {
        eprintln!("--out, --from and --to are all required");
        eprintln!("{USAGE_LINE}");
        return ExitCode::from(2);
    };
    if to < from {
        eprintln!("--to ({to}) must be >= --from ({from})");
        return ExitCode::from(2);
    }
    let config = match parse_args(&passthrough) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("config error: {e}");
            return ExitCode::from(2);
        }
    };
    match tron_node::dump_blocks(&config, from, to, &out) {
        Ok(report) => {
            println!(
                "dump-blocks: written={} first={} last={}",
                report.written, report.first, report.last
            );
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("tron-node: dump-blocks failed: {e}");
            ExitCode::FAILURE
        }
    }
}

/// `tron-node bench-decode --blocks FILE [--count N]`
///
/// Decode-only microbenchmark: loads `--count` blocks (default 10,000) of the
/// length-prefixed corpus into memory, then times deserialize + per-tx contract
/// decode with no state, no RocksDB, no execution. Prints a single
/// machine-parseable line for `bench/decode/ours.sh` to scrape.
fn run_bench_decode(args: &[String]) -> ExitCode {
    const USAGE_LINE: &str = "usage: tron-node bench-decode --blocks FILE [--count N]";
    let mut blocks: Option<PathBuf> = None;
    let mut count: u64 = 10_000;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--blocks" => {
                i += 1;
                let Some(s) = args.get(i) else {
                    eprintln!("--blocks needs FILE");
                    return ExitCode::from(2);
                };
                blocks = Some(PathBuf::from(s));
            }
            "--count" => {
                i += 1;
                let Some(s) = args.get(i) else {
                    eprintln!("--count needs N");
                    return ExitCode::from(2);
                };
                count = match s.parse() {
                    Ok(n) => n,
                    Err(e) => {
                        eprintln!("--count parse: {e}");
                        return ExitCode::from(2);
                    }
                };
            }
            "-h" | "--help" => {
                println!("{USAGE_LINE}");
                return ExitCode::SUCCESS;
            }
            other => {
                eprintln!("bench-decode: unexpected argument: {other}");
                eprintln!("{USAGE_LINE}");
                return ExitCode::from(2);
            }
        }
        i += 1;
    }
    let Some(blocks) = blocks else {
        eprintln!("--blocks is required");
        eprintln!("{USAGE_LINE}");
        return ExitCode::from(2);
    };
    match tron_node::bench_decode(&blocks, count) {
        Ok(report) => {
            let bps = if report.elapsed_s > 0.0 {
                report.blocks as f64 / report.elapsed_s
            } else {
                0.0
            };
            let tps = if report.elapsed_s > 0.0 {
                report.txs as f64 / report.elapsed_s
            } else {
                0.0
            };
            // Machine-parseable final line for bench/decode/ours.sh.
            println!(
                "bench-decode: blocks={} txs={} elapsed_s={:.3} blocks_per_sec={:.1} txs_per_sec={:.1}",
                report.blocks, report.txs, report.elapsed_s, bps, tps
            );
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("tron-node: bench-decode failed: {e}");
            ExitCode::FAILURE
        }
    }
}

fn run_import_live(args: &[String]) -> ExitCode {
    let mut from: Option<PathBuf> = None;
    let mut secondary_cache: Option<PathBuf> = None;
    let mut force = false;
    let mut data_dir = PathBuf::from("./tron-data");
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--from" => {
                i += 1;
                from = Some(PathBuf::from(match args.get(i) {
                    Some(s) => s,
                    None => {
                        eprintln!("--from needs PATH");
                        return ExitCode::from(2);
                    }
                }));
            }
            "--secondary-cache" => {
                i += 1;
                secondary_cache = Some(PathBuf::from(match args.get(i) {
                    Some(s) => s,
                    None => {
                        eprintln!("--secondary-cache needs PATH");
                        return ExitCode::from(2);
                    }
                }));
            }
            "--force" => force = true,
            "--data-dir" => {
                i += 1;
                data_dir = PathBuf::from(match args.get(i) {
                    Some(s) => s,
                    None => {
                        eprintln!("--data-dir needs PATH");
                        return ExitCode::from(2);
                    }
                });
            }
            other => {
                eprintln!("unknown flag: {other}");
                eprintln!("usage: tron-node import-live --from PATH [--data-dir DIR] [--secondary-cache DIR] [--force]");
                return ExitCode::from(2);
            }
        }
        i += 1;
    }
    let Some(from) = from else {
        eprintln!("--from is required");
        return ExitCode::from(2);
    };
    match import_live(&from, &data_dir, secondary_cache.as_deref(), force) {
        Ok(report) => {
            println!("live import complete:");
            println!("  source (primary):       {from:?}");
            println!("  destination:            {data_dir:?}");
            println!("  stores imported:        {}", report.stores_imported);
            let mib = report.bytes_copied as f64 / (1024.0 * 1024.0);
            println!("  bytes streamed:         {:.2} MiB", mib);
            println!("  head block number:      {}", report.head_block_number);
            println!("  head block hash:        {}", report.head_block_hash_hex);
            println!("  solidified block:       {}", report.solidified_block_number);
            println!("  witnesses:              {}", report.witness_count);
            println!("  stores:                 {}", report.stores.join(", "));
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("tron-node: live-import failed: {e}");
            ExitCode::FAILURE
        }
    }
}

fn print_import_report(
    report: &tron_node::ImportReport,
    from: &std::path::Path,
    data_dir: &std::path::Path,
    mode: ImportMode,
) {
    println!("snapshot imported:");
    println!("  source:                 {from:?}");
    println!("  destination:            {data_dir:?}");
    println!("  mode:                   {mode:?}");
    println!("  stores imported:        {}", report.stores_imported);
    if report.bytes_copied > 0 {
        let mib = report.bytes_copied as f64 / (1024.0 * 1024.0);
        println!("  bytes copied:           {:.2} MiB", mib);
    }
    println!("  head block number:      {}", report.head_block_number);
    println!("  head block hash:        {}", report.head_block_hash_hex);
    println!("  solidified block:       {}", report.solidified_block_number);
    println!("  witnesses:              {}", report.witness_count);
    println!(
        "  stores:                 {}",
        report.stores.join(", ")
    );
    if report.consistency_warnings.is_empty() {
        println!("  consistency:            OK (head pointer matches block stores)");
    } else {
        eprintln!();
        eprintln!("  ⚠️  CROSS-STORE INCONSISTENCY — this snapshot will diverge from consensus:");
        for w in &report.consistency_warnings {
            eprintln!("      - {w}");
        }
        eprintln!(
            "  The stores were captured at different heights (typical of copying a LIVE node's\n  \
             db without stopping it first). Applying blocks on top of this base silently drifts\n  \
             account balances / resource weights. Re-import from a CONSISTENT snapshot: stop the\n  \
             source node before copying its db, or use its snapshot-export/checkpoint tooling."
        );
    }
}

/// `tron-node admin <subcommand>` — DB lifecycle commands.
///
/// Subcommands:
///   * `compact --data-dir DIR` — full RocksDB compaction of every
///     store under `DIR/db/`. The daemon must be stopped (RocksDB
///     holds an exclusive lock).
///   * `prune-before --data-dir DIR --before BLOCK` — drop block
///     bodies + their block_index entries for heights below
///     `BLOCK`. Account state (balances, contract code, storage)
///     is preserved. Idempotent.
///   * `db move --src PATH --dst PATH` — move a database directory
///     (rename in place; cross-filesystem moves return Io error).
///   * `db copy --src PATH --dst PATH` — recursive copy of a database
///     directory. Stop the node first — see also
///     `export-snapshot --checkpoint` for a live-safe alternative.
///   * `db root --data-dir DIR` — recompute the account-state-root over
///     the current AccountStore (+ per-contract storage roots if the
///     `storage-row` store is present). Mirrors java-tron's `DbRoot`.
fn run_admin(args: &[String]) -> ExitCode {
    let Some(sub) = args.first() else {
        eprintln!(
            "admin: missing subcommand. Try one of:\n  \
             admin compact       --data-dir DIR\n  \
             admin prune-before  --data-dir DIR --before BLOCK\n  \
             admin db move       --src PATH --dst PATH\n  \
             admin db copy       --src PATH --dst PATH\n  \
             admin db root       --data-dir DIR"
        );
        return ExitCode::from(2);
    };
    let rest = &args[1..];
    match sub.as_str() {
        "compact" => run_admin_compact(rest),
        "prune-before" => run_admin_prune_before(rest),
        "db" => run_admin_db(rest),
        other => {
            eprintln!("admin: unknown subcommand '{other}'");
            ExitCode::from(2)
        }
    }
}

fn run_admin_db(args: &[String]) -> ExitCode {
    let Some(sub) = args.first() else {
        eprintln!(
            "admin db: missing subcommand. Try:\n  \
             admin db move --src PATH --dst PATH\n  \
             admin db copy --src PATH --dst PATH\n  \
             admin db root --data-dir DIR\n  \
             admin db lite --src DIR --dst DIR [--recent-blocks N]"
        );
        return ExitCode::from(2);
    };
    let rest = &args[1..];
    match sub.as_str() {
        "move" => run_admin_db_move(rest),
        "copy" => run_admin_db_copy(rest),
        "root" => run_admin_db_root(rest),
        "lite" => run_admin_db_lite(rest),
        other => {
            eprintln!("admin db: unknown subcommand '{other}'");
            ExitCode::from(2)
        }
    }
}

fn run_admin_db_lite(args: &[String]) -> ExitCode {
    let mut src: Option<PathBuf> = None;
    let mut dst: Option<PathBuf> = None;
    let mut recent_blocks = tron_node::DEFAULT_LITE_RECENT_BLOCKS;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--src" => {
                i += 1;
                let Some(s) = args.get(i) else {
                    eprintln!("admin db lite: --src needs PATH");
                    return ExitCode::from(2);
                };
                src = Some(PathBuf::from(s));
            }
            "--dst" => {
                i += 1;
                let Some(s) = args.get(i) else {
                    eprintln!("admin db lite: --dst needs PATH");
                    return ExitCode::from(2);
                };
                dst = Some(PathBuf::from(s));
            }
            "--recent-blocks" => {
                i += 1;
                let Some(s) = args.get(i) else {
                    eprintln!("admin db lite: --recent-blocks needs N");
                    return ExitCode::from(2);
                };
                recent_blocks = match s.parse::<i64>() {
                    Ok(n) if n >= 1 => n,
                    _ => {
                        eprintln!("admin db lite: --recent-blocks needs a positive integer");
                        return ExitCode::from(2);
                    }
                };
            }
            other => {
                eprintln!("admin db lite: unknown flag '{other}'");
                return ExitCode::from(2);
            }
        }
        i += 1;
    }
    let src = match src {
        Some(s) => s,
        None => {
            eprintln!("admin db lite: --src DIR required");
            return ExitCode::from(2);
        }
    };
    let dst = match dst {
        Some(s) => s,
        None => {
            eprintln!("admin db lite: --dst DIR required");
            return ExitCode::from(2);
        }
    };
    match tron_node::db_lite(&src, &dst, recent_blocks) {
        Ok(r) => {
            println!(
                "lite snapshot written to {} (latest={}, kept blocks [{}, {}], dropped {})",
                dst.display(),
                r.latest_block,
                r.prune_below,
                r.latest_block,
                r.blocks_pruned
            );
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("admin db lite: {e}");
            ExitCode::FAILURE
        }
    }
}

fn run_admin_db_root(args: &[String]) -> ExitCode {
    let mut data_dir = PathBuf::from("./tron-data");
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--data-dir" => {
                i += 1;
                let Some(s) = args.get(i) else {
                    eprintln!("--data-dir needs DIR");
                    return ExitCode::from(2);
                };
                data_dir = PathBuf::from(s);
            }
            other => {
                eprintln!("admin db root: unknown flag '{other}'");
                return ExitCode::from(2);
            }
        }
        i += 1;
    }
    match tron_node::db_root(&data_dir) {
        Ok(root) => {
            println!("{}", hex::encode(root));
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("admin db root: {e}");
            ExitCode::FAILURE
        }
    }
}

fn parse_src_dst(args: &[String], context: &str) -> Result<(PathBuf, PathBuf), ExitCode> {
    let mut src: Option<PathBuf> = None;
    let mut dst: Option<PathBuf> = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--src" => {
                i += 1;
                let Some(s) = args.get(i) else {
                    eprintln!("{context}: --src needs PATH");
                    return Err(ExitCode::from(2));
                };
                src = Some(PathBuf::from(s));
            }
            "--dst" => {
                i += 1;
                let Some(s) = args.get(i) else {
                    eprintln!("{context}: --dst needs PATH");
                    return Err(ExitCode::from(2));
                };
                dst = Some(PathBuf::from(s));
            }
            other => {
                eprintln!("{context}: unknown flag '{other}'");
                return Err(ExitCode::from(2));
            }
        }
        i += 1;
    }
    let src = src.ok_or_else(|| {
        eprintln!("{context}: --src PATH required");
        ExitCode::from(2)
    })?;
    let dst = dst.ok_or_else(|| {
        eprintln!("{context}: --dst PATH required");
        ExitCode::from(2)
    })?;
    Ok((src, dst))
}

fn run_admin_db_move(args: &[String]) -> ExitCode {
    let (src, dst) = match parse_src_dst(args, "admin db move") {
        Ok(p) => p,
        Err(code) => return code,
    };
    match tron_node::db_move(&src, &dst) {
        Ok(()) => {
            println!("moved {} → {}", src.display(), dst.display());
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("admin db move: {e}");
            ExitCode::FAILURE
        }
    }
}

fn run_admin_db_copy(args: &[String]) -> ExitCode {
    let (src, dst) = match parse_src_dst(args, "admin db copy") {
        Ok(p) => p,
        Err(code) => return code,
    };
    match tron_node::db_copy(&src, &dst) {
        Ok(bytes) => {
            println!(
                "copied {} → {} ({bytes} bytes)",
                src.display(),
                dst.display()
            );
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("admin db copy: {e}");
            ExitCode::FAILURE
        }
    }
}

fn run_admin_compact(args: &[String]) -> ExitCode {
    let mut data_dir = PathBuf::from("./tron-data");
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--data-dir" => {
                i += 1;
                let Some(s) = args.get(i) else {
                    eprintln!("--data-dir needs DIR");
                    return ExitCode::from(2);
                };
                data_dir = PathBuf::from(s);
            }
            other => {
                eprintln!("admin compact: unknown flag '{other}'");
                return ExitCode::from(2);
            }
        }
        i += 1;
    }
    match tron_node::compact_all(&data_dir) {
        Ok(list) => {
            println!(
                "compacted {} store(s): {}",
                list.len(),
                list.join(", ")
            );
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("admin compact: {e}");
            ExitCode::FAILURE
        }
    }
}

fn run_admin_prune_before(args: &[String]) -> ExitCode {
    let mut data_dir = PathBuf::from("./tron-data");
    let mut before: Option<i64> = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--data-dir" => {
                i += 1;
                let Some(s) = args.get(i) else {
                    eprintln!("--data-dir needs DIR");
                    return ExitCode::from(2);
                };
                data_dir = PathBuf::from(s);
            }
            "--before" => {
                i += 1;
                let Some(s) = args.get(i) else {
                    eprintln!("--before needs BLOCK");
                    return ExitCode::from(2);
                };
                before = match s.parse() {
                    Ok(n) => Some(n),
                    Err(e) => {
                        eprintln!("--before parse: {e}");
                        return ExitCode::from(2);
                    }
                };
            }
            other => {
                eprintln!("admin prune-before: unknown flag '{other}'");
                return ExitCode::from(2);
            }
        }
        i += 1;
    }
    let Some(before) = before else {
        eprintln!("admin prune-before: --before BLOCK required");
        return ExitCode::from(2);
    };
    let stores = match OpenedStores::open(&data_dir) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("open storage: {e}");
            return ExitCode::FAILURE;
        }
    };
    match tron_node::prune_before(&stores, before) {
        Ok(pruned) => {
            println!("pruned {pruned} block(s) below height {before}");
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("admin prune-before: {e}");
            ExitCode::FAILURE
        }
    }
}

fn run_dump_state(args: &[String]) -> ExitCode {
    let config = match parse_args(args) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("config error: {e}");
            return ExitCode::from(2);
        }
    };
    let stores = match OpenedStores::open_configured(&config.data_dir, &config.storage) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("tron-node: open storage: {e}");
            return ExitCode::FAILURE;
        }
    };
    let snap = tron_node::snapshot(stores.dyn_props.clone(), stores.witnesses.clone());
    println!("{}", tron_node::snapshot_to_json(&snap));
    ExitCode::SUCCESS
}

/// Launch banner. Bold TRON-red only on a real terminal (so piped logs /
/// journald don't get ANSI escapes).
fn print_banner() {
    use std::io::IsTerminal;
    let (c, r) = if std::io::stderr().is_terminal() {
        ("\x1b[1;31m", "\x1b[0m")
    } else {
        ("", "")
    };
    eprint!("{c}");
    eprint!(
        r#"
▄▄▄█████▓ ██▀███   ▒█████   ███▄    █      ▄████  ▒█████   ▄▄▄▄    ██▓     ██▓ ███▄    █     ███▄    █  ▒█████  ▓█████▄ ▓█████
▓  ██▒ ▓▒▓██ ▒ ██▒▒██▒  ██▒ ██ ▀█   █     ██▒ ▀█▒▒██▒  ██▒▓█████▄ ▓██▒    ▓██▒ ██ ▀█   █     ██ ▀█   █ ▒██▒  ██▒▒██▀ ██▌▓█   ▀
▒ ▓██░ ▒░▓██ ░▄█ ▒▒██░  ██▒▓██  ▀█ ██▒   ▒██░▄▄▄░▒██░  ██▒▒██▒ ▄██▒██░    ▒██▒▓██  ▀█ ██▒   ▓██  ▀█ ██▒▒██░  ██▒░██   █▌▒███
░ ▓██▓ ░ ▒██▀▀█▄  ▒██   ██░▓██▒  ▐▌██▒   ░▓█  ██▓▒██   ██░▒██░█▀  ▒██░    ░██░▓██▒  ▐▌██▒   ▓██▒  ▐▌██▒▒██   ██░░▓█▄   ▌▒▓█  ▄
  ▒██▒ ░ ░██▓ ▒██▒░ ████▓▒░▒██░   ▓██░   ░▒▓███▀▒░ ████▓▒░░▓█  ▀█▓░██████▒░██░▒██░   ▓██░   ▒██░   ▓██░░ ████▓▒░░▒████▓ ░▒████▒
  ▒ ░░   ░ ▒▓ ░▒▓░░ ▒░▒░▒░ ░ ▒░   ▒ ▒     ░▒   ▒ ░ ▒░▒░▒░ ░▒▓███▀▒░ ▒░▓  ░░▓  ░ ▒░   ▒ ▒    ░ ▒░   ▒ ▒ ░ ▒░▒░▒░  ▒▒▓  ▒ ░░ ▒░ ░
    ░      ░▒ ░ ▒░  ░ ▒ ▒░ ░ ░░   ░ ▒░     ░   ░   ░ ▒ ▒░ ▒░▒   ░ ░ ░ ▒  ░ ▒ ░░ ░░   ░ ▒░   ░ ░░   ░ ▒░  ░ ▒ ▒░  ░ ▒  ▒  ░ ░  ░
  ░        ░░   ░ ░ ░ ░ ▒     ░   ░ ░    ░ ░   ░ ░ ░ ░ ▒   ░    ░   ░ ░    ▒ ░   ░   ░ ░       ░   ░ ░ ░ ░ ░ ▒   ░ ░  ░    ░
            ░         ░ ░           ░          ░     ░ ░   ░          ░  ░ ░           ░             ░     ░ ░     ░       ░  ░
                                                                ░                                                ░
"#
    );
    eprintln!("{r}");
    eprintln!("                                 https://github.com/gingerbreadfork/tron-goblin-node\n");
}

fn run_start(args: &[String]) -> ExitCode {
    print_banner();
    let config = match parse_args(args) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("config error: {e}");
            return ExitCode::from(2);
        }
    };

    // Thread pools are sized by fixed limits, not by the core count: the node
    // is bound by disk, and every extra thread costs memory.
    if let Err(e) = tron_node::runtime::apply_process_limits(&config.limits) {
        eprintln!("config error: {e}");
        return ExitCode::from(2);
    }
    let rt = match tron_node::runtime::build_tokio_runtime(&config.limits) {
        Ok(r) => r,
        Err(e) => {
            eprintln!("tokio runtime: {e}");
            return ExitCode::FAILURE;
        }
    };

    let shutdown = ShutdownSignal::new();
    let shutdown_sigint = shutdown.clone();
    rt.spawn(async move {
        let sig = wait_for_shutdown_signal().await;
        eprintln!("\ntron-node: {sig} received, shutting down");
        shutdown_sigint.shutdown();
    });

    // The link only lends the endpoints the node opens anyway; it holds no
    // state and is dropped with the runtime.
    if let Some(link) = config.uplink.clone() {
        let report: uplink::Report = std::sync::Arc::new(|line: &str| tracing::info!("{line}"));
        rt.spawn(uplink::dial_forever(link, report));
    }

    let result: Result<(), RunError> = rt.block_on(run(config, shutdown));
    // `run` already drained every durable-state task in its grace window, so
    // only non-durable network/sampler stragglers remain. Drop them outright
    // rather than polling them: `shutdown_timeout` keeps leftover tasks running
    // long enough to re-arm a timer against the closing runtime, panicking the
    // worker ("a Tokio 1.x context was found, but it is being shutdown");
    // dropping at the await point deregisters their timers cleanly.
    rt.shutdown_background();
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("tron-node: {e}");
            ExitCode::FAILURE
        }
    }
}

/// Block until the process receives a termination signal, returning its
/// name. Handles `SIGINT` (Ctrl-C) **and** `SIGTERM` — the signal
/// systemd / docker / k8s send to stop a service (F-01). Without SIGTERM,
/// those runtimes would kill the process before the graceful
/// `shutdown_timeout` drain + clean RocksDB flush could run.
#[cfg(unix)]
async fn wait_for_shutdown_signal() -> &'static str {
    use tokio::signal::unix::{signal, SignalKind};
    match signal(SignalKind::terminate()) {
        Ok(mut sigterm) => tokio::select! {
            _ = tokio::signal::ctrl_c() => "SIGINT",
            _ = sigterm.recv() => "SIGTERM",
        },
        Err(e) => {
            // Couldn't install the SIGTERM handler — fall back to Ctrl-C
            // only rather than failing to start.
            eprintln!("tron-node: failed to install SIGTERM handler ({e}); SIGINT only");
            let _ = tokio::signal::ctrl_c().await;
            "SIGINT"
        }
    }
}

#[cfg(not(unix))]
async fn wait_for_shutdown_signal() -> &'static str {
    let _ = tokio::signal::ctrl_c().await;
    "SIGINT"
}

fn run_init(args: &[String]) -> ExitCode {
    let config = match parse_args(args) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("config error: {e}");
            return ExitCode::from(2);
        }
    };
    // Disable all subsystems so `run()` does the genesis write and
    // exits as soon as shutdown fires. We do NOT pre-open the stores
    // here — that used to hold a RocksDB file lock across the
    // `block_on(run(...))` call, causing run()'s own open to fail
    // silently (the `let _ =` discards the error).
    let mut config = config;
    config.rpc.disabled = true;
    config.p2p.disabled = true;
    config.metrics.disabled = true;

    let shutdown = ShutdownSignal::new();
    let shutdown_clone = shutdown.clone();
    let rt = match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(r) => r,
        Err(e) => {
            eprintln!("tron-node: tokio runtime: {e}");
            return ExitCode::FAILURE;
        }
    };
    rt.spawn(async move {
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        shutdown_clone.shutdown();
    });
    match rt.block_on(run(config, shutdown)) {
        Ok(()) => {
            eprintln!("tron-node: init done");
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("tron-node: init failed: {e}");
            ExitCode::FAILURE
        }
    }
}

/// Per-line log timestamp, replacing tracing's verbose default
/// (`2026-06-11T08:31:53.427701Z`). Two modes:
/// * `Full` — `YYYY-MM-DD HH:MM:SS.mmm` (no `T`/`Z`/nanos) for the file sink and
///   non-TTY captures, which span multiple days and are kept for forensics.
/// * `Clock` — `HH:MM:SS` for an interactive terminal, where the date is
///   constant on screen and recorded in the daily log filename.
#[derive(Clone, Copy)]
enum LogTime {
    Full,
    Clock,
}

impl tracing_subscriber::fmt::time::FormatTime for LogTime {
    fn format_time(
        &self,
        w: &mut tracing_subscriber::fmt::format::Writer<'_>,
    ) -> std::fmt::Result {
        let ms = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_millis() as i64)
            .unwrap_or(0);
        match self {
            LogTime::Full => write!(w, "{}", tron_node::logfmt::log_timestamp(ms)),
            LogTime::Clock => write!(w, "{}", tron_node::logfmt::clock(ms)),
        }
    }
}

/// Initialize the `tracing` subscriber:
///
/// * `EnvFilter` reads `RUST_LOG` (e.g. `RUST_LOG=info,tron_node=debug`).
///   Defaults to `info` when unset so a flagless invocation emits the
///   key lifecycle lines without being noisy.
/// * `fmt::Layer` writes to stderr (so stdout stays clean for piped
///   subcommands like `dump-state`), with a compact UTC timestamp.
/// * **Color is auto-detected**: ANSI escapes are emitted ONLY when stderr is
///   a real terminal and `NO_COLOR` is unset (https://no-color.org). Tracing's
///   default emits ANSI unconditionally, which fills redirected logs (files,
///   `journald`, `tmux capture`) with `^[[2m…` escape soup — the main reason the
///   logs read as garbled when captured.
///
/// Called once at the top of `main()`. Safe to call before any
/// subcommand parsing — the subscriber is global.
/// Logs go to the terminal AND, by default, to a daily-rotated file — mirroring
/// java-tron's logback console+file setup, so a normal run is captured without
/// any shell redirection. The file lives at `<TRON_LOG_DIR>/tron-node.log`
/// (default `./logs/`, rotated daily → `tron-node.log.YYYY-MM-DD`) and is written
/// without ANSI color. Set `TRON_LOG_FILE=off` to disable the file sink.
///
/// Returns the appender's [`WorkerGuard`] (file writes are non-blocking); the
/// caller must keep it alive for the process lifetime or buffered lines are
/// dropped on exit. `None` when file logging is disabled.
#[must_use]
fn init_tracing() -> Option<tracing_appender::non_blocking::WorkerGuard> {
    use std::io::IsTerminal as _;
    use tracing_subscriber::{fmt, prelude::*, EnvFilter};
    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info"));
    // Full-screen dashboard modes paint an ANSI UI on stderr's tty; node logs
    // written there would interleave and clobber it, so keep them off stderr
    // (they still reach the daily file sink). Detected from argv because this
    // runs before CLI parsing.
    let dashboard_mode = std::env::args().any(|a| a == "--explore" || a == "--mempool");
    let is_tty = std::io::stderr().is_terminal();
    let ansi = is_tty && std::env::var_os("NO_COLOR").is_none();
    // Interactive terminal → compact `HH:MM:SS` (the date is constant on screen).
    // Redirected stderr (captures, `journald`) keeps the full dated timestamp.
    let stderr_layer = fmt::layer()
        .with_writer(std::io::stderr)
        .with_ansi(ansi)
        .with_timer(if is_tty { LogTime::Clock } else { LogTime::Full })
        .with_target(false);

    // Daily-rotated file sink (on by default, like java-tron). No ANSI in files.
    let file_disabled = std::env::var("TRON_LOG_FILE")
        .map(|v| matches!(v.as_str(), "off" | "0" | "false" | "no"))
        .unwrap_or(false);
    let (file_layer, guard) = if file_disabled {
        (None, None)
    } else {
        let dir = std::env::var("TRON_LOG_DIR").unwrap_or_else(|_| "logs".to_string());
        let _ = std::fs::create_dir_all(&dir);
        let appender = tracing_appender::rolling::daily(&dir, "tron-node.log");
        let (non_blocking, guard) = tracing_appender::non_blocking(appender);
        let layer = fmt::layer()
            .with_writer(non_blocking)
            .with_ansi(false)
            .with_timer(LogTime::Full)
            .with_target(false);
        (Some(layer), Some(guard))
    };

    let _ = tracing_subscriber::registry()
        .with(filter)
        // `Option<Layer>` is a no-op when `None`, dropping stderr output in
        // dashboard mode while leaving the file sink intact.
        .with(if dashboard_mode { None } else { Some(stderr_layer) })
        .with(file_layer)
        .try_init();
    guard
}

/// CLI flag parser. Returns a config built by:
///
/// 1. Starting from defaults.
/// 2. Overlaying `--config FILE` if supplied (TOML).
/// 3. Applying every other flag on top.
fn parse_args(args: &[String]) -> Result<NodeConfig, String> {
    let mut config = NodeConfig::default();
    let mut i = 0;
    let mut config_file: Option<PathBuf> = None;
    // First pass: find --config so we can layer its contents before
    // applying the rest.
    while i < args.len() {
        if args[i] == "--config" {
            i += 1;
            config_file = Some(PathBuf::from(
                args.get(i).ok_or("--config needs a path")?,
            ));
        }
        i += 1;
    }
    if let Some(path) = &config_file {
        config = NodeConfig::from_file(path).map_err(|e| e.to_string())?;
    } else {
        // No explicit --config: auto-load ./config.toml from the working
        // directory if it exists (the common operator expectation — otherwise
        // a present config silently does nothing and every setting falls back
        // to its default). Logged so it's never a surprise; pass --config to
        // point elsewhere. Later CLI flags (--data-dir, --peer, …) still
        // override whatever the file sets.
        let default_path = PathBuf::from("config.toml");
        if default_path.is_file() {
            config = NodeConfig::from_file(&default_path).map_err(|e| e.to_string())?;
            eprintln!(
                "tron-node: loaded ./config.toml (no --config given); pass --config to override"
            );
        }
    }

    // Second pass: apply every flag.
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--config" => {
                i += 1; // already consumed
            }
            "--data-dir" => {
                i += 1;
                config.data_dir =
                    PathBuf::from(args.get(i).ok_or("--data-dir needs a path")?);
            }
            "--rpc-port" => {
                i += 1;
                config.rpc.port = args
                    .get(i)
                    .ok_or("--rpc-port needs N")?
                    .parse()
                    .map_err(|e| format!("rpc-port: {e}"))?;
            }
            "--rpc-host" => {
                i += 1;
                config.rpc.host = args.get(i).ok_or("--rpc-host needs HOST")?.clone();
            }
            "--chain-id" => {
                i += 1;
                config.rpc.chain_id = args
                    .get(i)
                    .ok_or("--chain-id needs N")?
                    .parse()
                    .map_err(|e| format!("chain-id: {e}"))?;
            }
            "--peer" => {
                i += 1;
                config
                    .p2p
                    .peers
                    .push(args.get(i).ok_or("--peer needs HOST:PORT")?.clone());
            }
            "--max-blocks" => {
                i += 1;
                config.p2p.max_blocks = Some(
                    args.get(i)
                        .ok_or("--max-blocks needs N")?
                        .parse()
                        .map_err(|e| format!("max-blocks: {e}"))?,
                );
            }
            "--progress-log-interval" => {
                i += 1;
                config.p2p.progress_log_interval = args
                    .get(i)
                    .ok_or("--progress-log-interval needs N")?
                    .parse()
                    .map_err(|e| format!("progress-log-interval: {e}"))?;
            }
            "--no-rpc" => {
                config.rpc.disabled = true;
            }
            "--no-sync" => {
                config.p2p.disabled = true;
            }
            "--follow-tip" => {
                config.p2p.follow_tip = true;
            }
            "--explore" => {
                // Live mainnet dashboard. Takes no argument: the node discovers
                // the current tip over p2p (asks peers for their head) and
                // follows the live tail. `follow_tip` makes the drivers anchor
                // their locator at that head and advance as blocks arrive; the
                // single-peer fetch path is far more robust here than the
                // multi-peer fetch-pool (tuned for bulk catch-up, can wedge in
                // the stateless decode-only path). An explicit `--tip-test
                // NUM:HASH` may still be passed to pin the starting tip.
                config.p2p.explore = true;
                config.p2p.follow_tip = true;
                config.p2p.multi_peer_fetch = false;
            }
            "--mempool" => {
                // Live mempool dashboard. Same self-bootstrapping tip-follow as
                // `--explore` (so the node reaches the live tip and peers start
                // broadcasting pending txs to it), but the dashboard watches the
                // pending tx stream instead of confirmed blocks. Decode-only —
                // no execution, no state. An explicit `--tip-test NUM:HASH` may
                // still pin the starting tip.
                config.p2p.mempool = true;
                config.p2p.follow_tip = true;
                config.p2p.multi_peer_fetch = false;
            }
            "--mempool-json" => {
                // Optional JSONL feed of decoded pending txs. `-` writes to
                // stdout; any other value is a file path (append mode).
                i += 1;
                config.p2p.mempool_json =
                    Some(args.get(i).ok_or("--mempool-json needs PATH or -")?.clone());
            }
            "--metrics-port" => {
                i += 1;
                config.metrics.port = args
                    .get(i)
                    .ok_or("--metrics-port needs N")?
                    .parse()
                    .map_err(|e| format!("metrics-port: {e}"))?;
            }
            "--metrics-host" => {
                i += 1;
                config.metrics.host = args
                    .get(i)
                    .ok_or("--metrics-host needs HOST")?
                    .clone();
            }
            "--no-metrics" => {
                config.metrics.disabled = true;
            }
            "--no-http" => {
                config.http.disabled = true;
            }
            "--no-grpc" => {
                config.grpc.disabled = true;
            }
            "--tip-test" => {
                i += 1;
                let arg = args
                    .get(i)
                    .ok_or("--tip-test needs BLOCK_NUM:HEX_HASH")?;
                let (num_str, hash_str) = arg.split_once(':').ok_or_else(|| {
                    format!("--tip-test BLOCK_NUM:HEX_HASH (no `:` in {arg})")
                })?;
                let block_num: i64 = num_str
                    .parse()
                    .map_err(|e| format!("--tip-test block num: {e}"))?;
                if hash_str.len() != 64 {
                    return Err(format!(
                        "--tip-test hash must be 64 hex chars (got {})",
                        hash_str.len()
                    ));
                }
                hex::decode(hash_str)
                    .map_err(|e| format!("--tip-test hex hash: {e}"))?;
                config.p2p.tip_test = Some(tron_node::config::TipTestCheckpoint {
                    block_num,
                    block_id_hex: hash_str.to_string(),
                });
            }
            other => return Err(format!("unknown flag: {other}")),
        }
        i += 1;
    }
    Ok(config)
}
