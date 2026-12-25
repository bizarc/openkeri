//! Measures what a backup costs: `backup_cost fill <store> <megabytes>` makes a store of about
//! that size, in records of the sizes a service writes, and `backup_cost backup <store> <to>`
//! backs it up, with or without a writer at work (`busy`), and prints the time each took.

use std::time::Instant;

use openkeri::store::{Change, Store};
use openkeri_store::File;

fn record(n: u64, len: usize) -> Vec<u8> {
    // Bytes that do not repeat, so no layer below can fold them.
    let mut state = n.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1;
    (0..len)
        .map(|_| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state as u8
        })
        .collect()
}

fn main() -> openkeri::Result<()> {
    let arguments: Vec<String> = std::env::args().skip(1).collect();
    let arguments: Vec<&str> = arguments.iter().map(String::as_str).collect();
    match arguments.as_slice() {
        ["fill", store, megabytes] => {
            let target = megabytes.parse::<u64>().expect("megabytes") * 1024 * 1024;
            let mut file = File::open(store)?;
            let (mut written, mut n) = (0u64, 0u64);
            let began = Instant::now();
            while written < target {
                // An event of about 700 bytes with its signatures and receipts, 16 to a commit.
                let changes: Vec<Change> = (0..16)
                    .map(|_| {
                        n += 1;
                        let table = ["kel/events", "kel/receipts", "mailbox"][(n % 3) as usize];
                        let value = record(n, 700);
                        written += value.len() as u64 + 44;
                        Change::Put {
                            table: table.into(),
                            key: record(n, 44),
                            value,
                        }
                    })
                    .collect();
                file.apply(&changes)?;
            }
            println!("filled {n} records in {:?}", began.elapsed());
        }
        ["backup", store, to, rest @ ..] => {
            let file = File::open(store)?;
            let busy = rest.contains(&"busy");
            let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
            let writer = busy.then(|| {
                let (mut file, stop) = (file.clone(), stop.clone());
                std::thread::spawn(move || {
                    let (mut n, mut worst) = (u64::MAX / 2, std::time::Duration::ZERO);
                    let mut writes = 0u64;
                    while !stop.load(std::sync::atomic::Ordering::Relaxed) {
                        n += 1;
                        let began = Instant::now();
                        file.apply(&[Change::Put {
                            table: "kel/events".into(),
                            key: record(n, 44),
                            value: record(n, 700),
                        }])
                        .expect("a write");
                        worst = worst.max(began.elapsed());
                        writes += 1;
                        // A busy service: about 20 writes a second.
                        std::thread::sleep(std::time::Duration::from_millis(50));
                    }
                    (writes, worst)
                })
            });
            let began = Instant::now();
            let commits = match rest.contains(&"copy") {
                true => {
                    let (commits, held) = file.backup_by_copy(to)?;
                    println!("writes were held for {held:?}");
                    commits
                }
                false => file.backup(to)?,
            };
            let took = began.elapsed();
            stop.store(true, std::sync::atomic::Ordering::Relaxed);
            let size = |path: &str| std::fs::metadata(path).map(|m| m.len()).unwrap_or(0);
            println!(
                "backup of {} bytes at {commits} commits: {} bytes in {took:?}",
                size(store),
                size(to)
            );
            if let Some(writer) = writer {
                let (writes, worst) = writer.join().expect("the writer");
                println!("meanwhile {writes} writes, the slowest {worst:?}");
            }
        }
        ["copy", store, to] => {
            let began = Instant::now();
            std::fs::copy(store, to).expect("a copy");
            std::fs::File::open(to)
                .and_then(|f| f.sync_all())
                .expect("a sync");
            println!("plain copy in {:?}", began.elapsed());
        }
        ["open", store] => {
            let began = Instant::now();
            File::open(store)?;
            println!("opened in {:?}", began.elapsed());
        }
        _ => eprintln!("backup_cost fill|backup|copy|open"),
    }
    Ok(())
}
