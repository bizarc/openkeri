//! `openkeri-stress`: load and soak for openkeri-serve's witness, watcher, registrar and
//! observer. Not published. See README.md beside this crate.

#![forbid(unsafe_code)]

mod judge;
mod services;
mod stats;
mod workload;

use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use serde_json::{json, Value};
use tokio::sync::Semaphore;

use judge::Bounds;
use services::Service;
use stats::{ms, Metrics};
use workload::{Places, Plan, Workload};

const USAGE: &str = "\
openkeri-stress: load and soak for openkeri-serve's witness, watcher, registrar and observer

  openkeri-stress run [options]
      Starts the services from openkeri-serve on this host (or uses those named by
      --external), drives traffic at a fixed rate, samples each service's memory and
      store, and judges the run. Exits 0 on a pass, 1 on a fail.

      --rate N            operations a second, over every kind (default 50)
      --duration D        how long: 90s, 10m, 1h, 7d (default 5m)
      --out DIR           where the report goes (default stress-<time>)
      --interval D        report interval (default 10s; 60s with --soak)
      --warmup F          the share of the run before memory and store are judged (0.25)
      --active N          live controllers at once (default 100)
      --events N          events a controller makes after its inception (default 8)
      --witnesses N       witnesses each controller names, all receipting (default 1)
      --issuers N         issuers, each with one registry (default 4)
      --concurrency N     operations running at once before one is dropped (default 512)
      --every S           seconds between the watcher's and observer's rounds (default 10)
      --mailbox F         share of events sent keripy's way, read from the mailbox (0.1)
      --setting K=JSON    a setting added to each service's configuration, such as
                          cache=100; with none, each service runs with its defaults
      --serve PATH        the openkeri-serve binary (default: beside this one)
      --external FILE     use the services named in FILE (from `configs`) instead
      --seed S            the seed of the issuers and the watch operator (default: time)
      --soak              start a stopped service again (it is still counted), and
                          report every minute
      --bound NAME=V      a bound of the judging (see `judge`)

  openkeri-stress configs --dir DIR [--host H] [--seed S] [--witnesses N] [--issuers N]
                          [--every S] [--serve PATH] [--setting K=JSON]
      Writes a configuration for each service, its keys, and DIR/external.json for
      `run --external`, for services run on a staging host.

  openkeri-stress judge DIR [--bound NAME=V]...
      Judges a run again from DIR/summary.json and DIR/samples.csv: possible during a
      soak, from what it has written so far.
";

fn duration(text: &str) -> Result<Duration, String> {
    let (number, unit) = text.split_at(text.trim_end_matches(char::is_alphabetic).len());
    let n: f64 = number
        .parse()
        .map_err(|_| format!("'{text}' is not a duration"))?;
    let seconds = match unit {
        "" | "s" => n,
        "m" => n * 60.0,
        "h" => n * 3600.0,
        "d" => n * 86400.0,
        _ => return Err(format!("'{text}' is not a duration")),
    };
    Ok(Duration::from_secs_f64(seconds))
}

struct Options {
    rate: f64,
    duration: Duration,
    out: PathBuf,
    interval: Option<Duration>,
    warmup: f64,
    active: usize,
    events: u32,
    witnesses: usize,
    issuers: usize,
    concurrency: usize,
    every: f64,
    mailbox: f64,
    settings: Value,
    serve: Option<PathBuf>,
    external: Option<PathBuf>,
    seed: Option<String>,
    soak: bool,
    bounds: Bounds,
    dir: Option<PathBuf>,
    host: String,
}

fn parse(arguments: &[String]) -> Result<Options, String> {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let mut o = Options {
        rate: 50.0,
        duration: Duration::from_secs(300),
        out: PathBuf::from(format!("stress-{now}")),
        interval: None,
        warmup: 0.25,
        active: 100,
        events: 8,
        witnesses: 1,
        issuers: 4,
        concurrency: 512,
        every: 10.0,
        mailbox: 0.1,
        settings: json!({}),
        serve: None,
        external: None,
        seed: None,
        soak: false,
        bounds: Bounds::default(),
        dir: None,
        host: "127.0.0.1".into(),
    };
    let mut i = 0;
    while i < arguments.len() {
        let flag = arguments[i].as_str();
        if flag == "--soak" {
            o.soak = true;
            i += 1;
            continue;
        }
        let value = arguments
            .get(i + 1)
            .ok_or(format!("{flag} needs a value"))?
            .as_str();
        let number = |v: &str| -> Result<f64, String> {
            v.parse()
                .map_err(|_| format!("{flag}: '{v}' is not a number"))
        };
        match flag {
            "--rate" => o.rate = number(value)?,
            "--duration" => o.duration = duration(value)?,
            "--out" => o.out = value.into(),
            "--interval" => o.interval = Some(duration(value)?),
            "--warmup" => o.warmup = number(value)?,
            "--active" => o.active = number(value)? as usize,
            "--events" => o.events = number(value)? as u32,
            "--witnesses" => o.witnesses = number(value)? as usize,
            "--issuers" => o.issuers = number(value)? as usize,
            "--concurrency" => o.concurrency = number(value)? as usize,
            "--every" => o.every = number(value)?,
            "--mailbox" => o.mailbox = number(value)?,
            "--setting" => {
                let (k, v) = value
                    .split_once('=')
                    .ok_or(format!("--setting {value} is not K=JSON"))?;
                let v: Value = serde_json::from_str(v).unwrap_or(Value::String(v.into()));
                o.settings[k] = v;
            }
            "--serve" => o.serve = Some(value.into()),
            "--external" => o.external = Some(value.into()),
            "--seed" => o.seed = Some(value.into()),
            "--bound" => o.bounds.set(value)?,
            "--dir" => o.dir = Some(value.into()),
            "--host" => o.host = value.into(),
            other => return Err(format!("{other} is not an option")),
        }
        i += 2;
    }
    if o.rate <= 0.0 || o.active == 0 || o.witnesses == 0 || o.issuers == 0 {
        return Err("the rate, --active, --witnesses and --issuers are above 0".into());
    }
    Ok(o)
}

fn serve_binary(o: &Options) -> Result<PathBuf, String> {
    if let Some(path) = &o.serve {
        return Ok(path.clone());
    }
    let me = std::env::current_exe().map_err(|e| e.to_string())?;
    let beside = me.with_file_name("openkeri-serve");
    if beside.exists() {
        Ok(beside)
    } else {
        Err(format!(
            "no openkeri-serve beside {}: build it (cargo build --release -p openkeri-serve) or give --serve",
            me.display()
        ))
    }
}

fn plan_of(o: &Options, seed: String) -> Plan {
    let run = format!(
        "{seed}/{}",
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0)
    );
    Plan {
        seed,
        run,
        witnesses: o.witnesses,
        issuers: o.issuers,
        active: o.active,
        events: o.events,
        mailbox_share: o.mailbox,
        rotations: 0.25,
        revocations: 0.25,
    }
}

fn default_seed() -> String {
    format!(
        "stress-{}",
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0)
    )
}

fn places_of(services: &[Service]) -> Result<Places, String> {
    let one = |kind: &str| {
        services
            .iter()
            .find(|s| s.kind == kind)
            .ok_or(format!("no {kind} among the services"))
    };
    let watcher = one("watcher")?;
    Ok(Places {
        witnesses: services
            .iter()
            .filter(|s| s.kind == "witness")
            .map(|s| {
                Ok((
                    s.id.clone()
                        .ok_or(format!("{} has no identifier", s.name))?,
                    s.url.clone(),
                ))
            })
            .collect::<Result<_, String>>()?,
        watcher: (
            watcher.id.clone().ok_or("the watcher has no identifier")?,
            watcher.url.clone(),
        ),
        registrar: one("registrar")?.url.clone(),
        observer: one("observer")?.url.clone(),
    })
}

/// What `configs` writes for a staging host.
fn configs(o: &Options) -> Result<(), String> {
    let dir = o.dir.clone().ok_or("configs needs --dir")?;
    std::fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
    let dir = dir.canonicalize().map_err(|e| e.to_string())?;
    let seed = o.seed.clone().unwrap_or_else(default_seed);
    let plan = plan_of(o, seed.clone());
    let serve = serve_binary(o)?;
    let services = services::configure(&serve, &dir, &plan, &o.host, o.every, &o.settings)?;
    let entries: Vec<Value> = services
        .iter()
        .map(|s| {
            let store = dir.join(&s.name).join("state.redb");
            services::entry(
                s,
                &store.display().to_string(),
                &format!("systemctl show -p MainPID --value openkeri-{}", s.name),
            )
        })
        .collect();
    let external = json!({
        "plan": { "seed": seed, "witnesses": o.witnesses, "issuers": o.issuers },
        "services": entries,
    });
    std::fs::write(
        dir.join("external.json"),
        serde_json::to_string_pretty(&external).expect("JSON"),
    )
    .map_err(|e| e.to_string())?;
    for s in &services {
        println!(
            "{}: openkeri-serve {} {}",
            s.name,
            s.kind,
            dir.join(&s.name).join("config.json").display()
        );
    }
    println!("{}", dir.join("external.json").display());
    Ok(())
}

/// One report row: the interval's counts, and each service sampled.
fn sample(
    services: &Arc<Mutex<Vec<Service>>>,
    metrics: &Metrics,
    started: Instant,
    restart: bool,
) -> (Vec<(String, f64)>, Vec<String>) {
    let interval = metrics.roll();
    let total = metrics.total();
    let latency = interval.all_latency();
    let mut row = vec![
        ("elapsed_s".to_string(), started.elapsed().as_secs_f64()),
        ("started".into(), interval.started as f64),
        ("dropped".into(), interval.dropped as f64),
        ("done".into(), interval.done() as f64),
        ("errors".into(), interval.errors() as f64),
        ("misses".into(), interval.misses() as f64),
        ("p50_ms".into(), ms(latency.quantile(0.5))),
        ("p99_ms".into(), ms(latency.quantile(0.99))),
        ("max_ms".into(), ms(latency.max())),
        ("kel_events".into(), total.kel_events as f64),
        ("tel_events".into(), total.tel_events as f64),
        ("bytes_written".into(), total.bytes as f64),
    ];
    // Each operation's 99th percentile, in a fixed set of columns.
    for name in workload::OPERATIONS {
        let p99 = interval
            .ops
            .get(name)
            .map_or(0.0, |op| ms(op.latency.quantile(0.99)));
        row.push((format!("p99_ms_{name}"), p99));
    }
    let mut notes = Vec::new();
    let mut services = services.lock().unwrap();
    for s in services.iter_mut() {
        if let Some(note) = s.check(restart) {
            notes.push(note);
        }
        let rss = s.rss_kib().map_or(-1.0, |v| v as f64);
        let store = s.store_bytes().map_or(-1.0, |v| v as f64);
        row.push((format!("rss_kib_{}", s.name), rss));
        row.push((format!("store_bytes_{}", s.name), store));
        row.push((format!("restarts_{}", s.name), s.restarts as f64));
    }
    (row, notes)
}

/// What the summary says of the run's settings, made once at its start.
fn base_summary(o: &Options, plan: &Plan, interval: f64) -> Value {
    json!({
        "target_rate": o.rate,
        "duration_s": o.duration.as_secs_f64(),
        "warmup": o.warmup,
        "interval_s": interval,
        "soak": o.soak,
        "plan": {
            "seed": plan.seed, "witnesses": plan.witnesses, "issuers": plan.issuers,
            "active": plan.active, "events": plan.events, "mailbox_share": plan.mailbox_share,
            "rotations": plan.rotations, "revocations": plan.revocations,
            "every_s": o.every, "concurrency": o.concurrency,
        },
        "service_settings": if o.external.is_some() { json!("external") } else { o.settings.clone() },
    })
}

/// The summary as it stands: the settings, the counts so far, the services and their restarts.
fn summary(
    base: &Value,
    metrics: &Metrics,
    services: &Arc<Mutex<Vec<Service>>>,
    ran: f64,
    convergence: &Value,
    notes: &[String],
) -> Value {
    let total = metrics.total();
    let ops: serde_json::Map<String, Value> = total
        .ops
        .iter()
        .map(|(name, op)| (name.to_string(), op.to_json()))
        .collect();
    let services = services.lock().unwrap();
    let mut summary = base.clone();
    let warmup = ran * base["warmup"].as_f64().unwrap_or(0.25);
    let more = json!({
        "ran_s": ran,
        "warmup_s": warmup,
        "totals": {
            "started": total.started, "dropped": total.dropped, "done": total.done(),
            "errors": total.errors(), "misses": total.misses(),
            "kel_events": total.kel_events, "tel_events": total.tel_events,
            "bytes_written": total.bytes,
            "p50_ms": ms(total.all_latency().quantile(0.5)),
            "p99_ms": ms(total.all_latency().quantile(0.99)),
            "max_ms": ms(total.all_latency().max()),
        },
        "ops": ops,
        "restarts": services.iter().map(|s| (s.name.clone(), json!(s.restarts))).collect::<serde_json::Map<_, _>>(),
        "service_notes": notes,
        "services": services.iter().map(|s| json!({"name": s.name, "kind": s.kind, "url": s.url, "id": s.id})).collect::<Vec<_>>(),
        "convergence": convergence,
        "errors_sample": metrics.errors(),
    });
    if let (Value::Object(into), Value::Object(from)) = (&mut summary, more) {
        into.extend(from);
    }
    summary
}

fn write_json(path: &Path, value: &Value) {
    let _ = std::fs::write(path, serde_json::to_string_pretty(value).expect("JSON"));
}

async fn run(o: Options) -> Result<bool, String> {
    std::fs::create_dir_all(&o.out).map_err(|e| format!("{}: {e}", o.out.display()))?;
    let out = o.out.canonicalize().map_err(|e| e.to_string())?;
    let interval = o.interval.unwrap_or(if o.soak {
        Duration::from_secs(60)
    } else {
        Duration::from_secs(10)
    });

    let (services, seed) = match &o.external {
        Some(file) => {
            let text = std::fs::read_to_string(file).map_err(|e| e.to_string())?;
            let value: Value = serde_json::from_str(&text).map_err(|e| e.to_string())?;
            let seed = o
                .seed
                .clone()
                .or(value["plan"]["seed"].as_str().map(String::from))
                .ok_or("--external needs the plan's seed, in the file or by --seed")?;
            (services::external(file)?, seed)
        }
        None => {
            let seed = o.seed.clone().unwrap_or_else(default_seed);
            let plan = plan_of(&o, seed.clone());
            let serve = serve_binary(&o)?;
            let mut services = services::configure(
                &serve,
                &out.join("services"),
                &plan,
                "127.0.0.1",
                o.every,
                &o.settings,
            )?;
            for s in services.iter_mut() {
                s.start()?;
            }
            (services, seed)
        }
    };
    let mut plan = plan_of(&o, seed);
    if let Some(file) = &o.external {
        plan.witnesses = services.iter().filter(|s| s.kind == "witness").count();
        if let Ok(text) = std::fs::read_to_string(file) {
            if let Ok(v) = serde_json::from_str::<Value>(&text) {
                if let Some(n) = v["plan"]["issuers"].as_u64() {
                    plan.issuers = n as usize;
                }
            }
        }
    }
    let places = places_of(&services)?;
    let services = Arc::new(Mutex::new(services));
    let metrics = Arc::new(Metrics::default());
    // The watcher and the observer hold a change after a round or two.
    let lag = Duration::from_secs_f64(o.every * 2.0 + 15.0);
    let outcome = drive(&o, &out, interval, plan, places, &services, &metrics, lag).await;
    for s in services.lock().unwrap().iter_mut() {
        s.stop();
    }
    outcome
}

#[allow(clippy::too_many_arguments)]
async fn drive(
    o: &Options,
    out: &Path,
    interval: Duration,
    plan: Plan,
    places: Places,
    services: &Arc<Mutex<Vec<Service>>>,
    metrics: &Arc<Metrics>,
    lag: Duration,
) -> Result<bool, String> {
    let mut workload = Workload::new(plan.clone(), places, metrics.clone(), lag).await?;
    workload.prepare().await?;
    let started = Instant::now();

    // The report: a row a interval, written as it comes, and the summary kept up to date.
    let mut csv = std::fs::File::create(out.join("samples.csv")).map_err(|e| e.to_string())?;
    let notes: Arc<Mutex<Vec<String>>> = Arc::default();
    let base = base_summary(o, &plan, interval.as_secs_f64());
    let reporter = {
        let (services, metrics, notes) = (services.clone(), metrics.clone(), notes.clone());
        let (soak, base, path) = (o.soak, base.clone(), out.join("summary.json"));
        tokio::spawn(async move {
            let mut header = false;
            let mut tick =
                tokio::time::interval_at(tokio::time::Instant::now() + interval, interval);
            loop {
                tick.tick().await;
                let (s, m) = (services.clone(), metrics.clone());
                let Ok((row, new)) =
                    tokio::task::spawn_blocking(move || sample(&s, &m, started, soak)).await
                else {
                    continue;
                };
                if !header {
                    let names: Vec<&str> = row.iter().map(|(k, _)| k.as_str()).collect();
                    let _ = writeln!(csv, "{}", names.join(","));
                    header = true;
                }
                let values: Vec<String> = row.iter().map(|(_, v)| format!("{v}")).collect();
                let _ = writeln!(csv, "{}", values.join(","));
                let _ = csv.flush();
                let get = |name: &str| row.iter().find(|(k, _)| k == name).map_or(0.0, |(_, v)| *v);
                let mut line = format!(
                    "[{:>8.0}s] started {:>6} dropped {} errors {} misses {} p50 {:.1}ms p99 {:.1}ms | kel {} tel {}",
                    get("elapsed_s"), get("started"), get("dropped"), get("errors"), get("misses"),
                    get("p50_ms"), get("p99_ms"), get("kel_events"), get("tel_events"),
                );
                for (k, v) in &row {
                    if let Some(name) = k.strip_prefix("rss_kib_") {
                        line += &format!(" | {name} {:.1}MiB", v / 1024.0);
                    }
                }
                println!("{line}");
                for note in &new {
                    println!("  service: {note}");
                }
                notes.lock().unwrap().extend(new);
                // Kept up to date, so that a soak can be judged while it runs.
                let running = json!({ "ok": false, "why": "the run has not ended" });
                let now = summary(
                    &base,
                    &metrics,
                    &services,
                    started.elapsed().as_secs_f64(),
                    &running,
                    &notes.lock().unwrap(),
                );
                write_json(&path, &now);
            }
        })
    };

    // The schedule: one operation each 1/rate seconds, from the mix. An operation that would
    // pass the concurrency is dropped and counted.
    let room = Arc::new(Semaphore::new(o.concurrency));
    let every = Duration::from_secs_f64(1.0 / o.rate);
    let mut tick = tokio::time::interval(every);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Burst);
    let end = started + o.duration;
    let interrupted = tokio::signal::ctrl_c();
    tokio::pin!(interrupted);
    loop {
        tokio::select! {
            _ = &mut interrupted => {
                println!("interrupted: the load stops and the run is judged");
                break;
            }
            at = tick.tick() => {
                if Instant::now() >= end {
                    break;
                }
                let scheduled = at.into_std();
                let name = workload.choose();
                match room.clone().try_acquire_owned() {
                    Ok(permit) => {
                        metrics.add(|c| c.started += 1);
                        let w = workload.clone();
                        tokio::spawn(async move {
                            w.run(name, scheduled).await;
                            drop(permit);
                        });
                    }
                    Err(_) => metrics.add(|c| c.dropped += 1),
                }
            }
        }
    }
    let ran = started.elapsed().as_secs_f64();
    // What is running finishes, within a minute.
    let _ = tokio::time::timeout(
        Duration::from_secs(60),
        room.acquire_many(o.concurrency as u32),
    )
    .await;
    println!(
        "the load stopped after {ran:.0}s; waiting for the watcher and the observer to catch up"
    );
    let convergence = workload
        .converge(Duration::from_secs_f64(o.every * 3.0 + 60.0))
        .await;
    println!("caught up: {convergence}");
    reporter.abort();
    let _ = reporter.await;
    // The last row, over what is left of the interval.
    let (row, new) = {
        let (s, m) = (services.clone(), metrics.clone());
        let soak = o.soak;
        tokio::task::spawn_blocking(move || sample(&s, &m, started, soak))
            .await
            .map_err(|e| e.to_string())?
    };
    notes.lock().unwrap().extend(new);
    let mut file = std::fs::OpenOptions::new()
        .append(true)
        .open(out.join("samples.csv"))
        .map_err(|e| e.to_string())?;
    let values: Vec<String> = row.iter().map(|(_, v)| format!("{v}")).collect();
    let _ = writeln!(file, "{}", values.join(","));
    drop(file);

    let mut summary = summary(
        &base,
        metrics,
        services,
        ran,
        &convergence,
        &notes.lock().unwrap(),
    );
    let samples = judge::read_samples(&out.join("samples.csv"))?;
    let verdict = judge::judge(&summary, &samples, &o.bounds);
    summary["verdict"] = verdict.clone();
    write_json(&out.join("summary.json"), &summary);
    print_verdict(&summary);
    println!("report: {}", out.display());
    Ok(verdict["pass"] == true)
}

fn print_verdict(summary: &Value) {
    let verdict = &summary["verdict"];
    println!("totals: {}", summary["totals"]);
    if let Some(ops) = summary["ops"].as_object() {
        for (name, op) in ops {
            println!("  {name:<18} {op}");
        }
    }
    for c in verdict["checks"].as_array().into_iter().flatten() {
        let mark = if c["pass"] == true { "pass" } else { "FAIL" };
        println!(
            "{mark}  {}: {}",
            c["check"].as_str().unwrap_or(""),
            c["found"]
        );
    }
    println!(
        "verdict: {}",
        if verdict["pass"] == true {
            "PASS"
        } else {
            "FAIL"
        }
    );
}

fn judge_again(dir: &Path, bounds: &Bounds) -> Result<bool, String> {
    let text = std::fs::read_to_string(dir.join("summary.json"))
        .map_err(|e| format!("{}: {e}", dir.join("summary.json").display()))?;
    let mut summary: Value = serde_json::from_str(&text).map_err(|e| e.to_string())?;
    let samples = judge::read_samples(&dir.join("samples.csv"))?;
    // A run that has not ended has not checked that the followers caught up: that check
    // fails until it has.
    let verdict = judge::judge(&summary, &samples, bounds);
    summary["verdict"] = verdict.clone();
    print_verdict(&summary);
    Ok(verdict["pass"] == true)
}

#[tokio::main]
async fn main() -> ExitCode {
    let arguments: Vec<String> = std::env::args().skip(1).collect();
    let outcome = match arguments.first().map(String::as_str) {
        Some("run") => match parse(&arguments[1..]) {
            Ok(o) => run(o).await,
            Err(e) => Err(e),
        },
        Some("configs") => parse(&arguments[1..]).and_then(|o| configs(&o).map(|()| true)),
        Some("judge") => match arguments.get(1) {
            Some(dir) => {
                parse(&arguments[2..]).and_then(|o| judge_again(Path::new(dir), &o.bounds))
            }
            None => Err("judge needs the run's directory".into()),
        },
        Some("help" | "--help" | "-h") => {
            print!("{USAGE}");
            return ExitCode::SUCCESS;
        }
        _ => {
            eprint!("{USAGE}");
            return ExitCode::from(2);
        }
    };
    match outcome {
        Ok(true) => ExitCode::SUCCESS,
        Ok(false) => ExitCode::from(1),
        Err(e) => {
            eprintln!("openkeri-stress: {e}");
            ExitCode::from(2)
        }
    }
}
