//! Measures the two execution tiers on real modules.
//!
//! ```text
//! cargo run --release -p tinycloud-compute --example tier_bench -- \
//!     --worker target/release/tinycloud-compute-worker \
//!     --iters 200 --worker-iters 50 \
//!     geofence=geofence.wasm:geofence.input.json ...
//! ```
//!
//! Each `name=module.wasm:input.json` workload runs on three engine
//! variants: Pulley, Cranelift with the default guard-page memory layout, and
//! Cranelift with explicit bounds checks (no guard pages). For each it reports
//! compile time, serialized artifact size, load time, instantiate and run
//! latency percentiles, fuel used, and whether every run finished inside the
//! hosted Free ceilings. With `--worker`, it also measures end-to-end calls
//! through the `compute-worker` subprocess. A workload named `cpu` is also run
//! at several loop sizes to estimate fuel throughput.

use std::time::Instant;

use tinycloud_compute::limits::{ComputeLimits, FuelLimit};
use tinycloud_compute::runtime::{ComputeRuntime, ExecutionTier, RuntimeOptions};
use tinycloud_compute::worker::{WorkerRequest, WorkerSupervisor};

struct Variant {
    name: &'static str,
    tier: ExecutionTier,
    runtime: ComputeRuntime,
}

fn pct(sorted: &[f64], p: f64) -> f64 {
    if sorted.is_empty() {
        return f64::NAN;
    }
    let idx = ((sorted.len() as f64 - 1.0) * p).round() as usize;
    sorted[idx.min(sorted.len() - 1)]
}

fn sorted(mut v: Vec<f64>) -> Vec<f64> {
    v.sort_by(|a, b| a.total_cmp(b));
    v
}

fn measure_limits() -> ComputeLimits {
    // Free memory and I/O ceilings, with fuel and time lifted so the true
    // cost is visible.
    let mut l = ComputeLimits::FREE;
    l.max_fuel = FuelLimit::Metered(10_000_000_000);
    l.max_duration_ms = 60_000;
    l
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut args = std::env::args().skip(1);
    let mut worker = None;
    let mut iters = 100usize;
    let mut worker_iters = 30usize;
    let mut workloads = Vec::new();
    while let Some(a) = args.next() {
        match a.as_str() {
            "--worker" => worker = args.next(),
            "--iters" => iters = args.next().ok_or("--iters")?.parse()?,
            "--worker-iters" => worker_iters = args.next().ok_or("--worker-iters")?.parse()?,
            spec => {
                let (name, rest) = spec.split_once('=').ok_or("name=module:input")?;
                let (wasm, input) = rest.split_once(':').ok_or("name=module:input")?;
                workloads.push((name.to_owned(), std::fs::read(wasm)?, std::fs::read(input)?));
            }
        }
    }

    let variants = vec![
        Variant {
            name: "pulley",
            tier: ExecutionTier::Pulley,
            runtime: ComputeRuntime::new()?,
        },
        Variant {
            name: "cranelift",
            tier: ExecutionTier::Cranelift,
            runtime: ComputeRuntime::new()?,
        },
        Variant {
            name: "cranelift-bounds",
            tier: ExecutionTier::Cranelift,
            runtime: ComputeRuntime::with_options(RuntimeOptions {
                cranelift_explicit_bounds_checks: true,
                memory_reservation_bytes: ComputeLimits::FREE.max_memory_bytes,
                ..RuntimeOptions::default()
            })?,
        },
    ];

    let limits = measure_limits();
    let free = ComputeLimits::FREE;
    println!("| workload | variant | compile ms | artifact KiB | load ms | inst p50 ms | run p50 ms | run p95 ms | total p95 ms | max ms | fuel | Free ok | Free refusal |");
    println!("|---|---|---|---|---|---|---|---|---|---|---|---|---|");
    let mut json = Vec::new();
    for (name, wasm, input) in &workloads {
        for v in &variants {
            let t = Instant::now();
            let art = v.runtime.precompile(v.tier, wasm)?;
            let compile_ms = t.elapsed().as_secs_f64() * 1e3;
            let t = Instant::now();
            let f = v.runtime.load_precompiled(&art)?;
            let load_ms = t.elapsed().as_secs_f64() * 1e3;
            // warm-up
            let warm = v.runtime.execute(&f, input, &limits, 1_765_000_000)?;
            let mut inst = Vec::new();
            let mut run = Vec::new();
            let mut total = Vec::new();
            for _ in 0..iters {
                let r = v.runtime.execute(&f, input, &limits, 1_765_000_000)?;
                inst.push(r.instantiate_micros as f64 / 1e3);
                run.push(r.run_micros as f64 / 1e3);
                total.push((r.instantiate_micros + r.run_micros) as f64 / 1e3);
            }
            let mut free_ok = 0usize;
            let mut free_err = String::from("-");
            let free_runs = iters.min(50);
            for _ in 0..free_runs {
                match v.runtime.execute(&f, input, &free, 1_765_000_000) {
                    Ok(_) => free_ok += 1,
                    Err(e) => free_err = e.to_string(),
                }
            }
            let (inst, run, total) = (sorted(inst), sorted(run), sorted(total));
            println!(
                "| {name} | {} | {compile_ms:.0} | {} | {load_ms:.1} | {:.2} | {:.2} | {:.2} | {:.2} | {:.2} | {} | {free_ok}/{free_runs} | {free_err} |",
                v.name,
                art.as_bytes().len() / 1024,
                pct(&inst, 0.5),
                pct(&run, 0.5),
                pct(&run, 0.95),
                pct(&total, 0.95),
                total.last().copied().unwrap_or(f64::NAN),
                warm.fuel_consumed,
            );
            json.push(serde_json::json!({
                "workload": name, "variant": v.name, "compileMs": compile_ms,
                "artifactBytes": art.as_bytes().len(), "loadMs": load_ms,
                "instantiateP50Ms": pct(&inst, 0.5), "runP50Ms": pct(&run, 0.5),
                "runP95Ms": pct(&run, 0.95), "totalP50Ms": pct(&total, 0.5),
                "totalP95Ms": pct(&total, 0.95), "totalMaxMs": total.last(),
                "fuel": warm.fuel_consumed, "freeOk": free_ok, "freeRuns": free_runs, "freeRefusal": free_err,
                "outputBytes": warm.output.len(),
            }));
        }
    }

    // Fuel throughput on the CPU workload.
    if let Some((_, wasm, _)) = workloads.iter().find(|(n, _, _)| n == "cpu") {
        println!();
        println!("| variant | loop n | fuel | run ms (median of 5) | Mfuel/s |");
        println!("|---|---|---|---|---|");
        for v in &variants {
            let f = v.runtime.compile(v.tier, wasm)?;
            for n in [100_000u64, 300_000, 1_000_000] {
                let input = format!("{{\"seed\":7,\"n\":{n}}}");
                let mut runs = Vec::new();
                let mut fuel = 0;
                for _ in 0..5 {
                    let r = v.runtime.execute(&f, input.as_bytes(), &limits, 0)?;
                    fuel = r.fuel_consumed;
                    runs.push(r.run_micros as f64 / 1e3);
                }
                let ms = pct(&sorted(runs), 0.5);
                println!(
                    "| {} | {n} | {fuel} | {ms:.2} | {:.0} |",
                    v.name,
                    fuel as f64 / ms / 1e3
                );
                json.push(serde_json::json!({
                    "throughput": true, "variant": v.name, "n": n, "fuel": fuel,
                    "runMs": ms, "mfuelPerSec": fuel as f64 / ms / 1e3,
                }));
            }
        }
    }

    if let Some(worker) = worker {
        println!();
        println!("| workload | variant | worker wall p50 ms | p95 ms | max ms | load p50 ms | netns | ok |");
        println!("|---|---|---|---|---|---|---|---|");
        let sup = WorkerSupervisor::new(&worker, ["--network-isolation", "required"]);
        for (name, wasm, input) in &workloads {
            for v in variants.iter().take(2) {
                let art = v.runtime.precompile(v.tier, wasm)?;
                let req = WorkerRequest::new(&art, free, 1_765_000_000);
                let mut wall = Vec::new();
                let mut load = Vec::new();
                let mut ok = 0;
                let mut netns = false;
                for _ in 0..worker_iters {
                    let call = sup.run(&req, &art, input)?;
                    netns = call.response.isolation.network_namespace;
                    wall.push(call.wall_micros as f64 / 1e3);
                    if let tinycloud_compute::worker::WorkerOutcome::Completed {
                        load_micros, ..
                    } = call.response.outcome
                    {
                        ok += 1;
                        load.push(load_micros as f64 / 1e3);
                    }
                }
                let (wall, load) = (sorted(wall), sorted(load));
                println!(
                    "| {name} | {} | {:.2} | {:.2} | {:.2} | {:.2} | {netns} | {ok}/{worker_iters} |",
                    v.name,
                    pct(&wall, 0.5),
                    pct(&wall, 0.95),
                    wall.last().copied().unwrap_or(f64::NAN),
                    pct(&load, 0.5),
                );
                json.push(serde_json::json!({
                    "worker": true, "workload": name, "variant": v.name,
                    "wallP50Ms": pct(&wall, 0.5), "wallP95Ms": pct(&wall, 0.95),
                    "wallMaxMs": wall.last(), "loadP50Ms": pct(&load, 0.5),
                    "networkNamespace": netns, "ok": ok, "runs": worker_iters,
                }));
            }
        }
    }
    eprintln!("{}", serde_json::to_string(&json)?);
    Ok(())
}
