//! The microbenchmarks. Each one works on generated data in a private temporary directory, and checks
//! its result, so that a benchmark that stops doing its work fails instead of getting faster.
//!
//! Change `workload` whenever the work of an iteration changes: old baselines are then not compared.

use std::fmt::Write as _;
use std::fs;
use std::hint::black_box;
use std::path::{Path, PathBuf};

use deja_core::{
    DEFAULT_FLOW_SCHEMA_VERSION, LookupResult, WalkIdentity, WalkOrigin, assertions_sha256,
    collect_flow_closure, fingerprint_tree,
};
use deja_flow::{CompiledSelector, Selector, UiNode, UiRect};
use deja_store::{
    RecordValidationInput, SqliteStoreOptions, SqliteWalkStore, UpsertWalkInput, now_iso8601,
};
use tokio_util::sync::CancellationToken;

use super::{BenchError, BenchResult, MemoryProbe, Sampling};

const TREE_DIRS: usize = 8;
const TREE_FILES_PER_DIR: usize = 16;
const TREE_FILE_BYTES: usize = 16 * 1024;
const SUBFLOWS: usize = 8;
const WALKS: usize = 1000;
/// Shares no factor with [`WALKS`], so the walks take turns.
const WALK_STRIDE: usize = 389;
const NODES: usize = 2048;

/// A private directory that is deleted on drop.
struct Scratch(PathBuf);

impl Scratch {
    fn new() -> std::io::Result<Self> {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        let dir = fs::canonicalize(std::env::temp_dir())?
            .join(format!("deja-bench-{}-{nanos:x}", std::process::id()));
        let mut builder = fs::DirBuilder::new();
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt as _;
            builder.mode(0o700);
        }
        builder.create(&dir)?;
        Ok(Self(dir))
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

pub(super) fn run_all(
    sampling: Sampling,
    cancel: &CancellationToken,
    memory: &mut MemoryProbe,
) -> Result<Vec<BenchResult>, BenchError> {
    let scratch = Scratch::new()
        .map_err(|e| BenchError::failed("cannot create a temporary directory")(&e))?;
    let root = scratch.0.as_path();
    let mut results = Vec::with_capacity(5);
    let mut add = |name: &str, workload: String, samples: Vec<f64>| {
        memory.sample();
        BenchResult::new(name.to_string(), workload, &samples).map(|r| results.push(r))
    };

    write_build_tree(root).map_err(|e| BenchError::failed("cannot write the build tree")(&e))?;
    let store = open_store(root)?;
    let tree = format!(
        "{} files of {} KiB",
        TREE_DIRS * TREE_FILES_PER_DIR,
        TREE_FILE_BYTES / 1024
    );
    let (cold, digest) = fingerprint_cold(root, sampling, cancel)?;
    add("fingerprint_tree_cold", tree.clone(), cold)?;
    let cached = fingerprint_cached(root, &store, &digest, sampling, cancel)?;
    add("fingerprint_tree_cached", tree, cached)?;

    let closure = yaml_closure(root, sampling, cancel)?;
    add(
        "yaml_closure_sha256",
        format!("main flow and {SUBFLOWS} subflows"),
        closure,
    )?;

    let walks = store_walks(root, &store, sampling, cancel)?;
    add(
        "store_1000_walks_lookup_upsert",
        format!("1 lookup and 1 upsert among {WALKS} walks"),
        walks,
    )?;

    let selectors = selector_match(sampling, cancel)?;
    add(
        "selector_match_2048_nodes",
        format!("compile and match 4 selectors on {NODES} nodes"),
        selectors,
    )?;
    Ok(results)
}

fn write_build_tree(root: &Path) -> std::io::Result<()> {
    let mut contents = vec![0u8; TREE_FILE_BYTES];
    for dir in 0..TREE_DIRS {
        let path = root.join(format!("Bench.app/dir{dir}"));
        fs::create_dir_all(&path)?;
        for file in 0..TREE_FILES_PER_DIR {
            for (i, byte) in contents.iter_mut().enumerate() {
                *byte = (i * 31 + dir * 17 + file) as u8;
            }
            fs::write(path.join(format!("asset{file}.bin")), &contents)?;
        }
    }
    Ok(())
}

/// Reads and hashes every file. The operating system has them in its cache.
fn fingerprint_cold(
    root: &Path,
    sampling: Sampling,
    cancel: &CancellationToken,
) -> Result<(Vec<f64>, String), BenchError> {
    let mut digest = String::new();
    let samples = sampling.measure(50, cancel, |_| {
        digest = fingerprint_tree(root, Path::new("Bench.app"), "bench")
            .map_err(|e| BenchError::failed("fingerprint")(&e))?;
        Ok(())
    })?;
    Ok((samples, digest))
}

/// What `deja run` does for an unchanged build: compare the stats of every file with the store.
fn fingerprint_cached(
    root: &Path,
    store: &SqliteWalkStore,
    digest: &str,
    sampling: Sampling,
    cancel: &CancellationToken,
) -> Result<Vec<f64>, BenchError> {
    let lookup = || {
        store
            .fingerprint_with_cache(root, Path::new("Bench.app"), "bench")
            .map_err(|e| BenchError::failed("fingerprint cache")(&e))
    };
    lookup()?;
    sampling.measure(200, cancel, |_| {
        let result = lookup()?;
        // Without inode numbers the cache never hits, and always hashes again.
        if (cfg!(unix) && !result.cache_hit) || result.digest != digest {
            return Err(BenchError::Failed(
                "the fingerprint cache did not return the digest of the unchanged build tree"
                    .to_string(),
            ));
        }
        Ok(())
    })
}

fn yaml_closure(
    root: &Path,
    sampling: Sampling,
    cancel: &CancellationToken,
) -> Result<Vec<f64>, BenchError> {
    let mut main = "appId: dev.deja.bench\n---\n- launchApp\n".to_string();
    let write = |name: &str, text: &str| {
        fs::write(root.join("flows").join(name), text)
            .map_err(|e| BenchError::failed("cannot write the flows")(&e))
    };
    fs::create_dir_all(root.join("flows"))
        .map_err(|e| BenchError::failed("cannot write the flows")(&e))?;
    for flow in 0..SUBFLOWS {
        let _ = writeln!(main, "- runFlow: sub{flow}.yaml");
        let mut sub = "appId: dev.deja.bench\n---\n".to_string();
        for step in 0..10 {
            let _ = write!(
                sub,
                "- tapOn:\n    id: \"button_{flow}_{step}\"\n- inputText: \"text {step}\"\n\
                 - assertVisible: \"Result {flow} {step}\"\n"
            );
        }
        write(&format!("sub{flow}.yaml"), &sub)?;
    }
    main.push_str("- assertVisible: \"Done\"\n");
    write("main.yaml", &main)?;

    let mut first: Option<(String, String)> = None;
    sampling.measure(100, cancel, |_| {
        let failed = BenchError::failed("flow closure");
        let closure =
            collect_flow_closure(root, Path::new("flows/main.yaml")).map_err(|e| failed(&e))?;
        let assertions = assertions_sha256(&closure).map_err(|e| failed(&e))?;
        let files = closure.files.len();
        let hashes = (closure.sha256, assertions);
        if files != SUBFLOWS + 1 || first.get_or_insert_with(|| hashes.clone()) != &hashes {
            return Err(failed(&"the result changed between two iterations"));
        }
        Ok(())
    })
}

fn open_store(root: &Path) -> Result<SqliteWalkStore, BenchError> {
    SqliteWalkStore::open_writable(SqliteStoreOptions::new(root))
        .map_err(|e| BenchError::failed("cannot open the store")(&e))
}

fn store_walks(
    root: &Path,
    store: &SqliteWalkStore,
    sampling: Sampling,
    cancel: &CancellationToken,
) -> Result<Vec<f64>, BenchError> {
    let failed = BenchError::failed("store");
    // A lookup also verifies the stored flow file. All walks share one.
    let flows = root.join(".deja/flows");
    fs::create_dir_all(&flows).map_err(|e| failed(&e))?;
    fs::write(
        flows.join("bench.yaml"),
        "appId: dev.deja.bench\n---\n- launchApp\n- assertVisible: Done\n",
    )
    .map_err(|e| failed(&e))?;
    let flow_sha256 = deja_core::fingerprint_file(root, Path::new(".deja/flows/bench.yaml"))
        .map_err(|e| failed(&e))?;

    let at = now_iso8601();
    let input = |walk: usize| UpsertWalkInput {
        identity: WalkIdentity {
            goal: format!("bench goal {walk}"),
            app_id: "dev.deja.bench".to_string(),
            platform: "ios".to_string(),
            flow_schema_version: DEFAULT_FLOW_SCHEMA_VERSION.to_string(),
            build_fingerprint: "a".repeat(64),
            adapter: None,
            browser: None,
        },
        flow_path: ".deja/flows/bench.yaml".to_string(),
        flow_sha256: flow_sha256.clone(),
        subflow_files: None,
        legacy_closure: false,
        closure_sha256: None,
        validation: RecordValidationInput::new(true, at.clone())
            .with_origin(WalkOrigin::Remember)
            .with_duration_ms(1000),
        exploration: None,
        repair_history: None,
    };
    for walk in 0..WALKS {
        if cancel.is_cancelled() {
            return Err(BenchError::Cancelled);
        }
        store.upsert_walk(&input(walk)).map_err(|e| failed(&e))?;
    }
    sampling.measure(200, cancel, |i| {
        let input = input(i as usize * WALK_STRIDE % WALKS);
        match store.lookup(&input.identity).map_err(|e| failed(&e))? {
            LookupResult::Hit(hit) if hit.walk.goal == input.identity.goal => {}
            other => return Err(failed(&format!("expected a hit, got {other:?}"))),
        }
        store.upsert_walk(&input).map_err(|e| failed(&e))?;
        Ok(())
    })
}

/// A list screen: rows of eight nodes, each a cell with labels and buttons in it.
fn synthetic_nodes() -> Vec<UiNode> {
    (0..NODES)
        .map(|index| {
            let (row, column) = (index / 8, index % 8);
            let is_cell = column == 0;
            UiNode {
                index,
                parent_index: (!is_cell).then_some(row * 8),
                depth: if is_cell { 1 } else { 2 },
                element_type: if is_cell { "cell" } else { "button" }.to_string(),
                identifier: format!("row_{row}_item_{column}"),
                label: format!("Row {row} item {column}"),
                hittable: true,
                frame: if is_cell {
                    UiRect::new(0.0, row as f64 * 44.0, 400.0, 44.0)
                } else {
                    UiRect::new(column as f64 * 50.0, row as f64 * 44.0, 48.0, 44.0)
                },
                ..UiNode::default()
            }
        })
        .collect()
}

fn selector_match(sampling: Sampling, cancel: &CancellationToken) -> Result<Vec<f64>, BenchError> {
    let nodes = synthetic_nodes();
    let last = NODES / 8 - 1;
    let cases = [
        // The last node, the only match.
        (Selector::by_id(format!("row_{last}_item_7")), 1),
        (Selector::by_text(format!("Row {last} item [1-7]")), 7),
        (Selector::by_text("Not on this screen"), 0),
        (
            Selector {
                child_of: Some(Box::new(Selector::by_id(format!("row_{last}_item_0")))),
                ..Selector::by_text(".*item 3")
            },
            1,
        ),
    ];
    sampling.measure(100, cancel, |_| {
        for (selector, expected) in &cases {
            let compiled = CompiledSelector::compile(selector)
                .map_err(|e| BenchError::failed("selector")(&e))?;
            let found = black_box(compiled.match_all_including_offscreen(&nodes)).len();
            if found != *expected {
                return Err(BenchError::Failed(format!(
                    "selector {} matched {found} nodes instead of {expected}",
                    selector.describe()
                )));
            }
        }
        Ok(())
    })
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;

    #[test]
    fn every_benchmark_runs_and_the_temporary_directory_goes_away() {
        let sampling = Sampling {
            iterations: Some(1),
            time_cap: Duration::ZERO,
        };
        let cancel = CancellationToken::new();
        let results = run_all(sampling, &cancel, &mut MemoryProbe::default()).unwrap();
        let names: Vec<_> = results.iter().map(|r| r.name.as_str()).collect();
        assert_eq!(
            names,
            [
                "fingerprint_tree_cold",
                "fingerprint_tree_cached",
                "yaml_closure_sha256",
                "store_1000_walks_lookup_upsert",
                "selector_match_2048_nodes"
            ]
        );
        assert!(results.iter().all(|r| r.iterations == 1 && r.min_ms > 0.0));

        let scratch = Scratch::new().unwrap();
        let path = scratch.0.clone();
        assert!(path.is_dir());
        drop(scratch);
        assert!(!path.exists());
    }

    #[test]
    fn walks_take_turns() {
        let seen: std::collections::BTreeSet<_> =
            (0..WALKS).map(|i| i * WALK_STRIDE % WALKS).collect();
        assert_eq!(seen.len(), WALKS);
    }
}
