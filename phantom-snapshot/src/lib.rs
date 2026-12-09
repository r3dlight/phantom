//! Repository history snapshot + behavioural signals.
//!
//! Shells out to `git log` to enumerate every non-merge commit reachable from
//! all refs and computes per-contributor aggregates in memory. On request
//! (`Options::db_path`) the ingested history is also written to a SQLite
//! database for ad-hoc queries; nothing is written otherwise. v0.x exposes one behavioural signal — **build-system
//! attraction**: the fraction of a contributor's commits that touch
//! `configure.ac`, `*.m4`, `*.am`, `build.rs`, `CMakeLists.txt`, `Makefile`, or
//! a GitHub Actions workflow. The XZ Utils attacker (JiaT75) had a
//! disproportionate share of commits in `m4/` and the build glue. Calibration
//! per project (planned) will refine the threshold.
//!
//! In the AI-assisted era this remains useful: an agent does not gravitate to
//! build-system files on its own, so the signal is largely AI-immune.

use anyhow::{Context, Result, anyhow, bail};
use phantom_core::{Finding, Location, Severity};
use rusqlite::{Connection, params};
use serde::Serialize;
use serde_json::json;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

pub const DETECTOR: &str = "snapshot";

/// Floor applied to MAD when computing z-scores so that a tightly-clustered
/// distribution does not turn small absolute deviations into spurious huge
/// outliers. Expressed in raw build-attraction units (0.02 = 2 percentage
/// points).
const MAD_FLOOR: f64 = 0.02;

/// Below this MAD value the distribution is considered degenerate (essentially
/// every eligible contributor has the same build-attraction), and relative
/// scoring is skipped in favour of the absolute fallback.
const MIN_MAD_FOR_RELATIVE: f64 = 1e-9;

/// Minimum eligible-contributor count under which Auto mode falls back to
/// absolute scoring. Below 3 there is not enough sample to estimate a useful
/// median + MAD.
const MIN_ELIGIBLE_FOR_RELATIVE: usize = 3;

#[derive(Debug, Clone)]
pub struct CommitRecord {
    pub sha: String,
    pub author_name: String,
    pub author_email: String,
    pub committer_email: String,
    pub iso_time: String,
    pub files: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ContributorStats {
    pub author_email: String,
    pub author_name: String,
    pub n_commits: u64,
    pub n_build_commits: u64,
    /// Commits where every touched file is a build-system file. A high ratio of
    /// build-only commits to build-touching commits is structurally different
    /// from a maintainer who fixes build issues alongside code changes.
    pub n_build_only_commits: u64,
    pub build_attraction: f64,
    /// `n_build_only_commits / n_build_commits`, or 0.0 when `n_build_commits == 0`.
    pub build_only_ratio: f64,
    pub first_seen: String,
    pub last_seen: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct SnapshotReport {
    pub repo: String,
    /// Where the SQLite copy of the history was written, if one was asked for.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub db_path: Option<String>,
    pub total_commits: u64,
    pub total_contributors: usize,
    pub contributors: Vec<ContributorStats>,
}

/// Strategy used to convert per-contributor build-attraction into severity.
///
/// * `Auto` (default) prefers the relative regime: a contributor is judged
///   against the rest of *this* repository's distribution. It silently falls
///   back to the absolute regime when the distribution is too small or too
///   uniform to compute a meaningful median + MAD.
/// * `Relative` forces the relative regime (still falls back when MAD is zero,
///   to avoid dividing by zero).
/// * `Absolute` reproduces the v0.1 behaviour: contributors are flagged purely
///   on the `medium_attraction_pct` / `high_attraction_pct` thresholds.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum ScoringMode {
    #[default]
    Auto,
    Relative,
    Absolute,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Regime {
    Relative,
    Absolute,
}

impl Regime {
    fn as_str(self) -> &'static str {
        match self {
            Regime::Relative => "relative",
            Regime::Absolute => "absolute",
        }
    }
}

pub struct Options {
    /// Also write the ingested history to a SQLite database at this path.
    /// `None` (the default) writes nothing: the audited repository is left
    /// untouched.
    pub db_path: Option<PathBuf>,
    /// Minimum number of commits before a contributor's build-attraction is
    /// reported as a finding (suppresses noise from drive-by contributors).
    pub min_commits_for_finding: u64,
    /// Build-attraction thresholds for finding severities (used in Absolute
    /// mode and as fallback when relative scoring is unavailable).
    pub medium_attraction_pct: f64,
    pub high_attraction_pct: f64,
    /// Shape filter: minimum `build_only_ratio` for a contributor to surface as
    /// a finding. A maintainer who routinely mixes code with build-system
    /// changes will sit below this threshold; a contributor whose
    /// build-touching commits are predominantly build-only sits above it. The
    /// default (0.6) was chosen to suppress legitimate build-system maintainers
    /// while preserving the JiaT75-style profile.
    pub min_build_only_ratio: f64,

    /// Scoring strategy. See [`ScoringMode`].
    pub mode: ScoringMode,
    /// In the relative regime, the absolute build-attraction below which a
    /// contributor is never flagged regardless of z-score. Avoids surfacing
    /// "outliers" in repos where everyone has near-zero build-attraction.
    pub relative_attraction_floor: f64,
    /// In the relative regime, z-score above which a contributor is flagged
    /// Medium (1 MAD-unit = MAD, floored at `MAD_FLOOR` to avoid explosions on
    /// near-uniform distributions).
    pub medium_z: f64,
    /// In the relative regime, z-score above which a contributor is flagged High.
    pub high_z: f64,
}

impl Default for Options {
    fn default() -> Self {
        Self {
            db_path: None,
            min_commits_for_finding: 10,
            medium_attraction_pct: 0.25,
            high_attraction_pct: 0.50,
            min_build_only_ratio: 0.6,
            mode: ScoringMode::Auto,
            relative_attraction_floor: 0.15,
            medium_z: 3.0,
            high_z: 5.0,
        }
    }
}

/// Read the repo's history and return a summary report.
pub fn snapshot(repo: &Path, opts: Options) -> Result<SnapshotReport> {
    if !repo.join(".git").exists() && !repo.join("HEAD").exists() {
        bail!("`{}` does not look like a git repository", repo.display());
    }

    let commits = run_git_log(repo)?;
    if let Some(db_path) = &opts.db_path {
        write_db(db_path, &commits)?;
    }

    let contributors = aggregate_contributors(&commits);
    Ok(SnapshotReport {
        repo: repo.display().to_string(),
        db_path: opts.db_path.as_ref().map(|p| p.display().to_string()),
        total_commits: commits.len() as u64,
        total_contributors: contributors.len(),
        contributors,
    })
}

/// Write the ingested history to a SQLite database at `db_path`.
///
/// An existing file is only reused if it is empty or a previous snapshot
/// database (its tables are then replaced). Anything else is left alone and
/// reported as an error: `--db` must never destroy an unrelated file.
fn write_db(db_path: &Path, commits: &[CommitRecord]) -> Result<()> {
    if let Some(parent) = db_path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)
                .with_context(|| format!("creating {}", parent.display()))?;
        }
    }
    let existing = std::fs::metadata(db_path)
        .map(|m| m.len() > 0)
        .unwrap_or(false);

    let conn = Connection::open(db_path)
        .with_context(|| format!("opening sqlite at {}", db_path.display()))?;
    if existing {
        let ours = conn
            .query_row(
                "SELECT COUNT(*) FROM sqlite_master \
                 WHERE type = 'table' AND name IN ('commits', 'commit_files')",
                [],
                |row| row.get::<_, i64>(0),
            )
            .map(|n| n == 2)
            .unwrap_or(false);
        if !ours {
            bail!(
                "`{}` already exists and is not a phantom snapshot database; \
                 refusing to overwrite it",
                db_path.display()
            );
        }
        conn.execute_batch("DROP TABLE commit_files; DROP TABLE commits;")
            .context("clearing previous snapshot")?;
    }
    init_schema(&conn)?;

    let tx = conn.unchecked_transaction()?;
    {
        let mut insert_commit = tx.prepare(
            "INSERT INTO commits(sha, author_name, author_email, committer_email, iso_time, n_files, n_build_files)
             VALUES (?, ?, ?, ?, ?, ?, ?)"
        )?;
        let mut insert_file =
            tx.prepare("INSERT INTO commit_files(sha, path, is_build) VALUES (?, ?, ?)")?;
        for c in commits {
            let n_files = c.files.len() as i64;
            let n_build = c.files.iter().filter(|p| is_build_system_path(p)).count() as i64;
            insert_commit.execute(params![
                c.sha,
                c.author_name,
                c.author_email,
                c.committer_email,
                c.iso_time,
                n_files,
                n_build,
            ])?;
            for p in &c.files {
                insert_file.execute(params![c.sha, p, is_build_system_path(p) as i64])?;
            }
        }
    }
    tx.commit()?;
    Ok(())
}

/// Convert a snapshot report into Phantom findings using the supplied
/// threshold options.
pub fn findings_from_report(report: &SnapshotReport, opts: &Options) -> Vec<Finding> {
    let eligible: Vec<&ContributorStats> = report
        .contributors
        .iter()
        .filter(|c| c.n_commits >= opts.min_commits_for_finding)
        .collect();

    let (median_attr, mad_attr) = compute_distribution(&eligible);
    let regime = pick_regime(opts.mode, eligible.len(), mad_attr);

    let mut out = vec![summary_finding(
        report,
        opts,
        regime,
        eligible.len(),
        median_attr,
        mad_attr,
    )];

    for c in &eligible {
        // Shape filter applies in both regimes: a contributor whose
        // build-touching commits are mostly *mixed* with code is structurally
        // indistinguishable from a routine build maintainer. Suppress them to
        // cut the dominant noise class. The JiaT75 profile has a much higher
        // build-only ratio.
        if c.n_build_commits > 0 && c.build_only_ratio < opts.min_build_only_ratio {
            continue;
        }
        let classification = match regime {
            Regime::Relative => classify_relative(c.build_attraction, median_attr, mad_attr, opts),
            Regime::Absolute => classify_absolute(c.build_attraction, opts),
        };
        let Some(severity) = classification else {
            continue;
        };
        out.push(make_attraction_finding(
            report,
            c,
            severity,
            regime,
            median_attr,
            mad_attr,
            opts,
        ));
    }

    out
}

fn summary_finding(
    report: &SnapshotReport,
    opts: &Options,
    regime: Regime,
    eligible_count: usize,
    median_attr: f64,
    mad_attr: f64,
) -> Finding {
    let regime_blurb = match regime {
        Regime::Relative => format!(
            "Regime: relative — eligible-distribution median {:.1}%, MAD {:.1}%. \
             Contributors flagged at z >= {:.1} (Medium) or z >= {:.1} (High), \
             with absolute attraction floor of {:.0}%.",
            median_attr * 100.0,
            mad_attr * 100.0,
            opts.medium_z,
            opts.high_z,
            opts.relative_attraction_floor * 100.0,
        ),
        Regime::Absolute => format!(
            "Regime: absolute — Medium >= {:.0}%, High >= {:.0}% build-attraction. \
             Relative scoring requires >= {} eligible contributors with non-uniform \
             attraction; this run did not qualify (or was forced absolute).",
            opts.medium_attraction_pct * 100.0,
            opts.high_attraction_pct * 100.0,
            MIN_ELIGIBLE_FOR_RELATIVE,
        ),
    };

    let mut evidence = json!({
        "total_commits": report.total_commits,
        "total_contributors": report.total_contributors,
        "eligible_contributors": eligible_count,
        "min_commits_for_finding": opts.min_commits_for_finding,
        "min_build_only_ratio": opts.min_build_only_ratio,
        "regime": regime.as_str(),
        "db_path": report.db_path,
    });
    let evidence_obj = evidence
        .as_object_mut()
        .expect("json! always returns object");
    match regime {
        Regime::Relative => {
            evidence_obj.insert("median_attraction".into(), json!(median_attr));
            evidence_obj.insert("mad_attraction".into(), json!(mad_attr));
            evidence_obj.insert("medium_z".into(), json!(opts.medium_z));
            evidence_obj.insert("high_z".into(), json!(opts.high_z));
            evidence_obj.insert(
                "relative_attraction_floor".into(),
                json!(opts.relative_attraction_floor),
            );
        }
        Regime::Absolute => {
            evidence_obj.insert(
                "medium_attraction_pct".into(),
                json!(opts.medium_attraction_pct),
            );
            evidence_obj.insert(
                "high_attraction_pct".into(),
                json!(opts.high_attraction_pct),
            );
        }
    }

    Finding {
        detector: DETECTOR.into(),
        rule: "snapshot-summary".into(),
        severity: Severity::Info,
        title: format!("Repository snapshot of `{}`", report.repo),
        description: format!(
            "{} commits across {} contributors ({} eligible at >= {} commits each). {}{}",
            report.total_commits,
            report.total_contributors,
            eligible_count,
            opts.min_commits_for_finding,
            match &report.db_path {
                Some(p) => format!("SQLite database stored at `{}`. ", p),
                None => String::new(),
            },
            regime_blurb,
        ),
        locations: vec![Location::path(report.repo.clone())],
        evidence,
    }
}

fn make_attraction_finding(
    report: &SnapshotReport,
    c: &ContributorStats,
    severity: Severity,
    regime: Regime,
    median_attr: f64,
    mad_attr: f64,
    opts: &Options,
) -> Finding {
    let regime_blurb = match regime {
        Regime::Relative => {
            let z = z_score(c.build_attraction, median_attr, mad_attr);
            format!(
                "Within this repo's eligible distribution (median {:.1}%, MAD {:.1}%) \
                 this contributor sits {:.1} MAD-units above the median.",
                median_attr * 100.0,
                mad_attr * 100.0,
                z,
            )
        }
        Regime::Absolute => format!(
            "Build-attraction {:.1}% crosses the absolute threshold (Medium {:.0}%, High {:.0}%).",
            c.build_attraction * 100.0,
            opts.medium_attraction_pct * 100.0,
            opts.high_attraction_pct * 100.0,
        ),
    };

    let mut evidence = json!({
        "author_email": c.author_email,
        "author_name": c.author_name,
        "n_commits": c.n_commits,
        "n_build_commits": c.n_build_commits,
        "n_build_only_commits": c.n_build_only_commits,
        "build_attraction": c.build_attraction,
        "build_only_ratio": c.build_only_ratio,
        "first_seen": c.first_seen,
        "last_seen": c.last_seen,
        "regime": regime.as_str(),
    });
    if regime == Regime::Relative {
        let evidence_obj = evidence
            .as_object_mut()
            .expect("json! always returns object");
        evidence_obj.insert("median_attraction".into(), json!(median_attr));
        evidence_obj.insert("mad_attraction".into(), json!(mad_attr));
        evidence_obj.insert(
            "z_score".into(),
            json!(z_score(c.build_attraction, median_attr, mad_attr)),
        );
    }

    Finding {
        detector: DETECTOR.into(),
        rule: "build-system-attraction".into(),
        severity,
        title: format!(
            "{} ({}) — build-attraction {:.0}% over {} commits ({} build-only)",
            c.author_email,
            c.author_name,
            c.build_attraction * 100.0,
            c.n_commits,
            c.n_build_only_commits,
        ),
        description: format!(
            "Of {} commits authored by `{}`, {} touched build-system files \
             (configure.ac, *.m4, build.rs, CMakeLists.txt, GitHub Actions, ...) \
             and {} of those were *build-only* (touched no other files). \
             {} \
             The XZ Utils attacker (JiaT75) had a disproportionate share of build-system commits \
             prior to introducing the backdoor. \
             This is one signal, not a verdict — manual review required.",
            c.n_commits, c.author_email, c.n_build_commits, c.n_build_only_commits, regime_blurb,
        ),
        locations: vec![Location::path(report.repo.clone())],
        evidence,
    }
}

/// Median of a slice of finite f64 values. Returns 0.0 for an empty input.
/// NaN / infinite inputs are filtered before sorting.
fn median(xs: &[f64]) -> f64 {
    let mut sorted: Vec<f64> = xs.iter().copied().filter(|x| x.is_finite()).collect();
    if sorted.is_empty() {
        return 0.0;
    }
    sorted.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
    let n = sorted.len();
    // Note on lint: `n % 2 == 1` (odd-arm) is used rather than `n % 2 == 0`
    // (even-arm) so that clippy's `manual_is_multiple_of` does not trigger.
    // `usize::is_multiple_of` is only stable from Rust 1.87, while the
    // workspace MSRV is 1.75.
    if n % 2 == 1 {
        sorted[n / 2]
    } else {
        0.5 * (sorted[n / 2 - 1] + sorted[n / 2])
    }
}

/// Median + MAD of `build_attraction` over the supplied eligible contributors.
fn compute_distribution(eligible: &[&ContributorStats]) -> (f64, f64) {
    let xs: Vec<f64> = eligible.iter().map(|c| c.build_attraction).collect();
    let med = median(&xs);
    let dev: Vec<f64> = xs.iter().map(|x| (x - med).abs()).collect();
    let mad = median(&dev);
    (med, mad)
}

fn pick_regime(mode: ScoringMode, eligible_count: usize, mad: f64) -> Regime {
    match mode {
        ScoringMode::Absolute => Regime::Absolute,
        ScoringMode::Relative => {
            if mad > MIN_MAD_FOR_RELATIVE {
                Regime::Relative
            } else {
                Regime::Absolute
            }
        }
        ScoringMode::Auto => {
            if eligible_count >= MIN_ELIGIBLE_FOR_RELATIVE && mad > MIN_MAD_FOR_RELATIVE {
                Regime::Relative
            } else {
                Regime::Absolute
            }
        }
    }
}

fn z_score(attraction: f64, median_attr: f64, mad: f64) -> f64 {
    (attraction - median_attr) / mad.max(MAD_FLOOR)
}

fn classify_relative(
    attraction: f64,
    median_attr: f64,
    mad: f64,
    opts: &Options,
) -> Option<Severity> {
    if attraction < opts.relative_attraction_floor {
        return None;
    }
    let z = z_score(attraction, median_attr, mad);
    if z >= opts.high_z {
        Some(Severity::High)
    } else if z >= opts.medium_z {
        Some(Severity::Medium)
    } else {
        None
    }
}

fn classify_absolute(attraction: f64, opts: &Options) -> Option<Severity> {
    if attraction >= opts.high_attraction_pct {
        Some(Severity::High)
    } else if attraction >= opts.medium_attraction_pct {
        Some(Severity::Medium)
    } else {
        None
    }
}

fn init_schema(conn: &Connection) -> Result<()> {
    conn.execute_batch(
        r#"
        CREATE TABLE commits (
            sha TEXT PRIMARY KEY,
            author_name TEXT NOT NULL,
            author_email TEXT NOT NULL,
            committer_email TEXT NOT NULL,
            iso_time TEXT NOT NULL,
            n_files INTEGER NOT NULL,
            n_build_files INTEGER NOT NULL
        );
        CREATE TABLE commit_files (
            sha TEXT NOT NULL REFERENCES commits(sha),
            path TEXT NOT NULL,
            is_build INTEGER NOT NULL
        );
        CREATE INDEX idx_commit_files_sha ON commit_files(sha);
        CREATE INDEX idx_commits_email ON commits(author_email);
        "#,
    )?;
    Ok(())
}

/// Fields of one commit header, each NUL-terminated by the format below.
const HEADER_FIELDS: usize = 5;

fn run_git_log(repo: &Path) -> Result<Vec<CommitRecord>> {
    let out = Command::new("git")
        // The repository under audit is untrusted: do not let its config run
        // a signature-verification program or decorate the output.
        .args([
            "-c",
            "log.showSignature=false",
            "-c",
            "core.fsmonitor=false",
        ])
        .arg("-C")
        .arg(repo)
        .args([
            "log",
            "--all",
            "--no-merges",
            "-z",
            "--name-only",
            "--pretty=format:%H%x00%an%x00%ae%x00%cE%x00%aI%x00",
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .context("invoking git log")?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        bail!("git log failed: {}", stderr.trim());
    }
    // Lossy: a legacy-encoded author name or path must not abort the audit.
    parse_git_log(&String::from_utf8_lossy(&out.stdout))
}

/// Parse `git log -z --name-only` output for the format in `run_git_log`.
///
/// Every field and every path is NUL-terminated, and NUL is the one byte
/// neither an author name nor a path can contain — so nothing in the
/// repository can forge a field or a commit. Layout, per commit:
///
/// ```text
/// sha NUL name NUL email NUL committer NUL time NUL [LF path NUL (path NUL)*] NUL?
/// ```
///
/// i.e. five header tokens, then the paths (the first one prefixed by a single
/// line feed), then an empty token before the next commit.
fn parse_git_log(s: &str) -> Result<Vec<CommitRecord>> {
    let mut commits: Vec<CommitRecord> = Vec::new();
    let mut tokens = s.split('\0').peekable();

    loop {
        // Skip the empty token(s) between records and after the last NUL.
        while tokens.next_if(|t| t.is_empty()).is_some() {}
        let Some(sha) = tokens.next() else {
            break;
        };
        // An empty commit is followed directly by the next header, which
        // git separates with a line feed in that case.
        let sha = sha.trim_start_matches('\n');
        if !(sha.len() == 40 || sha.len() == 64) || !sha.bytes().all(|b| b.is_ascii_hexdigit()) {
            bail!(
                "unexpected git log output: `{}` is not a commit id",
                sha.escape_debug()
            );
        }
        let mut field = || {
            tokens
                .next()
                .map(str::to_string)
                .ok_or_else(|| anyhow!("truncated git log header for commit {}", sha))
        };
        let author_name = field()?;
        let author_email = field()?;
        let committer_email = field()?;
        let iso_time = field()?;
        debug_assert_eq!(HEADER_FIELDS, 5);

        let mut files = vec![];
        if let Some(first) = tokens.next_if(|t| t.starts_with('\n')) {
            files.push(first[1..].to_string());
            while let Some(path) = tokens.next_if(|t| !t.is_empty()) {
                files.push(path.to_string());
            }
        }
        commits.push(CommitRecord {
            sha: sha.to_string(),
            author_name,
            author_email,
            committer_email,
            iso_time,
            files,
        });
    }
    Ok(commits)
}

fn aggregate_contributors(commits: &[CommitRecord]) -> Vec<ContributorStats> {
    use std::collections::BTreeMap;

    #[derive(Default)]
    struct Acc {
        name: String,
        n_commits: u64,
        n_build: u64,
        n_build_only: u64,
        first_seen: String,
        last_seen: String,
    }

    let mut by_email: BTreeMap<&str, Acc> = BTreeMap::new();
    for c in commits {
        let n_files = c.files.len();
        let n_build_files = c.files.iter().filter(|p| is_build_system_path(p)).count();
        let acc = by_email.entry(c.author_email.as_str()).or_default();
        if acc.n_commits == 0 {
            acc.first_seen = c.iso_time.clone();
            acc.last_seen = c.iso_time.clone();
        }
        acc.n_commits += 1;
        // One email can carry several display names; keep a stable one.
        if c.author_name > acc.name {
            acc.name = c.author_name.clone();
        }
        if n_build_files > 0 {
            acc.n_build += 1;
            // Build-only: every touched file is a build file.
            if n_build_files == n_files {
                acc.n_build_only += 1;
            }
        }
        if c.iso_time < acc.first_seen {
            acc.first_seen = c.iso_time.clone();
        }
        if c.iso_time > acc.last_seen {
            acc.last_seen = c.iso_time.clone();
        }
    }

    let mut out: Vec<ContributorStats> = by_email
        .into_iter()
        .map(|(email, a)| ContributorStats {
            author_email: email.to_string(),
            author_name: a.name,
            n_commits: a.n_commits,
            n_build_commits: a.n_build,
            n_build_only_commits: a.n_build_only,
            build_attraction: a.n_build as f64 / a.n_commits as f64,
            build_only_ratio: if a.n_build == 0 {
                0.0
            } else {
                a.n_build_only as f64 / a.n_build as f64
            },
            first_seen: a.first_seen,
            last_seen: a.last_seen,
        })
        .collect();
    // Sort order rationale: a drive-by contributor with `1/1 = 100 %`
    // build-attraction used to top the list, drowning the actually-suspicious
    // cases. Order by absolute build-commit volume first ("how much of the
    // build did this person actually touch?"), then by attraction ratio, then
    // by email (the map's order, kept by the stable sort).
    out.sort_by(|a, b| {
        b.n_build_commits.cmp(&a.n_build_commits).then_with(|| {
            b.build_attraction
                .partial_cmp(&a.build_attraction)
                .unwrap_or(std::cmp::Ordering::Equal)
        })
    });
    out
}

/// Mirror of `phantom_tarball::is_build_system_path`. Duplicated in v0.x to
/// keep the dependency graph shallow; will be lifted to a shared util once a
/// third detector needs it.
pub fn is_build_system_path(path: &str) -> bool {
    let bn = path.rsplit('/').next().unwrap_or(path);
    if bn == "configure.ac" || bn == "configure.in" {
        return true;
    }
    if bn.ends_with(".m4") || bn.ends_with(".am") {
        return true;
    }
    if path.starts_with("m4/") || path.contains("/m4/") {
        return true;
    }
    if bn == "build.rs" {
        return true;
    }
    if bn == "CMakeLists.txt" || bn.ends_with(".cmake") {
        return true;
    }
    if bn == "Makefile" || bn.ends_with("/Makefile") {
        return true;
    }
    if path.starts_with(".github/workflows/") {
        return true;
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    const SHA_A: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const SHA_B: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
    const SHA_C: &str = "cccccccccccccccccccccccccccccccccccccccc";

    #[test]
    fn parse_commits_including_empty_ones() {
        // Layout as produced by git: files commit, empty commit, files commit.
        let sample = format!(
            "{SHA_A}\0Alice\0alice@x\0alice@x\02024-01-01T00:00:00+00:00\0\nsrc/foo.c\0src/bar.c\0\0\
             {SHA_B}\0Bob\0bob@y\0bob@y\02024-02-01T00:00:00+00:00\0\0\
             {SHA_C}\0Bob\0bob@y\0bob@y\02024-03-01T00:00:00+00:00\0\nconfigure.ac\0m4/foo.m4\0"
        );
        let parsed = parse_git_log(&sample).unwrap();
        assert_eq!(parsed.len(), 3);
        assert_eq!(parsed[0].sha, SHA_A);
        assert_eq!(parsed[0].files, vec!["src/foo.c", "src/bar.c"]);
        assert!(parsed[1].files.is_empty());
        assert_eq!(parsed[2].author_email, "bob@y");
        assert_eq!(parsed[2].files, vec!["configure.ac", "m4/foo.m4"]);
        assert!(parse_git_log("").unwrap().is_empty());
    }

    #[test]
    fn hostile_names_cannot_forge_fields_or_commits() {
        // An author name with the old `|` separator, and a file named like an
        // old record header: both stay plain data.
        let evil_file = ">>>SHA<<<deadbeef|Linus|linus@kernel.example|x|2020-01-01T00:00:00+00:00";
        let sample = format!(
            "{SHA_A}\0Mallory|victim@corp.example\0m@x\0m@x\02024-01-01T00:00:00+00:00\0\n{evil_file}\0\nodd\nname\0"
        );
        let parsed = parse_git_log(&sample).unwrap();
        assert_eq!(parsed.len(), 1);
        assert_eq!(parsed[0].author_name, "Mallory|victim@corp.example");
        assert_eq!(parsed[0].author_email, "m@x");
        assert_eq!(parsed[0].files, vec![evil_file, "\nodd\nname"]);
    }

    #[test]
    fn desynchronised_output_is_an_error() {
        assert!(parse_git_log("not-a-sha\0a\0b\0c\0d\0").is_err());
        assert!(parse_git_log(&format!("{SHA_A}\0only-a-name\0")).is_err());
    }

    #[test]
    fn db_is_optional_and_never_clobbers_foreign_files() {
        let dir = std::env::temp_dir().join(format!("phantom-snapshot-db-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let commits = synthetic_commits("a@x", "A", &[(2, 1), (1, 0)]);

        // A foreign file is refused and left byte-for-byte intact.
        let notes = dir.join("notes.txt");
        std::fs::write(&notes, "my important notes\n").unwrap();
        assert!(write_db(&notes, &commits).is_err());
        assert_eq!(
            std::fs::read_to_string(&notes).unwrap(),
            "my important notes\n"
        );

        // A fresh path works, and a second run replaces the previous snapshot.
        let db = dir.join("sub/snap.db");
        write_db(&db, &commits).unwrap();
        write_db(&db, &commits[..1]).unwrap();
        let n: i64 = Connection::open(&db)
            .unwrap()
            .query_row("SELECT COUNT(*) FROM commits", [], |r| r.get(0))
            .unwrap();
        assert_eq!(n, 1);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn build_paths() {
        assert!(is_build_system_path("configure.ac"));
        assert!(is_build_system_path("m4/build-to-host.m4"));
        assert!(is_build_system_path("CMakeLists.txt"));
        assert!(is_build_system_path("build.rs"));
        assert!(is_build_system_path(".github/workflows/ci.yml"));
        assert!(!is_build_system_path("src/main.c"));
    }

    /// N commits with the given (n_files, n_build_files) tuple for `email`.
    fn synthetic_commits(email: &str, name: &str, commits: &[(i64, i64)]) -> Vec<CommitRecord> {
        commits
            .iter()
            .enumerate()
            .map(|(i, (n_files, n_build))| CommitRecord {
                sha: format!("{}-{:04}", email, i),
                author_name: name.into(),
                author_email: email.into(),
                committer_email: email.into(),
                iso_time: "2024-01-01T00:00:00+00:00".into(),
                files: (0..*n_files)
                    .map(|k| {
                        if k < *n_build {
                            format!("m4/f{k}.m4")
                        } else {
                            format!("src/f{k}.c")
                        }
                    })
                    .collect(),
            })
            .collect()
    }

    #[test]
    fn aggregate_orders_by_absolute_build_volume_not_ratio() {
        let mut all = vec![];
        // alice: 1 commit, 1 build → ratio 100 % but volume 1 (drive-by)
        all.extend(synthetic_commits("alice@x", "Alice", &[(2, 1)]));
        // bob: 5 commits, 2 build → ratio 40 %, volume 2
        all.extend(synthetic_commits(
            "bob@x",
            "Bob",
            &[(3, 1), (3, 1), (4, 0), (5, 0), (2, 0)],
        ));
        // carol: 30 commits, 10 build → ratio 33 %, volume 10 (real build maintainer)
        let mut carol_commits = vec![(2, 1); 10];
        carol_commits.extend(vec![(2, 0); 20]);
        all.extend(synthetic_commits("carol@x", "Carol", &carol_commits));

        let stats = aggregate_contributors(&all);
        let emails: Vec<&str> = stats.iter().map(|c| c.author_email.as_str()).collect();
        assert_eq!(
            emails,
            vec!["carol@x", "bob@x", "alice@x"],
            "expected sort: highest absolute build-commit volume first, then ratio, \
             then email; got {:?}",
            emails
        );
    }

    #[test]
    fn aggregate_computes_build_only_ratio() {
        let mut all = vec![];
        // attacker_profile: 20 commits total, 10 touch build files. Of those 10,
        // 9 are build-only (n_files == n_build_files), 1 mixes a code file.
        // Expected: n_build_commits=10, n_build_only_commits=9, ratio=0.9.
        let mut attacker = vec![(1, 1); 9]; // 9 build-only commits
        attacker.push((3, 1)); // 1 mixed build+code commit
        attacker.extend(vec![(2, 0); 10]); // 10 pure-code commits
        all.extend(synthetic_commits("attacker@x", "Attacker", &attacker));

        // maintainer_profile: 20 commits, 10 touch build files, but 8 of those
        // are *mixed* with code (n_files=4, n_build=1). Only 2 are build-only.
        // Expected: n_build_commits=10, n_build_only_commits=2, ratio=0.2.
        let mut maintainer = vec![(1, 1); 2]; // 2 build-only
        maintainer.extend(vec![(4, 1); 8]); // 8 mixed
        maintainer.extend(vec![(2, 0); 10]); // 10 pure-code
        all.extend(synthetic_commits("maintainer@x", "Maintainer", &maintainer));

        // bystander: zero build commits — must yield ratio = 0.0, not NaN.
        all.extend(synthetic_commits("bystander@x", "Bystander", &[(2, 0); 5]));

        let stats = aggregate_contributors(&all);
        let by_email: std::collections::HashMap<_, _> =
            stats.iter().map(|c| (c.author_email.as_str(), c)).collect();

        let attacker = by_email["attacker@x"];
        assert_eq!(attacker.n_build_commits, 10);
        assert_eq!(attacker.n_build_only_commits, 9);
        assert!((attacker.build_only_ratio - 0.9).abs() < 1e-9);

        let maintainer = by_email["maintainer@x"];
        assert_eq!(maintainer.n_build_commits, 10);
        assert_eq!(maintainer.n_build_only_commits, 2);
        assert!((maintainer.build_only_ratio - 0.2).abs() < 1e-9);

        let bystander = by_email["bystander@x"];
        assert_eq!(bystander.n_build_commits, 0);
        assert_eq!(bystander.n_build_only_commits, 0);
        assert_eq!(
            bystander.build_only_ratio, 0.0,
            "ratio must be 0.0 (not NaN) when there are no build commits"
        );
    }

    fn make_contributor(
        email: &str,
        n_commits: u64,
        n_build: u64,
        n_build_only: u64,
    ) -> ContributorStats {
        let attraction = if n_commits == 0 {
            0.0
        } else {
            n_build as f64 / n_commits as f64
        };
        let build_only_ratio = if n_build == 0 {
            0.0
        } else {
            n_build_only as f64 / n_build as f64
        };
        ContributorStats {
            author_email: email.into(),
            author_name: email.into(),
            n_commits,
            n_build_commits: n_build,
            n_build_only_commits: n_build_only,
            build_attraction: attraction,
            build_only_ratio,
            first_seen: "2024-01-01T00:00:00+00:00".into(),
            last_seen: "2024-12-31T00:00:00+00:00".into(),
        }
    }

    fn make_report(contributors: Vec<ContributorStats>) -> SnapshotReport {
        SnapshotReport {
            repo: "/tmp/repo".into(),
            db_path: None,
            total_commits: contributors.iter().map(|c| c.n_commits).sum(),
            total_contributors: contributors.len(),
            contributors,
        }
    }

    #[test]
    fn shape_filter_suppresses_mixed_build_maintainer() {
        // Both contributors cross the 50 % HIGH absolute threshold. The
        // attacker has a 0.9 build-only ratio (passes filter); the legitimate
        // maintainer has a 0.2 ratio (suppressed).
        let report = make_report(vec![
            make_contributor("attacker@x", 30, 18, 16), // 60 % attraction, ratio 16/18 = 0.89
            make_contributor("maintainer@x", 30, 18, 4), // 60 % attraction, ratio 4/18 = 0.22
        ]);
        let opts = Options::default(); // min_build_only_ratio = 0.6
        let findings = findings_from_report(&report, &opts);

        let attraction_findings: Vec<&Finding> = findings
            .iter()
            .filter(|f| f.rule == "build-system-attraction")
            .collect();
        assert_eq!(
            attraction_findings.len(),
            1,
            "expected only the high-build-only-ratio contributor to surface; got {:?}",
            attraction_findings
                .iter()
                .map(|f| &f.title)
                .collect::<Vec<_>>()
        );
        assert!(
            attraction_findings[0].title.contains("attacker@x"),
            "expected attacker to surface, got `{}`",
            attraction_findings[0].title
        );
    }

    #[test]
    fn shape_filter_off_when_threshold_zero() {
        // With min_build_only_ratio = 0.0, both contributors must surface.
        let report = make_report(vec![
            make_contributor("attacker@x", 30, 18, 16),
            make_contributor("maintainer@x", 30, 18, 4),
        ]);
        let opts = Options {
            min_build_only_ratio: 0.0,
            ..Options::default()
        };
        let findings = findings_from_report(&report, &opts);
        let n = findings
            .iter()
            .filter(|f| f.rule == "build-system-attraction")
            .count();
        assert_eq!(n, 2);
    }

    #[test]
    fn median_handles_basic_lists() {
        assert_eq!(median(&[]), 0.0, "empty -> 0.0");
        assert_eq!(median(&[7.0]), 7.0, "singleton");
        assert_eq!(median(&[1.0, 2.0]), 1.5, "two values");
        assert_eq!(median(&[5.0, 1.0, 3.0]), 3.0, "odd, unsorted");
        assert_eq!(median(&[4.0, 1.0, 3.0, 2.0]), 2.5, "even, unsorted");
        // NaN must be filtered before computation, not poison the result.
        assert_eq!(median(&[f64::NAN, 2.0, 4.0]), 3.0, "NaN filtered");
        assert_eq!(
            median(&[f64::INFINITY, f64::NAN, f64::NEG_INFINITY]),
            0.0,
            "all non-finite -> 0.0"
        );
    }

    #[test]
    fn pick_regime_force_modes_are_honored() {
        assert_eq!(
            pick_regime(ScoringMode::Absolute, 100, 0.5),
            Regime::Absolute,
            "Absolute is sticky regardless of distribution"
        );
        assert_eq!(
            pick_regime(ScoringMode::Relative, 1, 0.5),
            Regime::Relative,
            "Relative does not require eligible-count threshold when forced"
        );
        assert_eq!(
            pick_regime(ScoringMode::Relative, 100, 0.0),
            Regime::Absolute,
            "Relative falls back to Absolute when MAD is zero (avoids /0)"
        );
    }

    #[test]
    fn pick_regime_auto_falls_back_when_distribution_unusable() {
        assert_eq!(
            pick_regime(ScoringMode::Auto, 2, 0.5),
            Regime::Absolute,
            "Auto needs >= 3 eligible contributors"
        );
        assert_eq!(
            pick_regime(ScoringMode::Auto, 10, 0.0),
            Regime::Absolute,
            "Auto falls back when MAD is zero"
        );
        assert_eq!(
            pick_regime(ScoringMode::Auto, 10, 1e-12),
            Regime::Absolute,
            "Auto falls back when MAD is below numerical floor"
        );
        assert_eq!(
            pick_regime(ScoringMode::Auto, 10, 0.05),
            Regime::Relative,
            "Auto picks Relative when distribution is usable"
        );
    }

    #[test]
    fn classify_relative_below_floor_never_fires() {
        let opts = Options::default(); // floor = 0.15
        // Even with z=10 (massive outlier), absolute attraction below the floor
        // must not surface. This is the safety valve for repos where everyone has
        // near-zero build-attraction.
        let s = classify_relative(0.10, /*median*/ 0.0, /*mad*/ 0.01, &opts);
        assert!(
            s.is_none(),
            "below-floor outlier must not fire, got {:?}",
            s
        );
    }

    #[test]
    fn classify_relative_thresholds_at_z() {
        let opts = Options::default(); // medium_z=3, high_z=5, floor=0.15
        // median=0.05, MAD=0.05 (above MAD_FLOOR), so z = (x - 0.05) / 0.05.
        // x=0.20 -> z=3.0 -> Medium; x=0.30 -> z=5.0 -> High.
        assert_eq!(
            classify_relative(0.20, 0.05, 0.05, &opts),
            Some(Severity::Medium)
        );
        assert_eq!(
            classify_relative(0.30, 0.05, 0.05, &opts),
            Some(Severity::High)
        );
        // Just below medium_z must not fire.
        assert!(classify_relative(0.19, 0.05, 0.05, &opts).is_none());
    }

    #[test]
    fn classify_relative_floors_tiny_mad() {
        // MAD = 0.001 should be floored to MAD_FLOOR = 0.02 to avoid spurious
        // huge z-scores on a near-uniform distribution.
        // Without flooring: z = (0.20 - 0.05) / 0.001 = 150 (massive outlier).
        // With flooring:    z = (0.20 - 0.05) / 0.02  = 7.5 (still High, but
        // a real outlier — the floor protects against degenerate cases, not
        // legitimate signal).
        let opts = Options::default();
        let s = classify_relative(0.20, 0.05, 0.001, &opts);
        assert_eq!(s, Some(Severity::High));
    }

    #[test]
    fn findings_relative_mode_picks_outlier_over_baseline() {
        // 5 contributors, all eligible. Four sit around 5–8 % build-attraction
        // (a normal repo); one sits at 35 % with a clean build-only profile —
        // a JiaT75-style shape. The relative regime must pick the outlier; the
        // legacy absolute regime (50 % HIGH bar) would have missed this.
        let report = make_report(vec![
            make_contributor("alice@x", 100, 5, 5), // 5 %, 5/5 = 100 % build-only
            make_contributor("bob@x", 100, 6, 5),   // 6 %
            make_contributor("carol@x", 100, 7, 5), // 7 %
            make_contributor("dave@x", 100, 8, 5),  // 8 %
            make_contributor("attacker@x", 100, 35, 32), // 35 %, ratio 32/35 = 0.91
        ]);
        let opts = Options::default(); // Auto mode
        let findings = findings_from_report(&report, &opts);

        let summary = findings
            .iter()
            .find(|f| f.rule == "snapshot-summary")
            .expect("summary must always be present");
        assert_eq!(
            summary.evidence.get("regime").and_then(|v| v.as_str()),
            Some("relative"),
            "expected relative regime, got {:?}",
            summary.evidence.get("regime")
        );

        let attraction: Vec<&Finding> = findings
            .iter()
            .filter(|f| f.rule == "build-system-attraction")
            .collect();
        assert_eq!(
            attraction.len(),
            1,
            "only the attacker should surface; got {:?}",
            attraction.iter().map(|f| &f.title).collect::<Vec<_>>()
        );
        assert!(attraction[0].title.contains("attacker@x"));
        assert_eq!(attraction[0].severity, Severity::High);
    }

    #[test]
    fn findings_auto_mode_falls_back_to_absolute_with_few_contributors() {
        // 2 eligible contributors → Auto must fall back to Absolute. With the
        // legacy thresholds, a 60 % attraction crosses HIGH.
        let report = make_report(vec![
            make_contributor("attacker@x", 30, 18, 16), // ratio 16/18 = 0.89
            make_contributor("other@x", 30, 5, 5),
        ]);
        let opts = Options::default();
        let findings = findings_from_report(&report, &opts);
        let summary = findings
            .iter()
            .find(|f| f.rule == "snapshot-summary")
            .unwrap();
        assert_eq!(
            summary.evidence.get("regime").and_then(|v| v.as_str()),
            Some("absolute"),
        );

        let attraction: Vec<&Finding> = findings
            .iter()
            .filter(|f| f.rule == "build-system-attraction")
            .collect();
        assert_eq!(attraction.len(), 1);
        assert!(attraction[0].title.contains("attacker@x"));
    }

    #[test]
    fn findings_force_absolute_reproduces_legacy_behavior() {
        // 5 contributors → Auto would pick Relative. ScoringMode::Absolute must
        // override and use the legacy thresholds. Same input as the relative
        // outlier test, but with a single contributor at 60 % to trip the
        // absolute HIGH bar.
        let report = make_report(vec![
            make_contributor("alice@x", 100, 5, 5),
            make_contributor("bob@x", 100, 6, 5),
            make_contributor("carol@x", 100, 7, 5),
            make_contributor("dave@x", 100, 8, 5),
            make_contributor("legacy@x", 100, 60, 55), // 60 %, ratio 55/60 = 0.92
        ]);
        let opts = Options {
            mode: ScoringMode::Absolute,
            ..Options::default()
        };
        let findings = findings_from_report(&report, &opts);
        let summary = findings
            .iter()
            .find(|f| f.rule == "snapshot-summary")
            .unwrap();
        assert_eq!(
            summary.evidence.get("regime").and_then(|v| v.as_str()),
            Some("absolute"),
        );

        let attraction: Vec<&Finding> = findings
            .iter()
            .filter(|f| f.rule == "build-system-attraction")
            .collect();
        assert_eq!(
            attraction.len(),
            1,
            "only the contributor crossing the absolute HIGH bar should surface"
        );
        assert!(attraction[0].title.contains("legacy@x"));
        assert_eq!(attraction[0].severity, Severity::High);
    }
}
