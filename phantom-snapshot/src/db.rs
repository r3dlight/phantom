//! SQLite export of the ingested history (`--db`). Compiled only with the
//! `sqlite` feature, so a build without it carries no SQLite at all.

use crate::{CommitRecord, is_build_system_path};
use anyhow::{Context, Result, bail};
use rusqlite::{Connection, params};
use std::path::Path;

/// Write the ingested history to a SQLite database at `db_path`.
///
/// An existing file is only reused if it is empty or a previous snapshot
/// database (its tables are then replaced). Anything else is left alone and
/// reported as an error: `--db` must never destroy an unrelated file.
pub(crate) fn write_db(db_path: &Path, commits: &[CommitRecord]) -> Result<()> {
    if let Some(parent) = db_path.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent)
            .with_context(|| format!("creating {}", parent.display()))?;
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

#[cfg(test)]
mod tests {
    use super::*;

    fn commits() -> Vec<CommitRecord> {
        let commit = |sha: &str, files: &[&str]| CommitRecord {
            sha: sha.into(),
            author_name: "A".into(),
            author_email: "a@x".into(),
            committer_email: "a@x".into(),
            iso_time: "2026-01-01T00:00:00+00:00".into(),
            files: files.iter().map(|f| f.to_string()).collect(),
        };
        vec![
            commit(
                "1111111111111111111111111111111111111111",
                &["configure.ac", "src/a.c"],
            ),
            commit("2222222222222222222222222222222222222222", &["src/b.c"]),
        ]
    }

    #[test]
    fn db_is_optional_and_never_clobbers_foreign_files() {
        let dir = std::env::temp_dir().join(format!("phantom-snapshot-db-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let commits = commits();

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
}
