//! Config-file watching — Phase 4/5 ops.
//!
//! Go model (`conf/watch.go`, `cmd/server.go`):
//! * fsnotify on the config file; `Chmod` events ignored; events
//!   within 10 s of the previous one ignored; otherwise after a 5 s
//!   sleep the watcher reloads the config **in place** (`*p = *New()`
//!   then `LoadFromPath`) and invokes a callback that signals
//!   `reloadCh`; the main loop's `reload()` then reads the file
//!   **again** — so a change is effectively loaded twice, and the
//!   in-place mutation races the running server.
//! * The double load is a bug (see AUDIT.md): this implementation
//!   deliberately does **not** reproduce it. The watcher only
//!   *signals*; the main loop re-reads the file exactly once, when
//!   it rebuilds the controllers.
//!
//! Differences from Go (deliberate, documented):
//! * The **parent directory** is watched, not the file itself:
//!   editors that save by write-temp-then-rename replace the file,
//!   which a watch on the old inode would miss.
//! * Debounce is a 2 s trailing edge (quiet for 2 s, then one
//!   signal) instead of Go's 10 s ignore window + 5 s sleep —
//!   same coalescing purpose, much faster reload.
//! * Only events touching the config file itself (by name) signal.

use crate::error::Error;
use notify::{EventKind, RecommendedWatcher, RecursiveMode, Watcher};
use std::path::{Path, PathBuf};
use std::time::Duration;
use tokio::sync::mpsc;

/// Trailing-edge debounce: a change is signalled only after the
/// file has been quiet for this long.
pub const DEBOUNCE: Duration = Duration::from_secs(2);

/// Watches one config file and signals (once per debounced change)
/// on [`ConfigWatcher::wait_change`]. The watcher must be kept
/// alive for events to arrive — dropping it stops watching.
pub struct ConfigWatcher {
    _watcher: RecommendedWatcher,
    rx: mpsc::Receiver<()>,
}

impl ConfigWatcher {
    pub fn new(path: &Path) -> Result<Self, Error> {
        let path = path.to_path_buf();
        let (tx, rx) = mpsc::channel::<()>(16);
        let dir = path
            .parent()
            .map(|p| p.to_path_buf())
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| PathBuf::from("."));
        let file_name = path
            .file_name()
            .map(|n| n.to_os_string())
            .unwrap_or_default();
        // The notify callback runs on notify's own thread; a
        // `blocking_send` into a bounded tokio channel is the
        // documented bridge (the channel is drained promptly by
        // the debounce loop, so it never blocks in practice).
        let mut watcher =
            notify::recommended_watcher(move |res: Result<notify::Event, notify::Error>| {
                let Ok(event) = res else { return };
                if !matches!(
                    event.kind,
                    EventKind::Create(_) | EventKind::Modify(_) | EventKind::Remove(_)
                ) {
                    return;
                }
                if !event
                    .paths
                    .iter()
                    .any(|p| p.file_name().map(|n| n == file_name).unwrap_or(false))
                {
                    return;
                }
                let _ = tx.blocking_send(());
            })
            .map_err(|e| Error::Config(format!("config watch failed: {e}")))?;
        watcher
            .watch(&dir, RecursiveMode::NonRecursive)
            .map_err(|e| Error::Config(format!("config watch failed: {e}")))?;
        tracing::info!(config = %path.display(), "watching config file for changes");
        Ok(Self {
            _watcher: watcher,
            rx,
        })
    }

    /// Wait for the next debounced change. Returns after the file
    /// has been quiet for [`DEBOUNCE`].
    pub async fn wait_change(&mut self) {
        // First event, then drain until quiet for DEBOUNCE.
        if self.rx.recv().await.is_none() {
            // Channel closed (watcher dropped) — wait forever so a
            // `select!` arm using this never fires spuriously.
            std::future::pending::<()>().await;
            return;
        }
        loop {
            match tokio::time::timeout(DEBOUNCE, self.rx.recv()).await {
                Ok(Some(())) => continue, // more changes: keep waiting
                Ok(None) => {
                    std::future::pending::<()>().await;
                    return;
                }
                Err(_) => return, // quiet for DEBOUNCE: signal the change
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    #[tokio::test]
    async fn config_change_is_signalled() {
        let dir =
            std::env::temp_dir().join(format!("v2node-watch-test-{}-change", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("config.json");
        std::fs::write(&path, "{}").unwrap();
        let mut watcher = ConfigWatcher::new(&path).unwrap();
        // Give the watcher a moment to arm (inotify registration
        // is async on some platforms).
        tokio::time::sleep(Duration::from_millis(200)).await;
        {
            let mut f = std::fs::File::create(&path).unwrap();
            f.write_all(b"{\"Nodes\": []}").unwrap();
            f.sync_all().unwrap();
        }
        let result = tokio::time::timeout(Duration::from_secs(10), watcher.wait_change()).await;
        assert!(result.is_ok(), "no config-change signal within 10 s");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn unrelated_file_does_not_signal() {
        let dir = std::env::temp_dir().join(format!(
            "v2node-watch-test-{}-unrelated",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("config.json");
        std::fs::write(&path, "{}").unwrap();
        let mut watcher = ConfigWatcher::new(&path).unwrap();
        tokio::time::sleep(Duration::from_millis(200)).await;
        std::fs::write(dir.join("other.txt"), "x").unwrap();
        let result = tokio::time::timeout(Duration::from_secs(1), watcher.wait_change()).await;
        assert!(result.is_err(), "unrelated file change must not signal");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
