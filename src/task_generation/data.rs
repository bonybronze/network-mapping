//! Atomically replace generation's local GeoIP snapshot after file updates.
use crate::maxmind::MaxMindState;
use actix_web::web;
use std::{
    path::{Path, PathBuf},
    time::UNIX_EPOCH,
};
use tokio::sync::RwLock;

const FILES: [&str; 3] = [
    "GeoLite2-City.mmdb",
    "GeoLite2-Country.mmdb",
    "GeoLite2-ASN.mmdb",
];
type Stamp = Vec<Option<(u64, u128)>>;

fn stamp(directory: &Path) -> Stamp {
    FILES
        .iter()
        .map(|name| {
            std::fs::metadata(directory.join(name)).ok().and_then(|m| {
                Some((
                    m.len(),
                    m.modified()
                        .ok()?
                        .duration_since(UNIX_EPOCH)
                        .ok()?
                        .as_nanos(),
                ))
            })
        })
        .collect()
}

pub struct GenerationData {
    directory: PathBuf,
    current: RwLock<(Stamp, web::Data<MaxMindState>)>,
}

impl GenerationData {
    pub fn new(directory: impl AsRef<Path>, initial: web::Data<MaxMindState>) -> Self {
        let directory = directory.as_ref().to_path_buf();
        Self {
            current: RwLock::new((stamp(&directory), initial)),
            directory,
        }
    }
    pub(crate) async fn get(&self) -> web::Data<MaxMindState> {
        self.current.read().await.1.clone()
    }

    pub(crate) async fn refresh(&self) -> Result<bool, String> {
        let next = stamp(&self.directory);
        if self.current.read().await.0 == next {
            return Ok(false);
        }
        let directory = self.directory.clone();
        let replacement =
            tokio::task::spawn_blocking(move || MaxMindState::from_directory(directory))
                .await
                .map_err(|_| "地理数据库加载失败")?;
        let loaded = replacement.generation_database_presence();
        if next
            .iter()
            .zip(loaded)
            .any(|(entry, loaded)| entry.is_some() != loaded)
        {
            return Err("地理数据库更新校验失败，保留原数据快照".into());
        }
        // A writer may still be replacing another file. Never publish a mixed read.
        if stamp(&self.directory) != next {
            return Err("地理数据库仍在更新，稍后重试".into());
        }
        *self.current.write().await = (next, web::Data::new(replacement));
        Ok(true)
    }
}
