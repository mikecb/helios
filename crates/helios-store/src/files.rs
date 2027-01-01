//! Where the tables' files are kept: this node's disk, or object storage.
//!
//! On a disk a file that was written is not yet a file that is kept, and the
//! store syncs what a commit names before it says so (`table::sync_commit`).
//! In object storage a write that was answered is kept, by whoever runs the
//! storage, and there is nothing to sync and nothing for a power cut to
//! leave half done: a commit names only objects whose writes were answered
//! before the catalog was told of it.
//!
//! The Iceberg library reads and writes through an interface it leaves open
//! to others. This is that interface over the `object_store` library, which
//! is also what DataFusion reads data files with, so that one client, with
//! one set of credentials, does both.

use std::ops::Range;
use std::sync::Arc;

use anyhow::{Context, Result, bail};
use async_trait::async_trait;
use bytes::Bytes;
use futures::stream::BoxStream;
use futures::{StreamExt, TryStreamExt};
use iceberg::io::{
    FileMetadata, FileRead, FileWrite, InputFile, OutputFile, Storage, StorageConfig,
    StorageFactory,
};
use object_store::aws::AmazonS3Builder;
use object_store::buffered::BufWriter;
use object_store::path::Path;
use object_store::{ObjectStore, ObjectStoreExt};
use serde::{Deserialize, Serialize};
use tokio::io::AsyncWriteExt;
use url::Url;

/// Object storage that holds a store's tables.
#[derive(Clone, Debug)]
pub struct Remote {
    /// Where the tables are, with no `/` at its end: `s3://bucket/prefix`.
    pub at: String,
    /// The bucket alone, which is what a client is a client of.
    pub bucket: Url,
    pub client: Arc<dyn ObjectStore>,
}

/// An object some table is made of.
#[derive(Clone, Debug)]
pub struct Found {
    /// As a table names it: `s3://bucket/prefix/helios/sshd/data/…`.
    pub location: String,
    pub bytes: u64,
    /// When it was last written, in milliseconds since 1970.
    pub modified_ms: i64,
}

impl Remote {
    /// The storage `at` names, reached as the environment says: the
    /// variables every S3 client reads (`AWS_ACCESS_KEY_ID`,
    /// `AWS_SECRET_ACCESS_KEY`, `AWS_REGION`, `AWS_ENDPOINT_URL`, and the
    /// rest), or whatever the machine it runs on has been given.
    pub fn open(at: &str) -> Result<Self> {
        let at = at.trim_end_matches('/').to_string();
        let url = Url::parse(&at).with_context(|| format!("{at} is not a URL"))?;
        if url.scheme() != "s3" {
            bail!(
                "the tables' files are kept on this node's disk or in S3, as s3://bucket/prefix, \
                 and {at} is neither"
            );
        }
        let Some(bucket) = url.host_str().filter(|bucket| !bucket.is_empty()) else {
            bail!("{at} names no bucket");
        };
        if url.query().is_some() || url.fragment().is_some() || !url.username().is_empty() {
            bail!(
                "{at} is more than a bucket and a prefix; what lets Helios in is read from the environment"
            );
        }
        let client = AmazonS3Builder::from_env()
            .with_bucket_name(bucket)
            .build()
            .with_context(|| format!("making a client for {at}"))?;
        Ok(Self {
            bucket: Url::parse(&format!("s3://{bucket}")).expect("a bucket's name is a host"),
            at,
            client: Arc::new(client),
        })
    }

    /// The object a location names, as the client takes it.
    fn path(&self, location: &str) -> iceberg::Result<Path> {
        let rest = location
            .strip_prefix(self.bucket.as_str().trim_end_matches('/'))
            .and_then(|rest| rest.strip_prefix('/'))
            .ok_or_else(|| {
                invalid(format!(
                    "{location} is not in {}",
                    self.bucket.as_str().trim_end_matches('/')
                ))
            })?;
        Path::parse(rest).map_err(|e| invalid(format!("{location} is not a name: {e}")))
    }

    fn location(&self, path: &Path) -> String {
        format!("{}/{path}", self.bucket.as_str().trim_end_matches('/'))
    }

    /// Whether the storage answers, and lets Helios list what is under its
    /// prefix. Asked once as a store is opened, so that a bucket that is
    /// not there, or keys that are wrong, are said at start and plainly.
    pub async fn reachable(&self) -> Result<()> {
        let prefix = self
            .path(&format!("{}/", self.at))
            .map_err(anyhow::Error::from)?;
        let mut listing = self.client.list(Some(&prefix));
        match listing.next().await {
            None | Some(Ok(_)) => Ok(()),
            Some(Err(e)) => Err(e).with_context(|| format!("listing {}", self.at)),
        }
    }

    /// Every object under a location.
    pub async fn list(&self, under: &str) -> Result<Vec<Found>> {
        let prefix = self
            .path(&format!("{}/", under.trim_end_matches('/')))
            .map_err(anyhow::Error::from)?;
        let found: Vec<_> = self
            .client
            .list(Some(&prefix))
            .try_collect()
            .await
            .with_context(|| format!("listing {under}"))?;
        Ok(found
            .into_iter()
            .map(|object| Found {
                location: self.location(&object.location),
                bytes: object.size,
                modified_ms: object.last_modified.timestamp_millis(),
            })
            .collect())
    }

    /// Writes an object whole, in place of whatever was there.
    pub async fn put(&self, location: &str, bytes: Vec<u8>) -> Result<()> {
        let path = self.path(location).map_err(anyhow::Error::from)?;
        self.client
            .put(&path, bytes.into())
            .await
            .with_context(|| format!("writing {location}"))?;
        Ok(())
    }

    /// Reads an object, unless it is still the one read before: `known`
    /// is what was said of it then. Returns its bytes and what to say the
    /// next time, or nothing where it has not changed or is not there.
    pub async fn get_changed(
        &self,
        location: &str,
        known: Option<&str>,
    ) -> Result<Option<(Vec<u8>, String)>> {
        let path = self.path(location).map_err(anyhow::Error::from)?;
        let options = object_store::GetOptions {
            if_none_match: known.map(str::to_string),
            ..Default::default()
        };
        let found = match self.client.get_opts(&path, options).await {
            Ok(found) => found,
            Err(object_store::Error::NotFound { .. } | object_store::Error::NotModified { .. }) => {
                return Ok(None);
            }
            Err(e) => return Err(e).with_context(|| format!("reading {location}")),
        };
        let tag = found.meta.e_tag.clone().unwrap_or_default();
        // A storage that does not say when an object is the same says it
        // every time, and it is read every time.
        if known.is_some_and(|known| !tag.is_empty() && known == tag) {
            return Ok(None);
        }
        let bytes = found
            .bytes()
            .await
            .with_context(|| format!("reading {location}"))?;
        Ok(Some((bytes.to_vec(), tag)))
    }

    /// Removes an object. One that is not there was removed already.
    pub async fn remove(&self, location: &str) -> Result<()> {
        let path = self.path(location).map_err(anyhow::Error::from)?;
        match self.client.delete(&path).await {
            Ok(()) | Err(object_store::Error::NotFound { .. }) => Ok(()),
            Err(e) => Err(e).with_context(|| format!("removing {location}")),
        }
    }
}

fn invalid(message: String) -> iceberg::Error {
    iceberg::Error::new(iceberg::ErrorKind::DataInvalid, message)
}

fn failed(doing: &str, location: &str, e: object_store::Error) -> iceberg::Error {
    iceberg::Error::new(
        iceberg::ErrorKind::Unexpected,
        format!("{doing} {location}: {e}"),
    )
    .with_source(e)
}

/// The Iceberg library's way to the storage.
///
/// The library would have one of these written down and read back, to send
/// to another process. Helios never does, and a client cannot be written
/// down: one that was read back has none, and says so when it is used.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Objects {
    #[serde(skip)]
    remote: Option<Remote>,
}

impl Objects {
    pub fn new(remote: Remote) -> Self {
        Self {
            remote: Some(remote),
        }
    }

    fn remote(&self) -> iceberg::Result<&Remote> {
        self.remote.as_ref().ok_or_else(|| {
            iceberg::Error::new(
                iceberg::ErrorKind::FeatureUnsupported,
                "this storage was read back from where it was written down, and has no client",
            )
        })
    }
}

#[typetag::serde(name = "HeliosObjects")]
impl StorageFactory for Objects {
    fn build(&self, _config: &StorageConfig) -> iceberg::Result<Arc<dyn Storage>> {
        self.remote()?;
        Ok(Arc::new(self.clone()))
    }
}

#[async_trait]
#[typetag::serde(name = "HeliosObjects")]
impl Storage for Objects {
    async fn exists(&self, path: &str) -> iceberg::Result<bool> {
        let remote = self.remote()?;
        match remote.client.head(&remote.path(path)?).await {
            Ok(_) => Ok(true),
            Err(object_store::Error::NotFound { .. }) => Ok(false),
            Err(e) => Err(failed("asking after", path, e)),
        }
    }

    async fn metadata(&self, path: &str) -> iceberg::Result<FileMetadata> {
        let remote = self.remote()?;
        let about = remote
            .client
            .head(&remote.path(path)?)
            .await
            .map_err(|e| failed("asking after", path, e))?;
        Ok(FileMetadata { size: about.size })
    }

    async fn read(&self, path: &str) -> iceberg::Result<Bytes> {
        let remote = self.remote()?;
        let got = remote
            .client
            .get(&remote.path(path)?)
            .await
            .map_err(|e| failed("reading", path, e))?;
        got.bytes().await.map_err(|e| failed("reading", path, e))
    }

    async fn reader(&self, path: &str) -> iceberg::Result<Box<dyn FileRead>> {
        let remote = self.remote()?;
        Ok(Box::new(Reading {
            client: remote.client.clone(),
            path: remote.path(path)?,
            location: path.to_string(),
        }))
    }

    async fn write(&self, path: &str, bs: Bytes) -> iceberg::Result<()> {
        let remote = self.remote()?;
        remote
            .client
            .put(&remote.path(path)?, bs.into())
            .await
            .map_err(|e| failed("writing", path, e))?;
        Ok(())
    }

    async fn writer(&self, path: &str) -> iceberg::Result<Box<dyn FileWrite>> {
        let remote = self.remote()?;
        Ok(Box::new(Writing {
            // One request for an object of a few megabytes, which most are;
            // in parts, as they fill, for a larger.
            to: Some(BufWriter::new(remote.client.clone(), remote.path(path)?)),
            location: path.to_string(),
            written: 0,
        }))
    }

    async fn delete(&self, path: &str) -> iceberg::Result<()> {
        let remote = self.remote()?;
        match remote.client.delete(&remote.path(path)?).await {
            Ok(()) | Err(object_store::Error::NotFound { .. }) => Ok(()),
            Err(e) => Err(failed("removing", path, e)),
        }
    }

    async fn delete_prefix(&self, path: &str) -> iceberg::Result<()> {
        let remote = self.remote()?;
        let prefix = remote.path(&format!("{}/", path.trim_end_matches('/')))?;
        let mut listing = remote.client.list(Some(&prefix));
        while let Some(object) = listing.next().await {
            let object = object.map_err(|e| failed("listing", path, e))?;
            match remote.client.delete(&object.location).await {
                Ok(()) | Err(object_store::Error::NotFound { .. }) => {}
                Err(e) => return Err(failed("removing", path, e)),
            }
        }
        Ok(())
    }

    async fn delete_stream(&self, mut paths: BoxStream<'static, String>) -> iceberg::Result<()> {
        while let Some(path) = paths.next().await {
            self.delete(&path).await?;
        }
        Ok(())
    }

    fn new_input(&self, path: &str) -> iceberg::Result<InputFile> {
        Ok(InputFile::new(Arc::new(self.clone()), path.to_string()))
    }

    fn new_output(&self, path: &str) -> iceberg::Result<OutputFile> {
        Ok(OutputFile::new(Arc::new(self.clone()), path.to_string()))
    }
}

#[derive(Debug)]
struct Reading {
    client: Arc<dyn ObjectStore>,
    path: Path,
    location: String,
}

#[async_trait]
impl FileRead for Reading {
    async fn read(&self, range: Range<u64>) -> iceberg::Result<Bytes> {
        self.client
            .get_range(&self.path, range)
            .await
            .map_err(|e| failed("reading", &self.location, e))
    }
}

struct Writing {
    to: Option<BufWriter>,
    location: String,
    written: u64,
}

#[async_trait]
impl FileWrite for Writing {
    async fn write(&mut self, bs: Bytes) -> iceberg::Result<()> {
        let to = self.to.as_mut().ok_or_else(|| closed(&self.location))?;
        self.written += bs.len() as u64;
        to.put(bs)
            .await
            .map_err(|e| failed("writing", &self.location, e))
    }

    async fn close(&mut self) -> iceberg::Result<FileMetadata> {
        let mut to = self.to.take().ok_or_else(|| closed(&self.location))?;
        // Answered only once the object is whole and kept.
        to.shutdown().await.map_err(|e| {
            iceberg::Error::new(
                iceberg::ErrorKind::Unexpected,
                format!("writing {}: {e}", self.location),
            )
            .with_source(e)
        })?;
        Ok(FileMetadata { size: self.written })
    }
}

fn closed(location: &str) -> iceberg::Error {
    iceberg::Error::new(
        iceberg::ErrorKind::Unexpected,
        format!("{location} was closed already"),
    )
}

/// Whether a table names its files as objects, and not as paths on a disk.
pub fn is_remote(location: &str) -> bool {
    !(location.starts_with('/') || location.starts_with("file:"))
}
