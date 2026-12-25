//! Embedded SHA-256 IOC database (`redb` + `fastbloom`) and clean-file scan cache.

use std::fs;
use std::path::Path;

use fastbloom::BloomFilter;
use krait_common::error::{KraitError, KraitResult};
use redb::{Database, ReadableDatabase, ReadableTable, ReadableTableMetadata, TableDefinition};

const HASH_IOC_TABLE: TableDefinition<&[u8; 32], &str> = TableDefinition::new("hash_ioc");
const CLEAN_CACHE_TABLE: TableDefinition<&str, &[u8]> = TableDefinition::new("clean_cache");

const MIN_BLOOM_CAPACITY: usize = 4_096;
const BLOOM_FALSE_POSITIVE_RATE: f64 = 0.001;
const CLEAN_CACHE_HEADER_LEN: usize = 16;

/// Key identifying a scanned file version and rule database version in the clean-file cache.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CleanCacheKey {
    pub path: String,
    pub size_bytes: u64,
    pub modified_unix_secs: i64,
    pub db_version: String,
}

/// Persistent SHA-256 IOC store accelerated by an in-memory Bloom filter.
pub struct HashIocDb {
    db: Database,
    bloom: BloomFilter,
    bloom_capacity: usize,
    hash_count: u64,
}

impl HashIocDb {
    /// Opens or creates the `redb` IOC database at `path` and warms the in-memory Bloom filter.
    pub fn open(path: &Path) -> KraitResult<Self> {
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent)?;
        }

        let db = Database::create(path).map_err(store_err)?;

        // Ensure both tables exist before any read transaction opens them.
        let write_txn = db.begin_write().map_err(store_err)?;
        {
            let _hashes = write_txn.open_table(HASH_IOC_TABLE).map_err(store_err)?;
            let _clean = write_txn.open_table(CLEAN_CACHE_TABLE).map_err(store_err)?;
        }
        write_txn.commit().map_err(store_err)?;

        let (bloom, bloom_capacity, hash_count) = build_bloom_from_db(&db)?;
        Ok(Self {
            db,
            bloom,
            bloom_capacity,
            hash_count,
        })
    }

    /// Inserts or updates a batch of `(sha256_digest, family_label)` entries in one transaction.
    ///
    /// Returns the total number of unique SHA-256 hashes stored after the commit.
    pub fn insert_hashes(&mut self, entries: &[([u8; 32], String)]) -> KraitResult<u64> {
        if entries.is_empty() {
            return Ok(self.hash_count);
        }

        let write_txn = self.db.begin_write().map_err(store_err)?;
        let total_count = {
            let mut table = write_txn.open_table(HASH_IOC_TABLE).map_err(store_err)?;
            for (digest, label) in entries {
                table.insert(digest, label.as_str()).map_err(store_err)?;
            }
            table.len().map_err(store_err)?
        };
        write_txn.commit().map_err(store_err)?;

        // Only update the in-memory Bloom filter after the database commit succeeds.
        if usize::try_from(total_count).is_ok_and(|count| count <= self.bloom_capacity) {
            for (digest, _) in entries {
                self.bloom.insert(digest);
            }
        } else {
            let (bloom, bloom_capacity, actual_count) = build_bloom_from_db(&self.db)?;
            self.bloom = bloom;
            self.bloom_capacity = bloom_capacity;
            self.hash_count = actual_count;
            return Ok(actual_count);
        }

        self.hash_count = total_count;
        Ok(total_count)
    }

    /// Looks up a SHA-256 digest using the Bloom filter fast path and exact `redb` verification.
    pub fn lookup_sha256(&self, digest: &[u8; 32]) -> KraitResult<Option<String>> {
        if !self.bloom.contains(digest) {
            return Ok(None);
        }

        let read_txn = self.db.begin_read().map_err(store_err)?;
        let table = read_txn.open_table(HASH_IOC_TABLE).map_err(store_err)?;
        let result = table
            .get(digest)
            .map_err(store_err)?
            .map(|guard| guard.value().to_owned());
        Ok(result)
    }

    /// Returns `true` only when `key.path` is cached with matching size, mtime, and DB version.
    pub fn is_clean_cached(&self, key: &CleanCacheKey) -> KraitResult<bool> {
        let read_txn = self.db.begin_read().map_err(store_err)?;
        let table = read_txn.open_table(CLEAN_CACHE_TABLE).map_err(store_err)?;
        let Some(guard) = table.get(key.path.as_str()).map_err(store_err)? else {
            return Ok(false);
        };
        Ok(
            decode_clean_value(guard.value()).is_some_and(|(size, mtime, version)| {
                size == key.size_bytes
                    && mtime == key.modified_unix_secs
                    && version == key.db_version
            }),
        )
    }

    /// Records a clean scan result, replacing any stale cache entry for the same path.
    pub fn record_clean_cache(&self, key: &CleanCacheKey) -> KraitResult<()> {
        let encoded = encode_clean_value(key);
        let write_txn = self.db.begin_write().map_err(store_err)?;
        {
            let mut table = write_txn.open_table(CLEAN_CACHE_TABLE).map_err(store_err)?;
            table
                .insert(key.path.as_str(), encoded.as_slice())
                .map_err(store_err)?;
        }
        write_txn.commit().map_err(store_err)?;
        Ok(())
    }

    /// Removes all entries from the clean-file cache without affecting stored hash IOCs.
    pub fn clear_clean_cache(&self) -> KraitResult<()> {
        let write_txn = self.db.begin_write().map_err(store_err)?;
        {
            let mut table = write_txn.open_table(CLEAN_CACHE_TABLE).map_err(store_err)?;
            table.retain(|_, _| false).map_err(store_err)?;
        }
        write_txn.commit().map_err(store_err)?;
        Ok(())
    }

    /// Returns the number of unique SHA-256 IOC hashes currently stored.
    #[must_use]
    pub fn hash_count(&self) -> u64 {
        self.hash_count
    }
}

fn build_bloom_from_db(db: &Database) -> KraitResult<(BloomFilter, usize, u64)> {
    let read_txn = db.begin_read().map_err(store_err)?;
    let table = read_txn.open_table(HASH_IOC_TABLE).map_err(store_err)?;
    let hash_count = table.len().map_err(store_err)?;
    let capacity = bloom_capacity_for(hash_count);
    let mut bloom = BloomFilter::with_false_pos(BLOOM_FALSE_POSITIVE_RATE).expected_items(capacity);

    for item in table.iter().map_err(store_err)? {
        let (key_guard, _) = item.map_err(store_err)?;
        bloom.insert(key_guard.value());
    }

    Ok((bloom, capacity, hash_count))
}

fn bloom_capacity_for(count: u64) -> usize {
    let scaled = usize::try_from(count)
        .unwrap_or(usize::MAX / 2)
        .saturating_mul(2);
    scaled.max(MIN_BLOOM_CAPACITY)
}

fn encode_clean_value(key: &CleanCacheKey) -> Vec<u8> {
    let mut buf = Vec::with_capacity(CLEAN_CACHE_HEADER_LEN + key.db_version.len());
    buf.extend_from_slice(&key.size_bytes.to_le_bytes());
    buf.extend_from_slice(&key.modified_unix_secs.to_le_bytes());
    buf.extend_from_slice(key.db_version.as_bytes());
    buf
}

fn decode_clean_value(bytes: &[u8]) -> Option<(u64, i64, &str)> {
    let size_bytes: [u8; 8] = bytes.get(0..8)?.try_into().ok()?;
    let mtime_bytes: [u8; 8] = bytes.get(8..16)?.try_into().ok()?;
    let version = std::str::from_utf8(bytes.get(16..)?).ok()?;
    Some((
        u64::from_le_bytes(size_bytes),
        i64::from_le_bytes(mtime_bytes),
        version,
    ))
}

fn store_err(err: impl std::fmt::Display) -> KraitError {
    KraitError::Store(err.to_string())
}
