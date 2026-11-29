use flate2::read::GzDecoder;
#[cfg(feature = "save_kdbx4")]
use flate2::write::GzEncoder;
#[cfg(feature = "save_kdbx4")]
use flate2::Compression as Flate2Compression;
use std::io::Read;
#[cfg(feature = "save_kdbx4")]
use std::io::Write;

use crate::config::ResourceLimitError;
use crate::db::DatabaseOpenError;

/// Errors returned while decompressing a database payload.
pub enum DecompressError {
    /// Underlying I/O or gzip framing error.
    Io(std::io::Error),
    /// Decompressed output exceeded the configured byte ceiling.
    LimitExceeded { limit: usize },
}

impl From<std::io::Error> for DecompressError {
    fn from(err: std::io::Error) -> Self {
        Self::Io(err)
    }
}

impl From<DecompressError> for DatabaseOpenError {
    fn from(err: DecompressError) -> Self {
        match err {
            DecompressError::Io(io) => DatabaseOpenError::Io(io),
            DecompressError::LimitExceeded { limit } => {
                DatabaseOpenError::ResourceLimitExceeded(ResourceLimitError::DecompressedSizeExceeded { limit })
            }
        }
    }
}

pub trait Compression {
    #[cfg(feature = "save_kdbx4")]
    fn compress(&self, in_buffer: &[u8]) -> Result<Vec<u8>, std::io::Error>;
    fn decompress(&self, in_buffer: &[u8], max_bytes: usize) -> Result<Vec<u8>, DecompressError>;
}

pub struct NoCompression;

impl Compression for NoCompression {
    #[cfg(feature = "save_kdbx4")]
    fn compress(&self, in_buffer: &[u8]) -> Result<Vec<u8>, std::io::Error> {
        Ok(in_buffer.to_vec())
    }
    fn decompress(&self, in_buffer: &[u8], max_bytes: usize) -> Result<Vec<u8>, DecompressError> {
        if in_buffer.len() > max_bytes {
            return Err(DecompressError::LimitExceeded { limit: max_bytes });
        }
        Ok(in_buffer.to_vec())
    }
}

pub struct GZipCompression;

impl Compression for GZipCompression {
    #[cfg(feature = "save_kdbx4")]
    fn compress(&self, in_buffer: &[u8]) -> Result<Vec<u8>, std::io::Error> {
        let mut res = Vec::new();
        let mut encoder = GzEncoder::new(&mut res, Flate2Compression::default());
        encoder.write_all(in_buffer)?;
        encoder.flush()?;
        encoder.finish()?;
        Ok(res)
    }
    fn decompress(&self, in_buffer: &[u8], max_bytes: usize) -> Result<Vec<u8>, DecompressError> {
        let mut res = Vec::new();
        let cap = (max_bytes as u64).saturating_add(1);
        let mut decoder = GzDecoder::new(in_buffer).take(cap);
        decoder.read_to_end(&mut res)?;
        if res.len() > max_bytes {
            return Err(DecompressError::LimitExceeded { limit: max_bytes });
        }
        Ok(res)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use flate2::write::GzEncoder;
    use flate2::Compression as Flate2Compression;
    use std::io::Write;

    #[test]
    fn gzip_bomb_is_stopped_at_limit() {
        let mut compressed = Vec::new();
        {
            let mut enc = GzEncoder::new(&mut compressed, Flate2Compression::fast());
            let chunk = [0u8; 64 * 1024];
            // 16 MiB of zeros compresses to ~16 KiB.
            for _ in 0..256 {
                enc.write_all(&chunk).unwrap();
            }
            enc.finish().unwrap();
        }
        assert!(compressed.len() < 128 * 1024);

        let limit = 1024 * 1024; // 1 MiB
        let res = GZipCompression.decompress(&compressed, limit);
        assert!(matches!(res, Err(DecompressError::LimitExceeded { limit: l }) if l == limit));
    }
}
