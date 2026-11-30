//! Parse the kdbx4 format

use std::convert::{TryFrom, TryInto};

use byteorder::{ByteOrder, LittleEndian};
use thiserror::Error;
use zeroize::Zeroizing;

use crate::{
    config::{CompressionConfig, DatabaseConfig, InnerCipherConfig, KdfConfig, OpenLimits, OuterCipherConfig},
    crypt::{self, ciphers::Cipher},
    db::{Database, DatabaseFormatError, DatabaseOpenError, Value},
    format::{
        hmac_block_stream,
        kdbx4::{
            KDBX4OuterHeader, HEADER_COMMENT, HEADER_COMPRESSION_ID, HEADER_ENCRYPTION_IV, HEADER_END,
            HEADER_KDF_PARAMS, HEADER_MASTER_SEED, HEADER_OUTER_ENCRYPTION_ID, HEADER_PUBLIC_CUSTOM_DATA,
            INNER_HEADER_BINARY_ATTACHMENTS, INNER_HEADER_END, INNER_HEADER_RANDOM_STREAM_ID,
            INNER_HEADER_RANDOM_STREAM_KEY,
        },
        variant_dictionary::VariantDictionary,
        DatabaseVersion,
    },
    key::{DatabaseKey, DatabaseKeyError},
};

use super::{KDBX4InnerHeader, ZeroizeBytes};

/// Open, decrypt and parse a KeePass database using default [`OpenLimits`].
#[cfg(test)]
pub(crate) fn parse_kdbx4(data: &[u8], db_key: &DatabaseKey) -> Result<Database, DatabaseOpenError> {
    parse_kdbx4_with_limits(data, db_key, OpenLimits::default())
}

/// Open, decrypt and parse a KeePass database from a source and key elements
pub(crate) fn parse_kdbx4_with_limits(
    data: &[u8],
    db_key: &DatabaseKey,
    limits: OpenLimits,
) -> Result<Database, DatabaseOpenError> {
    let (config, header_attachments, mut inner_decryptor, xml) =
        decrypt_kdbx4_with_limits(data, db_key, limits)?;

    let mut db =
        crate::format::xml_db::parse_xml_with_limits(&xml, &header_attachments, &mut *inner_decryptor, limits)
            .map_err(|e| match e {
                crate::format::xml_db::ParseXmlError::ResourceLimit(limit_err) => {
                    DatabaseOpenError::from(limit_err)
                }
                other => DatabaseOpenError::Format(DatabaseFormatError::Kdbx4(Kdbx4OpenError::Xml(other))),
            })?;

    db.config = config;

    Ok(db)
}

/// Open and decrypt a KeePass KDBX4 database from a source and key elements
#[allow(clippy::type_complexity)]
pub(crate) fn decrypt_kdbx4_with_limits(
    data: &[u8],
    db_key: &DatabaseKey,
    limits: OpenLimits,
) -> Result<(DatabaseConfig, Vec<Value<Vec<u8>>>, Box<dyn Cipher>, Zeroizing<Vec<u8>>), DatabaseOpenError> {
    let version = DatabaseVersion::parse(data)?;

    // parse header
    let (outer_header, inner_header_start) = parse_outer_header(data)
        .map_err(|e| DatabaseOpenError::Format(DatabaseFormatError::Kdbx4(Kdbx4OpenError::OuterHeader(e))))?;

    // split file into segments:
    //      header_data         - The outer header data
    //      header_sha256       - A Sha256 hash of header_data (for verification of header integrity)
    //      header_hmac         - A HMAC of the header_data (for verification of the key_elements)
    //      hmac_block_stream   - A HMAC-verified block stream of encrypted and compressed blocks
    #[allow(clippy::indexing_slicing)] // inner_header_start is provided by parse_outer_header
    let header_data = &data[0..inner_header_start];

    let header_sha256 = data
        .get(inner_header_start..(inner_header_start + 32))
        .ok_or(DatabaseOpenError::UnexpectedEof)?;

    let header_hmac = data
        .get((inner_header_start + 32)..(inner_header_start + 64))
        .ok_or(DatabaseOpenError::UnexpectedEof)?;

    let hmac_block_stream = data
        .get((inner_header_start + 64)..)
        .ok_or(DatabaseOpenError::UnexpectedEof)?;

    // verify header
    if header_sha256 != crypt::calculate_sha256(&[header_data]).as_slice() {
        return Err(DatabaseOpenError::Format(DatabaseFormatError::Kdbx4(
            Kdbx4OpenError::HeaderHashMismatch,
        )));
    }

    // Enforce KDF bounds before executing key derivation.
    limits.validate_kdf(&outer_header.kdf_config)?;

    #[cfg(feature = "challenge_response")]
    let db_key = db_key.clone().perform_challenge(&outer_header.kdf_seed)?;

    // derive master key from composite key, transform_seed, transform_rounds and master_seed
    let key_elements = db_key.get_key_elements()?;
    let key_elements: Vec<&[u8]> = key_elements.iter().map(|v| &v[..]).collect();
    let composite_key = ZeroizeBytes(crypt::calculate_sha256(&key_elements));
    let transformed_key = ZeroizeBytes(
        outer_header
            .kdf_config
            .get_kdf_seeded(&outer_header.kdf_seed)
            .transform_key(&composite_key)?,
    );
    let master_key = ZeroizeBytes(crypt::calculate_sha256(&[
        outer_header.master_seed.as_ref(),
        transformed_key.as_slice(),
    ]));

    // verify credentials
    let hmac_key = ZeroizeBytes(crypt::calculate_sha512(&[
        &outer_header.master_seed,
        transformed_key.as_slice(),
        &hmac_block_stream::HMAC_KEY_END,
    ]));
    let header_hmac_key = ZeroizeBytes(hmac_block_stream::get_hmac_block_key(u64::MAX, &hmac_key));

    #[allow(clippy::expect_used)] // HMAC block key is always correctly sized, so this can't fail
    if header_hmac
        != crypt::calculate_hmac(&[header_data], header_hmac_key.as_slice())
            .expect("HMAC block key always correctly sized")
            .as_slice()
    {
        return Err(DatabaseKeyError::IncorrectKey.into());
    }

    // read encrypted payload from hmac-verified block stream
    let payload_encrypted = hmac_block_stream::read_hmac_block_stream(hmac_block_stream, &hmac_key)
        .map_err(|e| DatabaseOpenError::Format(DatabaseFormatError::Kdbx4(Kdbx4OpenError::BlockStream(e))))?;

    // Decrypt and decompress encrypted payload
    let payload_compressed = Zeroizing::new(
        outer_header
            .outer_cipher_config
            .get_cipher(master_key.as_slice(), &outer_header.outer_iv)?
            .decrypt(&payload_encrypted)?,
    );

    let payload = Zeroizing::new(
        outer_header
            .compression_config
            .get_compression()
            .decompress(&payload_compressed, limits.max_decompressed_bytes)?,
    );

    // KDBX4 has inner header, too - parse it
    let (header_attachments, inner_header, body_start) = parse_inner_header(&payload)
        .map_err(|e| DatabaseOpenError::Format(DatabaseFormatError::Kdbx4(Kdbx4OpenError::InnerHeader(e))))?;

    // after inner header is one XML document
    let xml = Zeroizing::new(
        payload
            .get(body_start..)
            .ok_or(DatabaseOpenError::UnexpectedEof)?
            .to_vec(),
    );

    // initialize the inner decryptor
    let inner_decryptor = inner_header
        .inner_random_stream
        .get_cipher(&inner_header.inner_random_stream_key)?;

    let config = DatabaseConfig {
        version,
        outer_cipher_config: outer_header.outer_cipher_config,
        compression_config: outer_header.compression_config,
        inner_cipher_config: inner_header.inner_random_stream,
        kdf_config: outer_header.kdf_config,
        public_custom_data: outer_header.public_custom_data,
    };

    Ok((config, header_attachments, inner_decryptor, xml))
}

fn parse_outer_header(data: &[u8]) -> Result<(KDBX4OuterHeader, usize), Kdbx4OuterHeaderError> {
    // skip over the version header
    let mut pos = DatabaseVersion::get_version_header_size();

    let mut outer_cipher: Option<OuterCipherConfig> = None;
    let mut compression_config: Option<CompressionConfig> = None;
    let mut master_seed: Option<Vec<u8>> = None;
    let mut outer_iv: Option<Vec<u8>> = None;
    let mut kdf_config: Option<KdfConfig> = None;
    let mut kdf_seed: Option<Vec<u8>> = None;
    let mut public_custom_data: Option<VariantDictionary> = None;

    // parse header
    loop {
        // parse header blocks.
        //
        // every block is a triplet of (3 + entry_length) bytes with this structure:
        //
        // (
        //   entry_type: u8,                        // a numeric entry type identifier
        //   entry_length: u32,                     // length of the entry buffer
        //   entry_buffer: [u8; entry_length]       // the entry buffer
        // )

        let entry_type = data.get(pos).ok_or(Kdbx4OuterHeaderError::UnexpectedEof)?;
        let len_start = pos.checked_add(1).ok_or(Kdbx4OuterHeaderError::UnexpectedEof)?;
        let len_end = pos.checked_add(5).ok_or(Kdbx4OuterHeaderError::UnexpectedEof)?;
        let entry_length = data
            .get(len_start..len_end)
            .ok_or(Kdbx4OuterHeaderError::UnexpectedEof)?;

        let entry_length: usize = LittleEndian::read_u32(entry_length) as usize;

        let buf_end = len_end
            .checked_add(entry_length)
            .ok_or(Kdbx4OuterHeaderError::UnexpectedEof)?;
        let entry_buffer = data
            .get(len_end..buf_end)
            .ok_or(Kdbx4OuterHeaderError::UnexpectedEof)?;

        pos = buf_end;

        match *entry_type {
            HEADER_END => {
                break;
            }

            HEADER_COMMENT => {}

            HEADER_OUTER_ENCRYPTION_ID => {
                outer_cipher = Some(OuterCipherConfig::try_from(entry_buffer)?);
            }

            HEADER_COMPRESSION_ID => {
                let bytes: [u8; 4] = entry_buffer.try_into().map_err(|_| {
                    Kdbx4OuterHeaderError::InvalidFieldLength {
                        entry_type: *entry_type,
                        expected: 4,
                        actual: entry_buffer.len(),
                    }
                })?;
                compression_config = Some(CompressionConfig::try_from(u32::from_le_bytes(bytes))?);
            }

            HEADER_MASTER_SEED => master_seed = Some(entry_buffer.to_vec()),

            HEADER_ENCRYPTION_IV => outer_iv = Some(entry_buffer.to_vec()),

            HEADER_KDF_PARAMS => {
                let vd =
                    VariantDictionary::parse(entry_buffer).map_err(Kdbx4OuterHeaderError::ParseKdfConfig)?;

                let (kconf, kseed) = vd.try_into()?;
                kdf_config = Some(kconf);
                kdf_seed = Some(kseed)
            }

            HEADER_PUBLIC_CUSTOM_DATA => {
                let vd =
                    VariantDictionary::parse(entry_buffer).map_err(Kdbx4OuterHeaderError::ParseCustomData)?;

                public_custom_data = Some(vd)
            }

            _ => return Err(Kdbx4OuterHeaderError::InvalidEntry(*entry_type)),
        };
    }

    // at this point, the header needs to be fully defined - unwrap options and return errors if
    // something is missing

    fn get_or_err<T>(v: Option<T>, err: &'static str) -> Result<T, Kdbx4OuterHeaderError> {
        v.ok_or(Kdbx4OuterHeaderError::Incomplete(err))
    }

    let outer_cipher_config = get_or_err(outer_cipher, "Outer Cipher ID")?;
    let compression_config = get_or_err(compression_config, "Compression ID")?;
    let master_seed = get_or_err(master_seed, "Master seed")?;
    let outer_iv = get_or_err(outer_iv, "Outer IV")?;
    let kdf_config = get_or_err(kdf_config, "Key Derivation Function Parameters")?;
    let kdf_seed = get_or_err(kdf_seed, "Key Derivation Function Seed")?;

    Ok((
        KDBX4OuterHeader {
            outer_cipher_config,
            compression_config,
            master_seed,
            outer_iv,
            kdf_config,
            kdf_seed,
            public_custom_data,
        },
        pos,
    ))
}

/// Errors that can occur while parsing the KDBX4 outer header
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum Kdbx4OuterHeaderError {
    /// The file ended unexpectedly while parsing the outer header
    #[error("Unexpected end of file while parsing outer header")]
    UnexpectedEof,

    /// Errors related to the outer cipher configuration
    #[error(transparent)]
    OuterCipherConfig(#[from] crate::config::OuterCipherConfigError),

    /// Errors related to the compression configuration
    #[error(transparent)]
    CompressionConfig(#[from] crate::config::CompressionConfigError),

    /// Errors related to parsing the key derivation function configuration
    #[error("error parsing KDF config: {0}")]
    ParseKdfConfig(#[source] crate::format::variant_dictionary::VariantDictionaryError),

    /// Errors related to parsing the public custom data
    #[error("error parsing public custom data: {0}")]
    ParseCustomData(#[source] crate::format::variant_dictionary::VariantDictionaryError),

    /// Errors related to the key derivation function configuration
    #[error(transparent)]
    KdfConfig(#[from] crate::config::KdfConfigError),

    /// The outer header contains an entry with an unrecognized or invalid entry type identifier
    #[error("Invalid outer header entry: {0}")]
    InvalidEntry(u8),

    /// An outer header entry had an unexpected byte length
    #[error("Invalid length for outer header entry {entry_type}: expected {expected} bytes, got {actual}")]
    InvalidFieldLength {
        /// The outer header entry type identifier
        entry_type: u8,
        /// The required byte length for this entry
        expected: usize,
        /// The actual byte length present in the input
        actual: usize,
    },

    /// The outer header is missing a required field
    #[error("Outer header incomplete - missing {0}")]
    Incomplete(&'static str),
}

#[allow(clippy::type_complexity)]
fn parse_inner_header(
    data: &[u8],
) -> Result<(Vec<Value<Vec<u8>>>, KDBX4InnerHeader, usize), Kdbx4InnerHeaderError> {
    let mut pos = 0;

    let mut inner_random_stream = None;
    let mut inner_random_stream_key = None;
    let mut header_attachments = Vec::new();

    loop {
        let entry_type = *data.get(pos).ok_or(Kdbx4InnerHeaderError::UnexpectedEof)?;

        let len_start = pos.checked_add(1).ok_or(Kdbx4InnerHeaderError::UnexpectedEof)?;
        let len_end = pos.checked_add(5).ok_or(Kdbx4InnerHeaderError::UnexpectedEof)?;
        let entry_length = data
            .get(len_start..len_end)
            .ok_or(Kdbx4InnerHeaderError::UnexpectedEof)?;
        let entry_length: usize = LittleEndian::read_u32(entry_length) as usize;

        let buf_end = len_end
            .checked_add(entry_length)
            .ok_or(Kdbx4InnerHeaderError::UnexpectedEof)?;
        let entry_buffer = data
            .get(len_end..buf_end)
            .ok_or(Kdbx4InnerHeaderError::UnexpectedEof)?;

        pos = buf_end;

        match entry_type {
            INNER_HEADER_END => break,

            INNER_HEADER_RANDOM_STREAM_ID => {
                let bytes: [u8; 4] = entry_buffer.try_into().map_err(|_| {
                    Kdbx4InnerHeaderError::InvalidFieldLength {
                        entry_type,
                        expected: 4,
                        actual: entry_buffer.len(),
                    }
                })?;
                inner_random_stream = Some(InnerCipherConfig::try_from(u32::from_le_bytes(bytes))?);
            }

            // Wrapped at once so an error in a later field still wipes the key.
            INNER_HEADER_RANDOM_STREAM_KEY => {
                inner_random_stream_key = Some(Zeroizing::new(entry_buffer.to_vec()));
            }

            #[allow(clippy::indexing_slicing)] // we check entry buffer length at the beginning of the block
            INNER_HEADER_BINARY_ATTACHMENTS => {
                if entry_buffer.is_empty() {
                    return Err(Kdbx4InnerHeaderError::UnexpectedEof);
                }

                let flags = entry_buffer[0];
                let data = entry_buffer[1..].to_vec();

                let protected = flags & 0x01 != 0;

                let data = if protected {
                    Value::protected(data)
                } else {
                    Value::unprotected(data)
                };

                header_attachments.push(data);
            }

            _ => {
                return Err(Kdbx4InnerHeaderError::InvalidEntry(entry_type));
            }
        }
    }

    fn get_or_err<T>(v: Option<T>, err: &'static str) -> Result<T, Kdbx4InnerHeaderError> {
        v.ok_or(Kdbx4InnerHeaderError::Incomplete(err))
    }

    let inner_random_stream = get_or_err(inner_random_stream, "Inner random stream")?;
    let inner_random_stream_key = get_or_err(inner_random_stream_key, "Inner random stream key")?;

    let inner_header = KDBX4InnerHeader {
        inner_random_stream,
        inner_random_stream_key,
    };

    Ok((header_attachments, inner_header, pos))
}

/// Errors that can occur while parsing the KDBX4 inner header
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum Kdbx4InnerHeaderError {
    /// Errors related to the inner cipher configuration
    #[error(transparent)]
    InnerCipherConfig(#[from] crate::config::InnerCipherConfigError),

    /// Encountered an invalid header entry
    #[error("Invalid inner header entry: {0}")]
    InvalidEntry(u8),

    /// An inner header entry had an unexpected byte length
    #[error("Invalid length for inner header entry {entry_type}: expected {expected} bytes, got {actual}")]
    InvalidFieldLength {
        /// The inner header entry type identifier
        entry_type: u8,
        /// The required byte length for this entry
        expected: usize,
        /// The actual byte length present in the input
        actual: usize,
    },

    /// The inner header is missing a required field
    #[error("Inner header incomplete - missing {0}")]
    Incomplete(&'static str),

    /// The file ended unexpectedly while parsing the inner header
    #[error("Unexpected end of file while parsing inner header")]
    UnexpectedEof,
}

/// Errors that can occur while parsing a KDBX4 database
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum Kdbx4OpenError {
    /// Errors related to XML parsing of the inner database
    #[error(transparent)]
    Xml(#[from] crate::format::xml_db::ParseXmlError),

    /// Errors related to parsing the outer header of the KDBX4 file
    #[error(transparent)]
    OuterHeader(#[from] Kdbx4OuterHeaderError),

    /// Errors related to parsing the inner header of the KDBX4 file
    #[error(transparent)]
    InnerHeader(#[from] Kdbx4InnerHeaderError),

    /// The SHA256 hash of the outer header did not match the expected value, indicating that the
    /// header may be corrupted or tampered with.
    #[error("Header hash mismatch - the header may be corrupted")]
    HeaderHashMismatch,

    /// Errors related to the HMAC-verified block stream of the KDBX4 file
    #[error(transparent)]
    BlockStream(#[from] hmac_block_stream::BlockStreamError),
}

#[cfg(test)]
mod header_bounds_tests {
    use super::*;

    #[test]
    fn short_compression_id_returns_error_not_panic() {
        // KDBX 4.1 magic + version + HEADER_COMPRESSION_ID with 2 bytes instead of 4.
        let mut data = vec![0x03, 0xd9, 0xa2, 0x9a, 0x67, 0xfb, 0x4b, 0xb5, 1, 0, 4, 0];
        data.push(HEADER_COMPRESSION_ID);
        data.extend_from_slice(&2u32.to_le_bytes());
        data.extend_from_slice(&[1, 0]);
        data.push(HEADER_END);
        data.extend_from_slice(&0u32.to_le_bytes());

        assert!(matches!(
            parse_outer_header(&data),
            Err(Kdbx4OuterHeaderError::InvalidFieldLength {
                entry_type: HEADER_COMPRESSION_ID,
                expected: 4,
                actual: 2,
            })
        ));
    }

    #[test]
    fn short_inner_stream_id_returns_error_not_panic() {
        let mut inner = vec![INNER_HEADER_RANDOM_STREAM_ID];
        inner.extend_from_slice(&2u32.to_le_bytes());
        inner.extend_from_slice(&[3, 0]);
        inner.push(INNER_HEADER_END);
        inner.extend_from_slice(&0u32.to_le_bytes());

        assert!(matches!(
            parse_inner_header(&inner),
            Err(Kdbx4InnerHeaderError::InvalidFieldLength {
                entry_type: INNER_HEADER_RANDOM_STREAM_ID,
                expected: 4,
                actual: 2,
            })
        ));
    }

    #[test]
    fn kdf_limits_reject_excessive_params_before_derivation() {
        let limits = OpenLimits::default();

        let err = limits
            .validate_kdf(&KdfConfig::Argon2id {
                iterations: 2,
                memory: 2 * 1024 * 1024 * 1024,
                parallelism: 1,
                version: argon2::Version::Version13,
            })
            .unwrap_err();
        assert!(matches!(err, crate::config::ResourceLimitError::Argon2MemoryExceeded { .. }));

        let err = limits
            .validate_kdf(&KdfConfig::Argon2id {
                iterations: 10_000_000,
                memory: 1024 * 1024,
                parallelism: 1,
                version: argon2::Version::Version13,
            })
            .unwrap_err();
        assert!(matches!(
            err,
            crate::config::ResourceLimitError::Argon2IterationsExceeded { .. }
        ));

        let err = limits
            .validate_kdf(&KdfConfig::Argon2 {
                iterations: 2,
                memory: 1024 * 1024,
                parallelism: 128,
                version: argon2::Version::Version13,
            })
            .unwrap_err();
        assert!(matches!(
            err,
            crate::config::ResourceLimitError::Argon2ParallelismExceeded { .. }
        ));

        let err = limits
            .validate_kdf(&KdfConfig::Aes { rounds: 100_000_000 })
            .unwrap_err();
        assert!(matches!(err, crate::config::ResourceLimitError::AesKdfRoundsExceeded { .. }));

        // Tighter custom mobile limit rejects a 64 MiB vault immediately.
        let mobile = OpenLimits {
            max_argon2_memory: 16 * 1024 * 1024,
            ..OpenLimits::default()
        };
        assert!(matches!(
            mobile.validate_kdf(&KdfConfig::Argon2id {
                iterations: 2,
                memory: 64 * 1024 * 1024,
                parallelism: 2,
                version: argon2::Version::Version13,
            }),
            Err(crate::config::ResourceLimitError::Argon2MemoryExceeded { .. })
        ));
    }
}
