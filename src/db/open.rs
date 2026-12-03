use thiserror::Error;

use crate::{
    config::{DatabaseVersion, OpenLimits},
    db::Database,
    format::{
        kdb::parse_kdb,
        kdbx3::{decrypt_kdbx3_with_limits, parse_kdbx3_with_limits},
        kdbx4::{decrypt_kdbx4_with_limits, parse_kdbx4_with_limits},
        DatabaseVersionParseError,
    },
    DatabaseKey,
};

impl Database {
    /// Parse a database from a std::io::Read using default [`OpenLimits`].
    pub fn open(source: &mut dyn std::io::Read, key: DatabaseKey) -> Result<Database, DatabaseOpenError> {
        Database::open_with_limits(source, key, OpenLimits::default())
    }

    /// Parse a database from a std::io::Read while enforcing the given [`OpenLimits`].
    pub fn open_with_limits(
        source: &mut dyn std::io::Read,
        key: DatabaseKey,
        limits: OpenLimits,
    ) -> Result<Database, DatabaseOpenError> {
        // The caller may have recovered this file from a protected envelope.
        let mut data = zeroize::Zeroizing::new(Vec::new());
        source.read_to_end(&mut data)?;

        Database::parse_with_limits(data.as_ref(), key, limits)
    }

    /// Parse a database from a byte slice using default [`OpenLimits`].
    pub fn parse(data: &[u8], key: DatabaseKey) -> Result<Database, DatabaseOpenError> {
        Database::parse_with_limits(data, key, OpenLimits::default())
    }

    /// Parse a database from a byte slice while enforcing the given [`OpenLimits`].
    pub fn parse_with_limits(
        data: &[u8],
        key: DatabaseKey,
        limits: OpenLimits,
    ) -> Result<Database, DatabaseOpenError> {
        let database_version = DatabaseVersion::parse(data)?;

        match database_version {
            DatabaseVersion::KDB(_) => parse_kdb(data, &key),
            DatabaseVersion::KDB2(_) => Err(DatabaseOpenError::UnsupportedVersion),
            DatabaseVersion::KDB3(_) => parse_kdbx3_with_limits(data, &key, limits),
            DatabaseVersion::KDB4(_) => parse_kdbx4_with_limits(data, &key, limits),
        }
    }

    /// Helper function to load a database into its internal XML chunks using default [`OpenLimits`].
    pub fn get_xml(source: &mut dyn std::io::Read, key: DatabaseKey) -> Result<Vec<u8>, DatabaseOpenError> {
        Database::get_xml_with_limits(source, key, OpenLimits::default())
    }

    /// Helper function to load a database into its internal XML chunks while enforcing [`OpenLimits`].
    pub fn get_xml_with_limits(
        source: &mut dyn std::io::Read,
        key: DatabaseKey,
        limits: OpenLimits,
    ) -> Result<Vec<u8>, DatabaseOpenError> {
        // The caller may have recovered this file from a protected envelope.
        let mut data = zeroize::Zeroizing::new(Vec::new());
        source.read_to_end(&mut data)?;

        let database_version = DatabaseVersion::parse(data.as_ref())?;

        let data = match database_version {
            DatabaseVersion::KDB(_) => return Err(DatabaseOpenError::UnsupportedVersion),
            DatabaseVersion::KDB2(_) => return Err(DatabaseOpenError::UnsupportedVersion),
            DatabaseVersion::KDB3(_) => decrypt_kdbx3_with_limits(data.as_ref(), &key, limits)?.2,
            DatabaseVersion::KDB4(_) => decrypt_kdbx4_with_limits(data.as_ref(), &key, limits)?.3.to_vec(),
        };

        Ok(data)
    }

    /// Get the version of a database without decrypting it
    pub fn get_version(source: &mut dyn std::io::Read) -> Result<DatabaseVersion, DatabaseOpenError> {
        let mut data = vec![0; DatabaseVersion::get_version_header_size()];
        source.read_exact(&mut data)?;
        let version = DatabaseVersion::parse(data.as_ref())?;
        Ok(version)
    }
}

/// Errors that can occur when opening a database
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum DatabaseOpenError {
    /// I/O errors that can occur while reading the database from the source
    #[error(transparent)]
    Io(#[from] std::io::Error),

    /// An unexpected end of file was encountered while reading the database
    #[error("Unexpected end of file")]
    UnexpectedEof,

    /// Errors related to parsing the database version from the file header
    #[error(transparent)]
    VersionParse(#[from] DatabaseVersionParseError),

    /// Attempted to open a database with an unsupported version
    #[error("Unsupported database version")]
    UnsupportedVersion,

    /// Errors related to the database key, such as incorrect keys
    #[error(transparent)]
    Key(#[from] crate::key::DatabaseKeyError),

    /// Errors related to decryption
    #[error(transparent)]
    Cryptography(#[from] crate::crypt::CryptographyError),

    /// Errors related to parsing the database format
    #[error(transparent)]
    Format(#[from] DatabaseFormatError),

    /// The file requested resources exceeding the configured [`OpenLimits`]
    #[error(transparent)]
    ResourceLimitExceeded(#[from] crate::config::ResourceLimitError),
}

/// Format-specific database parsing errors
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum DatabaseFormatError {
    /// Errors related to parsing KDB files
    #[error(transparent)]
    Kdb(#[from] crate::format::kdb::KdbOpenError),

    /// Errors related to parsing KDBX3 files
    #[error(transparent)]
    Kdbx3(#[from] crate::format::kdbx3::Kdbx3OpenError),

    /// Errors related to parsing KDBX4 files
    #[error(transparent)]
    Kdbx4(#[from] crate::format::kdbx4::Kdbx4OpenError),
}
