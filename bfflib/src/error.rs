use std::fmt::Display;
use std::path::PathBuf;

pub type Result<T> = core::result::Result<T, Error>;

/// General error wrapping more specific errors.
#[derive(Debug)]
pub enum Error {
    // Read errors
    /// The file had an invalid magic number. Provides the magic number read.
    InvalidFileMagic(u32),
    /// The file header checksum was invalid. Provides the stored and computed checksum values.
    InvalidFileChecksum { stored: u16, computed: u16 },
    /// The file header checksum was invalid. The checksum could not be computed due to an invalid format.
    InvalidFileChecksumFormat,
    /// An record had an invalid magic number. Provides the magic number read.
    InvalidRecordMagic(u16),
    /// The record was invalid. This also may indicate some unsupported features.
    InvalidRecord,
    /// The record had an empty file name.
    EmptyFilename,
    /// The decoding table of the record is invalid.
    BadSymbolTable,
    /// The decoding table of the record is invalid.
    InvalidLevelIndex,
    /// The decoding table of the record is invalid.
    InvalidTreelevel,
    /// The archive ends inside a record.
    TruncatedArchive,
    /// The record data ends before the record size was reached. Provides the missing byte count.
    TruncatedData { missing: u64 },
    /// A filename was not found in archive
    FileNotFound,
    /// A record path would escape the requested extraction root.
    InvalidExtractionPath(PathBuf),
    /// A symbolic link record was missing its link target.
    MissingSymlinkTarget(PathBuf),
    /// A record contains unsupported file type
    UnsupportedFileType(String),

    // Extraction errors
    /// File system entry mode could not be set. Typically should contain a `std::io::error`.
    #[allow(dead_code)]
    ModeError(Box<dyn std::error::Error + Send + Sync>),
    /// The record has no parent directory. This should never occur.
    MissingParentDir(String),

    // Other errors
    /// `std::io:error` occured.
    IoError(std::io::Error),
}

impl std::error::Error for Error {}

impl Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        use Error::*;

        match self {
            // Read errors
            BadSymbolTable => write!(f, "Invalid file format: Bad symbol table."),
            EmptyFilename => {
                write!(f, "Record having an empty filename will be skipped.")
            }
            TruncatedArchive => write!(f, "Invalid file format: The archive ends inside a record."),
            TruncatedData { missing } => write!(
                f,
                "Invalid file format: Record data ends {missing} bytes before the record size."
            ),
            InvalidFileMagic(magic) => write!(
                f,
                "Invalid file format: File has an invalid magic number '{magic}'."
            ),
            InvalidFileChecksum { stored, computed } => write!(
                f,
                "Invalid file format: File header checksum mismatch (stored 0x{stored:04X}, computed 0x{computed:04X})."
            ),
            InvalidFileChecksumFormat => write!(
                f,
                "Invalid file format: File header checksum could not be computed due to an invalid format."
            ),
            InvalidLevelIndex => {
                write!(f, "Invalid file format: Invalid level index found.")
            }
            InvalidRecordMagic(magic) => write!(
                f,
                "Invalid file format: Record has an invalid magic number '{magic}'."
            ),
            InvalidRecord => write!(f, "Invalid or unsupported record found."),
            InvalidTreelevel => {
                write!(f, "Invalid file format: Invalid tree levels.")
            }
            FileNotFound => write!(f, "Filename wasn't found in archive."),
            InvalidExtractionPath(path) => write!(
                f,
                "Record path escapes extraction root and was rejected: {}",
                path.display()
            ),
            MissingSymlinkTarget(path) => write!(
                f,
                "Symbolic link record is missing a link target: {}",
                path.display()
            ),
            UnsupportedFileType(s) => write!(f, "The file type of the record is unsupported: {s}."),

            // Extraction errors
            ModeError(mode_error) => {
                write!(f, "Failed to set file modes: {mode_error}")
            }
            MissingParentDir(path) => write!(f, "Directory is impossible: {path}"),

            // Other errors
            IoError(io_error) => write!(f, "{io_error}"),
        }
    }
}

impl From<std::io::Error> for Error {
    /// Unwraps errors of this crate that were passed through an `std::io::Error`, e.g. by a [std::io::Read]
    /// implementation.
    fn from(value: std::io::Error) -> Self {
        match value.downcast::<Error>() {
            Ok(error) => error,
            Err(value) => Error::IoError(value),
        }
    }
}
