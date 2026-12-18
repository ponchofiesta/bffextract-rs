use std::{
    fs::{self, File, FileTimes, Metadata, OpenOptions},
    io::{self, BufRead, BufWriter, Read, Seek, Take, Write, copy},
    path::{Path, PathBuf},
    time::SystemTime,
};

use file_mode::FileType;
#[cfg(unix)]
use std::os::unix::fs::{PermissionsExt, fchown, lchown, symlink};
#[cfg(windows)]
use std::os::windows::fs::OpenOptionsExt;

use crate::{Error, Result, archive::Record, attribute, bff::HUFFMAN_MAGIC, huffman::HuffmanDecoder};

#[derive(Debug)]
pub struct ExtractedEntry {
    pub record: PathBuf,
    pub destination: PathBuf,
}

#[derive(Debug)]
pub struct SkippedEntry {
    pub record: PathBuf,
    pub destination: PathBuf,
    pub error: Error,
}

#[derive(Debug)]
pub struct ExtractionWarning {
    pub record: PathBuf,
    pub destination: PathBuf,
    pub message: String,
}

#[derive(Debug, Default)]
pub struct ExtractionReport {
    pub extracted_entries: Vec<ExtractedEntry>,
    pub skipped_entries: Vec<SkippedEntry>,
    pub warnings: Vec<ExtractionWarning>,
}

pub(crate) enum ExtractionDisposition {
    Extracted,
    ExtractedWithWarning(String),
    Skipped(Error),
}

pub(crate) struct ArchiveSource<R> {
    reader: R,
}

impl<R> ArchiveSource<R> {
    pub(crate) fn new(reader: R) -> Self {
        Self { reader }
    }
}

impl<R: BufRead + Seek> ArchiveSource<R> {
    pub(crate) fn open<'a>(&'a mut self, record: &Record) -> Result<Option<RecordReader<'a>>> {
        open_record_reader(&mut self.reader, record, false)
    }

    pub(crate) fn open_raw<'a>(&'a mut self, record: &Record) -> Result<Option<RecordReader<'a>>> {
        open_record_reader(&mut self.reader, record, true)
    }

    pub(crate) fn read_text(&mut self, record: &Record) -> Result<Option<String>> {
        if !record
            .mode()
            .file_type()
            .is_some_and(|file_type| file_type.is_regular_file())
        {
            return Ok(None);
        }

        seek_to(&mut self.reader, record.file_position())?;
        let mut buf = Vec::new();
        (&mut self.reader).take(record.data_size()).read_to_end(&mut buf)?;

        Ok(String::from_utf8(buf).ok())
    }
}

/// Move `reader` to `position`. A relative seek keeps the buffered data of a buffered reader where possible.
fn seek_to<R: Seek>(reader: &mut R, position: u64) -> io::Result<()> {
    let current = reader.stream_position()?;
    reader.seek_relative(position.wrapping_sub(current) as i64)
}

/// A reader to handle different file types
///
/// Reading fails with [io::ErrorKind::UnexpectedEof] if the archive ends before the record data.
pub enum RecordReader<'a> {
    Raw(Take<&'a mut dyn BufRead>),
    Huffman(HuffmanDecoder<Take<&'a mut dyn BufRead>>),
}

impl<'a> Read for RecordReader<'a> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        match self {
            RecordReader::Raw(reader) => {
                let read = reader.read(buf)?;
                if read == 0 && !buf.is_empty() && reader.limit() > 0 {
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        Error::TruncatedData {
                            missing: reader.limit(),
                        },
                    ));
                }
                Ok(read)
            }
            RecordReader::Huffman(reader) => reader.read(buf),
        }
    }
}

/// Write the content of `reader` to a new file at `destination`, replacing a non-directory entry there.
///
/// The file is removed again if writing fails, so no partial file is left behind.
pub(crate) fn extract_file<R: Read>(reader: &mut R, destination: &Path) -> Result<File> {
    remove_non_directory(destination)?;
    // `create_new` never follows a symlink at `destination`.
    let file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(destination)?;
    let written = (|| {
        let mut writer = BufWriter::new(&file);
        copy(reader, &mut writer)?;
        // Dropping a BufWriter discards flush errors.
        writer.flush()
    })();
    match written {
        Ok(()) => Ok(file),
        Err(error) => {
            drop(file);
            // The write error is the one to report.
            let _ = fs::remove_file(destination);
            Err(error.into())
        }
    }
}

/// Extract `record` to the path the user chose for it and restore its attributes, directories included.
pub(crate) fn extract_record_to<R: BufRead + Seek>(
    source: &mut ArchiveSource<R>,
    record: &Record,
    destination: &Path,
    attributes: u8,
) -> Result<()> {
    let root = destination.parent().unwrap_or(destination);
    let mut extractor = Extractor::new(root, attributes);
    extractor.extract(source, record, destination)?;
    if is_directory(record) {
        extractor.restore_directory_attributes(destination, record)?;
    }
    Ok(())
}

/// Whether `record` describes a directory.
pub(crate) fn is_directory(record: &Record) -> bool {
    record
        .mode()
        .file_type()
        .is_some_and(|file_type| file_type.is_directory())
}

/// Extracts records below an extraction root without ever following a symbolic link below it.
///
/// A record whose parent path passes through a symlink is rejected with [Error::InvalidExtractionPath], and an
/// existing non-directory entry at the destination is replaced instead of written through. Extraction never
/// removes a directory, so a directory verified once stays one.
pub(crate) struct Extractor<'a> {
    root: &'a Path,
    attributes: u8,
    /// Last directory verified to be a real directory below `root`.
    verified_dir: Option<PathBuf>,
}

impl<'a> Extractor<'a> {
    pub(crate) fn new(root: &'a Path, attributes: u8) -> Self {
        Self {
            root,
            attributes,
            verified_dir: None,
        }
    }

    /// Extract `record` to `target`, which is `root` or lies below it.
    ///
    /// Restoring the attributes of a directory is left to [Self::restore_directory_attributes], so it can be
    /// done once the directory content is extracted. The extraction root keeps its attributes.
    pub(crate) fn extract<R: BufRead + Seek>(
        &mut self,
        source: &mut ArchiveSource<R>,
        record: &Record,
        target: &Path,
    ) -> Result<()> {
        let file_type = record.mode().file_type();
        if target == self.root {
            // The record of the extraction root itself, e.g. `./`.
            if !is_directory(record) {
                return Err(Error::InvalidExtractionPath(record.filename().to_path_buf()));
            }
            return Ok(fs::create_dir_all(self.root)?);
        }
        self.prepare_parent(target, record)?;

        match file_type {
            Some(file_type) if file_type.is_directory() => {
                ensure_directory(target, true, record)?;
                self.verified_dir = Some(target.to_path_buf());
                Ok(())
            }
            Some(file_type) if file_type.is_regular_file() => {
                let mut reader = source.open(record)?.ok_or(Error::FileNotFound)?;
                let file = extract_file(&mut reader, target)?;
                Ok(restore_attributes(&file, record, self.attributes)?)
            }
            #[cfg(unix)]
            Some(file_type) if file_type.is_symbolic_link() => {
                let link_target = record
                    .symlink()
                    .ok_or_else(|| Error::MissingSymlinkTarget(record.filename().to_path_buf()))?;
                remove_non_directory(target)?;
                symlink(link_target, target)?;
                // Mode and timestamps of the link itself cannot be set with std; setting them through the link
                // would modify its target.
                if self.attributes & attribute::ATTRIBUTE_OWNERS > 0 {
                    lchown(target, Some(record.uid()), Some(record.gid()))?;
                }
                Ok(())
            }
            _ => Err(Error::UnsupportedFileType(format!("{file_type:?}"))),
        }
    }

    /// Extract like [Self::extract], but create an empty file for unsupported file types.
    pub(crate) fn extract_best_effort<R: BufRead + Seek>(
        &mut self,
        source: &mut ArchiveSource<R>,
        record: &Record,
        target: &Path,
    ) -> ExtractionDisposition {
        match self.extract(source, record, target) {
            Ok(()) => ExtractionDisposition::Extracted,
            Err(Error::UnsupportedFileType(_))
                if record
                    .mode()
                    .file_type()
                    .is_some_and(is_unsupported_filetype) =>
            {
                let warning = format!(
                    "Unsupported file type {:?}. Will create an empty file instead.",
                    record.mode().file_type()
                );
                // `extract` prepared the parent before it rejected the file type.
                let fallback = extract_file(&mut io::empty(), target).and_then(|file| {
                    Ok(restore_attributes(&file, record, self.attributes)?)
                });
                match fallback {
                    Ok(()) => ExtractionDisposition::ExtractedWithWarning(warning),
                    Err(error) => ExtractionDisposition::Skipped(error),
                }
            }
            Err(error) => ExtractionDisposition::Skipped(error),
        }
    }

    /// Restore the attributes of a directory extracted by [Self::extract].
    pub(crate) fn restore_directory_attributes(&self, path: &Path, record: &Record) -> io::Result<()> {
        if self.attributes == attribute::ATTRIBUTE_NONE {
            return Ok(());
        }
        // Extraction never replaces a directory, so `path` still is the directory verified for the record.
        restore_attributes(&open_directory(path)?, record, self.attributes)
    }

    /// Make every directory between `root` and the parent of `target` a real directory.
    fn prepare_parent(&mut self, target: &Path, record: &Record) -> Result<()> {
        let parent = target.parent().unwrap_or(self.root);
        // `root` is an ancestor of every verified directory, so a common ancestor is always found.
        let verified = self
            .verified_dir
            .as_deref()
            .and_then(|verified| verified.ancestors().find(|dir| parent.starts_with(dir)));
        let mut dir = match verified {
            Some(dir) => dir.to_path_buf(),
            None => {
                fs::create_dir_all(self.root)?;
                self.root.to_path_buf()
            }
        };
        let missing = parent
            .strip_prefix(&dir)
            .map_err(|_| Error::InvalidExtractionPath(record.filename().to_path_buf()))?;
        for component in missing.components() {
            dir.push(component);
            ensure_directory(&dir, false, record)?;
        }
        self.verified_dir = Some(dir);
        Ok(())
    }
}

/// Make `path` a directory, replacing a non-directory entry there. A symlink is only replaced if
/// `replace_symlink` is set and rejected otherwise.
fn ensure_directory(path: &Path, replace_symlink: bool, record: &Record) -> Result<()> {
    match fs::symlink_metadata(path) {
        Ok(metadata) if metadata.is_dir() => return Ok(()),
        Ok(metadata) if metadata.file_type().is_symlink() && !replace_symlink => {
            return Err(Error::InvalidExtractionPath(record.filename().to_path_buf()));
        }
        Ok(metadata) => remove_entry(path, &metadata)?,
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => return Err(error.into()),
    }
    Ok(fs::create_dir(path)?)
}

/// Remove a non-directory entry at `path`, so creating `path` cannot write through a symlink.
fn remove_non_directory(path: &Path) -> io::Result<()> {
    match fs::symlink_metadata(path) {
        Ok(metadata) if !metadata.is_dir() => remove_entry(path, &metadata),
        // Creating the entry fails on the directory.
        Ok(_) => Ok(()),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error),
    }
}

#[cfg_attr(not(windows), allow(unused_variables))]
fn remove_entry(path: &Path, metadata: &Metadata) -> io::Result<()> {
    #[cfg(windows)]
    {
        use std::os::windows::fs::FileTypeExt;
        if metadata.file_type().is_symlink_dir() {
            return fs::remove_dir(path);
        }
    }
    fs::remove_file(path)
}

fn is_unsupported_filetype(filetype: FileType) -> bool {
    let unsup = filetype.is_block_device()
        || filetype.is_character_device()
        || filetype.is_fifo()
        || filetype.is_socket();

    #[cfg(windows)]
    let unsup = unsup || filetype.is_symbolic_link();

    unsup
}

fn open_record_reader<'a, R: BufRead + Seek>(
    reader: &'a mut R,
    record: &Record,
    raw: bool,
) -> Result<Option<RecordReader<'a>>> {
    match record.mode().file_type() {
        Some(file_type) if file_type.is_regular_file() => {
            seek_to(reader, record.file_position())?;
            let take = (reader as &mut dyn BufRead).take(record.data_size());
            let record_reader = if record.magic() == HUFFMAN_MAGIC && record.size() > 0 && !raw {
                RecordReader::Huffman(HuffmanDecoder::new(take, record.size() as u64)?)
            } else {
                RecordReader::Raw(take)
            };
            Ok(Some(record_reader))
        }
        _ => Err(Error::UnsupportedFileType(format!(
            "{:?}",
            record.mode().file_type()
        ))),
    }
}

/// Restore the selected attributes of `record` on an open file or directory.
pub(crate) fn restore_attributes(file: &File, record: &Record, attributes: u8) -> io::Result<()> {
    #[cfg(unix)]
    {
        if attributes & attribute::ATTRIBUTE_OWNERS > 0 {
            fchown(file, Some(record.uid()), Some(record.gid()))?;
        }
        if attributes & attribute::ATTRIBUTE_PERMISSIONS > 0 {
            file.set_permissions(fs::Permissions::from_mode(record.header().mode & 0o7777))?;
        }
    }
    if attributes & attribute::ATTRIBUTE_TIMESTAMPS > 0 {
        file.set_times(
            FileTimes::new()
                .set_accessed(SystemTime::from(record.adate().and_utc()))
                .set_modified(SystemTime::from(record.mdate().and_utc())),
        )?;
    }
    Ok(())
}

/// Open a directory with enough access to update its attributes.
fn open_directory(path: &Path) -> io::Result<File> {
    let mut options = OpenOptions::new();
    #[cfg(windows)]
    {
        const FILE_WRITE_ATTRIBUTES: u32 = 0x0100;
        // Required to open directories.
        const FILE_FLAG_BACKUP_SEMANTICS: u32 = 0x0200_0000;
        options
            .access_mode(FILE_WRITE_ATTRIBUTES)
            .custom_flags(FILE_FLAG_BACKUP_SEMANTICS);
    }
    #[cfg(not(windows))]
    options.read(true);
    options.open(path)
}
