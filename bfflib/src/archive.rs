//! Reading an BFF archive

use std::{
    io::{self, BufRead, BufReader, Read, Seek, SeekFrom},
    path::{Component, Path, PathBuf},
};

use chrono::{DateTime, NaiveDateTime, Utc};
use file_mode::Mode;
use normalize_path::NormalizePath;

use crate::{Error, Result};
use crate::{
    acl::{
        AIXC_ACL_MODE_FLAG, RecordAcl, S_IXACL, TRAILER_INLINE_ACL_BYTES, build_acl_data,
        format_acl_text,
    },
    attribute,
    bff::{
        FILE_MAGIC, FileHeader, HEADER_MAGICS, RecordHeader, compute_file_header_checksum,
        read_aligned_string,
    },
    extract::{
        ArchiveSource, ExtractionDisposition, extract_record_best_effort_with_attr,
        extract_record_with_attr,
    },
};

pub use crate::acl::{
    AclData, AclEntry, AclMetadata, AclPrincipalType, AixcAcl, AixcPermissions, Nfs4Acl,
    Nfs4AclEntry, Nfs4AclPrincipal,
};
pub use crate::extract::RecordReader;
pub use crate::extract::{ExtractedEntry, ExtractionReport, ExtractionWarning, SkippedEntry};

#[derive(Clone, Copy)]
enum RecordScanMode {
    Strict,
    BestEffort,
}

/// Read BFF [FileHeader] from the reader
fn read_file_header<R: Read>(reader: &mut R) -> Result<FileHeader> {
    let mut header_bytes = [0u8; std::mem::size_of::<FileHeader>()];
    reader.read_exact(&mut header_bytes)?;
    let file_header =
        unsafe { std::ptr::read_unaligned(header_bytes.as_ptr().cast::<FileHeader>()) };
    if file_header.magic != FILE_MAGIC {
        let magic = file_header.magic;
        return Err(Error::InvalidFileMagic(magic));
    }

    let stored_checksum = file_header.stored_checksum();
    if stored_checksum != 0 {
        let computed_checksum =
            compute_file_header_checksum(&header_bytes).ok_or(Error::InvalidFileChecksumFormat)?;
        if stored_checksum != computed_checksum {
            return Err(Error::InvalidFileChecksum {
                stored: stored_checksum,
                computed: computed_checksum,
            });
        }
    }

    Ok(file_header)
}

fn is_offset_record(record_header: &RecordHeader) -> bool {
    record_header.format_marker() == 0x07
}

/// Sequential reader over the records of an archive.
///
/// Tracks the stream position itself, so skipping payloads needs no position queries and stays within the
/// buffer of a buffered reader where possible.
struct RecordScanner<'a, R> {
    reader: &'a mut R,
    mode: RecordScanMode,
    pos: u64,
    end: u64,
}

impl<'a, R: Read + Seek> RecordScanner<'a, R> {
    /// Start scanning at the current position of `reader`.
    fn new(reader: &'a mut R, mode: RecordScanMode) -> Result<Self> {
        let pos = reader.stream_position()?;
        let end = reader.seek(SeekFrom::End(0))?;
        reader.seek(SeekFrom::Start(pos))?;
        Ok(Self {
            reader,
            mode,
            pos,
            end,
        })
    }

    fn skip(&mut self, len: u64) -> Result<()> {
        if len > 0 {
            let offset = i64::try_from(len).map_err(|_| Error::TruncatedArchive)?;
            self.reader.seek_relative(offset)?;
            self.pos += len;
        }
        Ok(())
    }

    /// Continue scanning at the 8-byte boundary following `record_start`.
    fn resync(&mut self, record_start: u64) -> Result<()> {
        let target = record_start + 8;
        self.reader
            .seek_relative(target as i64 - self.pos as i64)?;
        self.pos = target;
        Ok(())
    }

    /// Fill `buf` as far as the stream allows. Returns the number of bytes read.
    fn read_up_to(&mut self, buf: &mut [u8]) -> Result<usize> {
        let mut filled = 0;
        while filled < buf.len() {
            match self.read(&mut buf[filled..]) {
                Ok(0) => break,
                Ok(read) => filled += read,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(e) => return Err(e.into()),
            }
        }
        Ok(filled)
    }

    /// Read the next [Record]. Returns `None` at the end of the archive.
    fn next_record(&mut self) -> Result<Option<Record>> {
        let mut header_bytes = [0u8; std::mem::size_of::<RecordHeader>()];
        match self.read_up_to(&mut header_bytes)? {
            0 => return Ok(None),
            read if read < header_bytes.len() => return Err(Error::TruncatedArchive),
            _ => {}
        }
        let record_header: RecordHeader =
            unsafe { std::ptr::read_unaligned(header_bytes.as_ptr().cast()) };
        if !matches!(record_header.format_marker(), 0x0b | 0x07) {
            return Err(Error::InvalidRecord);
        }
        let magic = record_header.magic;
        if !HEADER_MAGICS.contains(&magic) {
            return Err(Error::InvalidRecordMagic(magic));
        }

        self.read_record_body(record_header).map_err(|e| match e {
            Error::IoError(e) if e.kind() == io::ErrorKind::UnexpectedEof => {
                Error::TruncatedArchive
            }
            e => e,
        })
    }

    fn read_record_body(&mut self, record_header: RecordHeader) -> Result<Option<Record>> {
        let filename = read_aligned_string(self)?;

        // Record is a symlink and we need to read the symlink target too
        let mut symlink = None;
        if record_header.mode & 0xF000 == 0xA000 {
            symlink = Some(read_aligned_string(self)?);
        }

        let mut trailer_bytes = [0u8; std::mem::size_of::<RecordAcl>()];
        self.read_exact(&mut trailer_bytes)?;
        let record_trailer: RecordAcl =
            unsafe { std::ptr::read_unaligned(trailer_bytes.as_ptr().cast()) };

        // The ACL payload is partially embedded inside the trailer struct itself:
        // `acl_payload_bytes` holds the first TRAILER_INLINE_ACL_BYTES (24) bytes.
        // When acl_len > 24, the remaining bytes follow immediately in the stream,
        // padded to a multiple of 16 bytes.
        let acl_payload = if record_header.mode & S_IXACL > 0 && record_trailer.acl_len > 0 {
            let acl_len = record_trailer.acl_len as usize;
            let mut payload =
                record_trailer.acl_payload_bytes[..acl_len.min(TRAILER_INLINE_ACL_BYTES)].to_vec();
            if acl_len > TRAILER_INLINE_ACL_BYTES {
                if (acl_len - TRAILER_INLINE_ACL_BYTES) as u64 > self.end.saturating_sub(self.pos) {
                    return Err(Error::TruncatedArchive);
                }
                payload.resize(acl_len, 0);
                self.read_exact(&mut payload[TRAILER_INLINE_ACL_BYTES..])?;
            }
            self.skip((acl_len.next_multiple_of(16) - acl_len) as u64)?;
            Some(payload)
        } else {
            None
        };

        // Variable-length ACL payloads are padded to the next 8-byte boundary
        // before the file data or next record begins.
        self.skip(self.pos.next_multiple_of(8) - self.pos)?;

        let position = self.pos;
        let data_size = record_header.data_size();
        if matches!(self.mode, RecordScanMode::Strict) && position + data_size > self.end {
            return Err(Error::TruncatedArchive);
        }
        self.skip(data_size.next_multiple_of(8))?;

        if is_offset_record(&record_header) {
            return Ok(None);
        }

        Ok(Some(Record::new(
            record_header,
            record_trailer,
            acl_payload,
            PathBuf::from(filename),
            symlink.map(PathBuf::from),
            position,
        )))
    }
}

impl<R: Read> Read for RecordScanner<'_, R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let read = self.reader.read(buf)?;
        self.pos += read as u64;
        Ok(read)
    }
}

/// Read all [Record]s from the current position of the reader.
fn read_records<R: Read + Seek>(reader: &mut R, mode: RecordScanMode) -> Result<Vec<Record>> {
    let mut scanner = RecordScanner::new(reader, mode)?;
    let mut records = vec![];
    loop {
        let record_start = scanner.pos;
        match scanner.next_record() {
            Ok(Some(record)) => records.push(record),
            Ok(None) => break,
            Err(e) => match (mode, e) {
                (RecordScanMode::BestEffort, Error::TruncatedArchive) => break,
                (
                    RecordScanMode::BestEffort,
                    Error::InvalidRecord | Error::InvalidRecordMagic(_),
                ) => scanner.resync(record_start)?,
                (_, e) => return Err(e),
            },
        }
    }
    Ok(records)
}

/// Find a [Record] by its filename
fn record_by_filename<'a, P: AsRef<Path>>(
    records: &'a [Record],
    filename: P,
) -> Option<&'a Record> {
    records
        .iter()
        .find(|record| record.filename() == filename.as_ref())
}

fn record_index_by_filename<P: AsRef<Path>>(records: &[Record], filename: P) -> Option<usize> {
    records
        .iter()
        .position(|record| record.filename() == filename.as_ref())
}

fn validated_extraction_path<P: AsRef<Path>, Q: AsRef<Path>>(
    destination_root: P,
    record_path: Q,
) -> Result<PathBuf> {
    let destination_root = destination_root.as_ref();
    let mut validated = PathBuf::from(destination_root);

    for component in record_path.as_ref().components() {
        match component {
            Component::CurDir => {}
            Component::Normal(segment) => validated.push(segment),
            Component::Prefix(_) | Component::RootDir | Component::ParentDir => {
                return Err(Error::InvalidExtractionPath(
                    record_path.as_ref().to_path_buf(),
                ));
            }
        }
    }

    Ok(validated)
}

/// A BFF archive
///
/// Reads are buffered internally; the reader needs no extra buffering.
pub struct Archive<R> {
    source: ArchiveSource<BufReader<R>>,
    header: FileHeader,
    records_start_pos: u64,
    records: Vec<Record>,
}

impl<R: Read + Seek> Archive<R> {
    /// Creates a new Archive instance using strict record parsing.
    pub fn new(reader: R) -> Result<Self> {
        Self::from_reader_with_mode(reader, RecordScanMode::Strict)
    }

    /// Creates a new Archive instance using explicit strict record parsing.
    pub fn new_strict(reader: R) -> Result<Self> {
        Self::new(reader)
    }

    /// Creates a new Archive instance using explicit best-effort scanning.
    pub fn scan(reader: R) -> Result<Self> {
        Self::from_reader_with_mode(reader, RecordScanMode::BestEffort)
    }

    fn from_reader_with_mode(reader: R, mode: RecordScanMode) -> Result<Self> {
        let mut reader = BufReader::new(reader);
        let header = read_file_header(&mut reader)?;
        let records_start_pos = reader.stream_position()?;
        let mut records = read_records(&mut reader, mode)?;
        attach_nfs4_acl_texts(&mut reader, &mut records)?;
        let archive = Self {
            source: ArchiveSource::new(reader),
            header,
            records_start_pos,
            records,
        };
        Ok(archive)
    }

    /// Returns the archive records
    pub fn records(&self) -> &[Record] {
        &self.records
    }

    /// Returns the [FileHeader] of the archive
    pub fn header(&self) -> &FileHeader {
        &self.header
    }

    /// Returns the position of the first record in the BFF file
    pub fn records_start_pos(&self) -> u64 {
        self.records_start_pos
    }

    /// Finds a [Record] by its filename. Return [None] if the filename wasn't found.
    pub fn record_by_filename<P: AsRef<Path>>(&self, filename: P) -> Option<&Record> {
        record_by_filename(&self.records, filename)
    }

    fn record_index_by_filename<P: AsRef<Path>>(&self, filename: P) -> Option<usize> {
        record_index_by_filename(&self.records, filename)
    }

    /// Creates a reader for a specific file.
    pub fn file<'a, P: AsRef<Path>>(&'a mut self, filename: P) -> Result<Option<RecordReader<'a>>> {
        let index = self
            .record_index_by_filename(&filename)
            .ok_or(Error::FileNotFound)?;
        let (source, records) = (&mut self.source, &self.records);
        source.open(&records[index])
    }

    /// Creates a raw reader for a specific file without decoding.
    pub fn raw_file<'a, P: AsRef<Path>>(
        &'a mut self,
        filename: P,
    ) -> Result<Option<RecordReader<'a>>> {
        let index = self
            .record_index_by_filename(&filename)
            .ok_or(Error::FileNotFound)?;
        let (source, records) = (&mut self.source, &self.records);
        source.open_raw(&records[index])
    }

    /// Extract a single file of the archive by filename.
    pub fn extract_file_by_name<P: AsRef<Path>, D: AsRef<Path>>(
        &mut self,
        filename: P,
        destination: D,
    ) -> Result<()> {
        self.extract_file_by_name_with_attr(filename, destination, attribute::ATTRIBUTE_DEFAULT)
    }

    /// Extract a single file of the archive by filename and set file modes to be extracted.
    pub fn extract_file_by_name_with_attr<P: AsRef<Path>, D: AsRef<Path>>(
        &mut self,
        filename: P,
        destination: D,
        attributes: u8,
    ) -> Result<()> {
        let index = self
            .record_index_by_filename(&filename)
            .ok_or(Error::FileNotFound)?;
        let (source, records) = (&mut self.source, &self.records);
        extract_record_with_attr(source, &records[index], destination, attributes)
    }

    /// Extract a single file of the archive.
    pub fn extract_file<D: AsRef<Path>>(&mut self, record: &Record, destination: D) -> Result<()> {
        self.extract_file_with_attr(record, destination, attribute::ATTRIBUTE_DEFAULT)
    }

    /// Extract a single file of the archive and set file modes to be extracted
    pub fn extract_file_with_attr<D: AsRef<Path>>(
        &mut self,
        record: &Record,
        destination: D,
        attributes: u8,
    ) -> Result<()> {
        extract_record_with_attr(&mut self.source, record, destination, attributes)
    }

    /// Extract the whole archive to a target directory and filter the files by a callback function.
    pub fn extract<'a, P: AsRef<Path>>(&'a mut self, destination: P) -> Result<()> {
        self.extract_when(destination, |_| true)
    }

    /// Extract the whole archive to a target directory and filter the files by a callback function.
    ///
    /// `when` is a callback function returning `true` to extract the record or `false` to skip the record.
    pub fn extract_when<'a, P, C>(&'a mut self, destination: P, when: C) -> Result<()>
    where
        P: AsRef<Path>,
        C: Fn(&Record) -> bool,
    {
        self.extract_when_with_attr(destination, attribute::ATTRIBUTE_DEFAULT, when)
    }

    /// Extract the whole archive to a target directory and filter the files by a callback function and set file modes to be extracted.
    ///
    /// `when` is a callback function returning `true` to extract the record or `false` to skip the record.
    pub fn extract_when_with_attr<'a, P, C>(
        &'a mut self,
        destination: P,
        attributes: u8,
        when: C,
    ) -> Result<()>
    where
        P: AsRef<Path>,
        C: Fn(&Record) -> bool,
    {
        let source = &mut self.source;
        for record in self.records.iter() {
            if when(record) {
                let target_path =
                    validated_extraction_path(destination.as_ref(), record.filename())?.normalize();
                extract_record_with_attr(source, record, &target_path, attributes)?;
            }
        }
        Ok(())
    }

    /// Extract the whole archive in best-effort mode and return a report.
    pub fn extract_when_best_effort_with_attr<'a, P, C>(
        &'a mut self,
        destination: P,
        attributes: u8,
        when: C,
    ) -> Result<ExtractionReport>
    where
        P: AsRef<Path>,
        C: Fn(&Record) -> bool,
    {
        let source = &mut self.source;
        let mut report = ExtractionReport::default();

        for record in self.records.iter() {
            if !when(record) {
                continue;
            }

            let target_path =
                match validated_extraction_path(destination.as_ref(), record.filename()) {
                    Ok(path) => path.normalize(),
                    Err(error) => {
                        report.skipped_entries.push(SkippedEntry {
                            record: record.filename().to_path_buf(),
                            destination: destination.as_ref().to_path_buf(),
                            error,
                        });
                        continue;
                    }
                };
            match extract_record_best_effort_with_attr(source, record, &target_path, attributes) {
                ExtractionDisposition::Extracted => {
                    report.extracted_entries.push(ExtractedEntry {
                        record: record.filename().to_path_buf(),
                        destination: target_path,
                    });
                }
                ExtractionDisposition::ExtractedWithWarning(message) => {
                    report.extracted_entries.push(ExtractedEntry {
                        record: record.filename().to_path_buf(),
                        destination: target_path.clone(),
                    });
                    report.warnings.push(ExtractionWarning {
                        record: record.filename().to_path_buf(),
                        destination: target_path,
                        message,
                    });
                }
                ExtractionDisposition::Skipped(error) => {
                    report.skipped_entries.push(SkippedEntry {
                        record: record.filename().to_path_buf(),
                        destination: target_path,
                        error,
                    });
                }
            }
        }

        Ok(report)
    }
}

/// Container for all record data
#[derive(Clone, Debug)]
pub struct Record {
    /// Filename
    pub filename: PathBuf,
    pub symlink: Option<PathBuf>,
    /// File system mode (rwx...)
    pub mode: Mode,
    /// Last modified date of the file
    pub mdate: NaiveDateTime,
    pub adate: NaiveDateTime,
    /// Access control list
    pub acl: Option<AclData>,
    raw: RecordRaw,
}

#[derive(Clone, Debug)]
struct RecordRaw {
    header: RecordHeader,
    record_acl: RecordAcl,
    file_position: u64,
}

impl Record {
    fn new(
        header: RecordHeader,
        record_acl: RecordAcl,
        acl_payload: Option<Vec<u8>>,
        filename: PathBuf,
        symlink: Option<PathBuf>,
        file_position: u64,
    ) -> Self {
        let acl = build_acl_data(header.mode, &record_acl, acl_payload);
        Self {
            filename,
            symlink,
            mode: Mode::from(header.mode),
            mdate: DateTime::from_timestamp(header.mtime as i64, 0)
                .map(|dt| dt.naive_local())
                .unwrap_or_else(|| Utc::now().naive_local()),
            adate: DateTime::from_timestamp(header.atime as i64, 0)
                .map(|dt| dt.naive_local())
                .unwrap_or_else(|| Utc::now().naive_local()),
            acl,
            raw: RecordRaw {
                header,
                record_acl,
                file_position,
            },
        }
    }

    pub fn filename(&self) -> &Path {
        &self.filename
    }
    pub fn symlink(&self) -> Option<&Path> {
        self.symlink.as_ref().map(|pb| pb.as_ref())
    }
    pub fn compressed_size(&self) -> u32 {
        self.raw.header.compressed_size
    }
    pub fn size(&self) -> u32 {
        self.raw.header.size
    }
    pub fn mode(&self) -> &Mode {
        &self.mode
    }
    pub fn uid(&self) -> u32 {
        self.raw.header.uid
    }
    pub fn gid(&self) -> u32 {
        self.raw.header.gid
    }
    pub fn mdate(&self) -> &NaiveDateTime {
        &self.mdate
    }
    pub fn adate(&self) -> &NaiveDateTime {
        &self.adate
    }
    pub fn file_position(&self) -> u64 {
        self.raw.file_position
    }
    /// Returns the number of payload bytes stored in the archive.
    pub(crate) fn data_size(&self) -> u64 {
        self.raw.header.data_size()
    }
    pub fn magic(&self) -> u16 {
        self.raw.header.magic
    }
    pub fn acl(&self) -> Option<&AclData> {
        self.acl.as_ref()
    }

    pub fn format_acl<F, G>(&self, resolve_uid: F, resolve_gid: G) -> Option<String>
    where
        F: Fn(u32) -> String,
        G: Fn(u32) -> String,
    {
        let acl = self.acl()?;
        Some(format_acl_text(
            self.filename(),
            self.uid(),
            self.gid(),
            acl,
            resolve_uid,
            resolve_gid,
        ))
    }

    pub fn header(&self) -> &RecordHeader {
        &self.raw.header
    }
    pub fn record_acl(&self) -> &RecordAcl {
        &self.raw.record_acl
    }
}

pub fn format_acl_aix_text<F, G>(record: &Record, resolve_uid: F, resolve_gid: G) -> Option<String>
where
    F: Fn(u32) -> String,
    G: Fn(u32) -> String,
{
    record.format_acl(resolve_uid, resolve_gid)
}

fn attach_nfs4_acl_texts<R: BufRead + Seek>(reader: &mut R, records: &mut [Record]) -> Result<()> {
    let mut source = ArchiveSource::new(reader);
    let mut pending_nfs4 = Vec::new();

    for index in 0..records.len() {
        if records[index]
            .acl()
            .is_some_and(|acl| acl.acl_mode() & AIXC_ACL_MODE_FLAG == 0)
        {
            pending_nfs4.push(index);
        }

        let is_synthetic_acl_record = records[index]
            .mode()
            .file_type()
            .is_some_and(|file_type| file_type.is_regular_file())
            && records[index].filename().to_string_lossy().ends_with('/');

        if !is_synthetic_acl_record {
            continue;
        }

        let Some(text) = source.read_text(&records[index])? else {
            continue;
        };

        if !text.starts_with("*\n* ACL_type   NFS4") {
            continue;
        }

        if let Some(target_index) = pending_nfs4.pop() {
            if let Some(acl) = records[target_index].acl.as_mut() {
                acl.attach_nfs4_text(text);
            }
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use crate::bff;
    use crate::extract::{ArchiveSource, extract_file, set_file_attributes};

    use super::*;
    use std::time::{Duration, UNIX_EPOCH};
    #[cfg(unix)]
    use std::os::unix::fs::MetadataExt;
    use std::{fs, fs::File, io::Result};
    use tempfile::tempdir;

    fn open_bff_file<P: AsRef<Path>>(filename: P) -> Result<impl Read + Seek> {
        let mut dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
        dir.push("../resources/test");
        File::open(dir.join(filename))
    }

    #[test]
    fn test_read_file_header() {
        let mut file = open_bff_file("test.bff").unwrap();

        let result = read_file_header(&mut file);

        assert!(result.is_ok());
        let header = result.unwrap();
        let magic = header.magic;
        assert_eq!(magic, FILE_MAGIC);
        assert_eq!(header.stored_checksum(), 0xfb74);
    }

    #[test]
    fn test_read_file_header_allows_zero_checksum() {
        let mut file = open_bff_file("test_acl.bff").unwrap();

        let result = read_file_header(&mut file);

        assert!(result.is_ok());
    }

    #[test]
    fn test_read_file_header_rejects_invalid_checksum() {
        let mut file = open_bff_file("test.bff").unwrap();
        let mut bytes = Vec::new();
        file.read_to_end(&mut bytes).unwrap();
        bytes[4] ^= 0x01;

        let result = read_file_header(&mut std::io::Cursor::new(bytes));

        assert!(matches!(
            result,
            Err(Error::InvalidFileChecksum {
                stored: 0xfb75,
                computed: 0xfb74,
            })
        ));
    }

    #[test]
    fn test_read_next_record() {
        let mut file = open_bff_file("test.bff").unwrap();
        file.seek(SeekFrom::Start(72)).unwrap();

        let result = RecordScanner::new(&mut file, RecordScanMode::Strict)
            .unwrap()
            .next_record();

        assert!(result.is_ok());
        let record = result.unwrap().unwrap();
        let magic = record.header().magic;
        assert!(HEADER_MAGICS.contains(&magic));
    }

    #[test]
    fn test_read_next_record_skips_offset_records() {
        let mut file = open_bff_file("test.bff").unwrap();
        file.seek(SeekFrom::Start(584)).unwrap();

        let result = RecordScanner::new(&mut file, RecordScanMode::Strict)
            .unwrap()
            .next_record();

        assert!(result.is_ok());
        assert!(result.unwrap().is_none());
    }

    #[test]
    fn test_read_records() {
        let mut file = open_bff_file("test.bff").unwrap();
        file.seek(SeekFrom::Start(72)).unwrap();

        let result = read_records(&mut file, RecordScanMode::BestEffort);

        assert!(result.is_ok());
        let records = result.unwrap();
        assert!(!records.is_empty());
        assert_eq!(records.len(), 4);
    }

    #[test]
    fn test_record_by_filename() {
        let mut file = open_bff_file("test.bff").unwrap();
        file.seek(SeekFrom::Start(72)).unwrap();

        let records = read_records(&mut file, RecordScanMode::BestEffort).unwrap();

        let filename = Path::new("backup/file.txt");
        let record = record_by_filename(&records, filename);

        assert!(record.is_some());
        let record = record.unwrap();
        assert_eq!(record.filename(), filename);
    }

    #[test]
    fn test_extract_file() {
        let mut file = BufReader::new(open_bff_file("test.bff").unwrap());
        file.seek(SeekFrom::Start(72)).unwrap();

        let temp_dir = tempdir().unwrap();
        let dest_path = temp_dir.path().join("extracted_file.txt");

        let records = read_records(&mut file, RecordScanMode::BestEffort).unwrap();

        let mut source = ArchiveSource::new(&mut file);
        let mut reader = source.open(&records[1]).unwrap().unwrap();

        let result = extract_file(&mut reader, &dest_path);

        assert!(result.is_ok());
        assert!(dest_path.exists());
    }

    #[test]
    fn test_make_record_reader_unsupported_filetype() {
        let mut file = BufReader::new(open_bff_file("test.bff").unwrap());
        file.seek(SeekFrom::Start(72)).unwrap();

        let records = read_records(&mut file, RecordScanMode::BestEffort).unwrap();

        let mut source = ArchiveSource::new(&mut file);
        let result = source.open(&records[0]);

        assert!(result.is_err());
    }

    fn read_bff_bytes(filename: &str) -> Vec<u8> {
        let mut bytes = Vec::new();
        open_bff_file(filename)
            .unwrap()
            .read_to_end(&mut bytes)
            .unwrap();
        bytes
    }

    #[test]
    fn test_scan_resyncs_after_corrupt_record() {
        let mut bytes = read_bff_bytes("test.bff");
        // Break the format marker of the first record header.
        bytes[73] = 0;

        let strict = Archive::new(std::io::Cursor::new(bytes.clone()));
        let scanned = Archive::scan(std::io::Cursor::new(bytes)).unwrap();

        assert!(matches!(strict, Err(Error::InvalidRecord)));
        let names: Vec<_> = scanned
            .records()
            .iter()
            .map(|record| record.filename().to_path_buf())
            .collect();
        assert_eq!(names.len(), 3);
        assert!(names.contains(&PathBuf::from("backup/file.txt")));
    }

    #[test]
    fn test_truncated_record_data_is_reported() {
        let bytes = read_bff_bytes("test.bff");
        let record = Archive::scan(std::io::Cursor::new(bytes.clone()))
            .unwrap()
            .record_by_filename("backup/file.txt")
            .unwrap()
            .clone();
        let truncated = bytes[..record.file_position() as usize + 2].to_vec();

        let strict = Archive::new(std::io::Cursor::new(truncated.clone()));
        let mut scanned = Archive::scan(std::io::Cursor::new(truncated)).unwrap();
        let temp_dir = tempdir().unwrap();
        let result = scanned.extract_file_by_name_with_attr(
            "backup/file.txt",
            temp_dir.path().join("out.txt"),
            attribute::ATTRIBUTE_NONE,
        );

        assert!(matches!(strict, Err(Error::TruncatedArchive)));
        assert!(
            matches!(result, Err(Error::TruncatedData { missing }) if missing == record.size() as u64 - 2)
        );
    }

    #[test]
    fn test_set_file_attributes_timestamps() {
        let record_header = bff::RecordHeader {
            mode: 0o644,
            uid: 1000,
            gid: 1000,
            mtime: 1_600_000_000,
            atime: 1_600_000_000,
            ..Default::default()
        };
        let record = Record::new(
            record_header,
            Default::default(),
            None,
            PathBuf::from("mock_file.txt"),
            None,
            0,
        );
        let temp_dir = tempdir().unwrap();
        let file_path = temp_dir.path().join("mock_file.txt");

        // Create a mock file to set attributes on
        File::create(&file_path).unwrap();

        // Set the attributes
        let result = set_file_attributes(&file_path, &record, attribute::ATTRIBUTE_TIMESTAMPS);
        assert!(result.is_ok());

        // Verify the timestamps
        let metadata = fs::metadata(&file_path).unwrap();
        let expected = UNIX_EPOCH + Duration::from_secs(1_600_000_000);
        assert_eq!(metadata.modified().unwrap(), expected);
        assert_eq!(metadata.accessed().unwrap(), expected);
    }

    #[cfg(unix)]
    #[test]
    fn test_set_file_attributes_timestamp_and_mode() {
        let record_header = bff::RecordHeader {
            mode: 0o644,
            mtime: 1_600_000_000,
            atime: 1_600_000_000,
            ..Default::default()
        };
        let record = Record::new(
            record_header,
            Default::default(),
            None,
            PathBuf::from("mock_file.txt"),
            None,
            0,
        );
        let temp_dir = tempdir().unwrap();
        let file_path = temp_dir.path().join("mock_file.txt");

        // Create a mock file to set attributes on
        File::create(&file_path).unwrap();

        // Set the attributes
        let result = set_file_attributes(
            &file_path,
            &record,
            attribute::ATTRIBUTE_TIMESTAMPS | attribute::ATTRIBUTE_PERMISSIONS,
        );
        assert!(result.is_ok());

        // Verify the timestamps
        let metadata = fs::metadata(&file_path).unwrap();
        let expected = UNIX_EPOCH + Duration::from_secs(1_600_000_000);
        assert_eq!(metadata.modified().unwrap(), expected);
        assert_eq!(metadata.accessed().unwrap(), expected);

        // Verify the permissions
        assert_eq!(metadata.mode() & 0o777, 0o644);
    }

    #[test]
    fn test_archive_creation() {
        let file = open_bff_file("test.bff").unwrap();

        let archive = Archive::scan(file);

        assert!(archive.is_ok());
        let archive = archive.unwrap();
        assert!(!archive.records().is_empty());
    }

    #[test]
    fn test_new_accepts_aix_offset_records() {
        let strict = Archive::new(open_bff_file("test.bff").unwrap());
        let best_effort = Archive::scan(open_bff_file("test.bff").unwrap());

        assert!(strict.is_ok());
        assert!(best_effort.is_ok());
        assert_eq!(
            strict.unwrap().records().len(),
            best_effort.unwrap().records().len()
        );
    }

    #[test]
    fn test_extract_file_by_name() {
        let file = open_bff_file("test.bff").unwrap();

        let temp_dir = tempdir().unwrap();
        let dest_path = temp_dir.path().join("extracted_file.txt");

        let mut archive = Archive::scan(file).unwrap();
        let result = archive.extract_file_by_name_with_attr(
            "backup/file.txt",
            &dest_path,
            attribute::ATTRIBUTE_NONE,
        );

        assert!(result.is_ok());
        assert!(dest_path.exists());
    }

    #[cfg(unix)]
    #[test]
    fn test_extract_symlink_creates_link_with_record_target() {
        let mut source = ArchiveSource::new(std::io::Cursor::new(Vec::<u8>::new()));
        let temp_dir = tempdir().unwrap();
        let dest_path = temp_dir.path().join("link.txt");
        let record = Record::new(
            bff::RecordHeader {
                mode: 0o120777,
                ..Default::default()
            },
            Default::default(),
            None,
            PathBuf::from("backup/link.txt"),
            Some(PathBuf::from("target.txt")),
            0,
        );

        let result =
            extract_record_with_attr(&mut source, &record, &dest_path, attribute::ATTRIBUTE_NONE);

        assert!(result.is_ok());
        assert_eq!(
            fs::read_link(&dest_path).unwrap(),
            PathBuf::from("target.txt")
        );
    }

    #[test]
    fn test_validated_extraction_path_rejects_parent_dir_escape() {
        let temp_dir = tempdir().unwrap();
        let result = validated_extraction_path(temp_dir.path(), Path::new("../escape.txt"));

        assert!(
            matches!(result, Err(Error::InvalidExtractionPath(path)) if path == PathBuf::from("../escape.txt"))
        );
    }

    #[test]
    fn test_validated_extraction_path_rejects_rooted_path() {
        let temp_dir = tempdir().unwrap();
        let rooted = Path::new("/absolute.txt");

        let result = validated_extraction_path(temp_dir.path(), rooted);

        assert!(matches!(result, Err(Error::InvalidExtractionPath(path)) if path == rooted));
    }

    #[test]
    fn test_extract_when_with_attr_rejects_escaping_record_path_before_write() {
        let file = open_bff_file("test.bff").unwrap();
        let temp_dir = tempdir().unwrap();
        let outside_path = temp_dir.path().join("escape.txt");

        let mut archive = Archive::scan(file).unwrap();
        archive.records[1].filename = PathBuf::from("../escape.txt");

        let result = archive.extract_when_with_attr(
            temp_dir.path().join("safe"),
            attribute::ATTRIBUTE_NONE,
            |_| true,
        );

        assert!(
            matches!(result, Err(Error::InvalidExtractionPath(path)) if path == PathBuf::from("../escape.txt"))
        );
        assert!(!outside_path.exists());
    }

    #[test]
    fn test_best_effort_extract_reports_escaping_record_path() {
        let file = open_bff_file("test.bff").unwrap();
        let temp_dir = tempdir().unwrap();

        let mut archive = Archive::scan(file).unwrap();
        archive.records[1].filename = PathBuf::from("../escape.txt");

        let report = archive
            .extract_when_best_effort_with_attr(
                temp_dir.path().join("safe"),
                attribute::ATTRIBUTE_NONE,
                |_| true,
            )
            .unwrap();

        assert!(report
            .skipped_entries
            .iter()
            .any(|entry| entry.record == PathBuf::from("../escape.txt")
                && matches!(entry.error, Error::InvalidExtractionPath(ref path) if path == &PathBuf::from("../escape.txt"))));
    }

    // -----------------------------------------------------------------------
    // ACL tests — use resources/test/test_acl.bff which has:
    //   record[0]: directory './'  with ACL (num_entries=5, acl_len=32)
    //              owner_perm=7, group_perm=7, everyone_perm=0
    //              ACE[0]: user 204, allow, rwx=7
    //              ACE[1]: group 21800, allow, rwx=7
    //   record[1]: file 'backup/file.txt' with no ACL
    // -----------------------------------------------------------------------

    #[test]
    fn test_acl_record_has_acl() {
        let file = open_bff_file("test_acl.bff").unwrap();
        let archive = Archive::new(file).unwrap();
        let records = archive.records();

        // Directory record has ACL; file record does not.
        assert!(records[0].acl().is_some(), "directory should have ACL");
        assert!(records[1].acl().is_none(), "plain file should have no ACL");
    }

    #[test]
    fn test_acl_descriptor_fields() {
        let file = open_bff_file("test_acl.bff").unwrap();
        let archive = Archive::new(file).unwrap();
        let acl = archive.records()[0].acl().unwrap();

        assert_eq!(acl.num_entries(), 5);
        assert_eq!(acl.version(), 2);
        assert_eq!(acl.acl_len(), 32);
        assert_eq!(acl.acl_mode(), crate::acl::S_IXACL);
    }

    #[test]
    fn test_acl_base_permissions() {
        let file = open_bff_file("test_acl.bff").unwrap();
        let archive = Archive::new(file).unwrap();
        let acl = archive.records()[0].acl().unwrap().as_aixc().unwrap();

        assert_eq!(acl.base.owner_perm, 7, "owner should have rwx");
        assert_eq!(acl.base.group_perm, 7, "group should have rwx");
        assert_eq!(
            acl.base.everyone_perm, 0,
            "everyone should have no permissions"
        );
    }

    #[test]
    fn test_acl_extended_entry_count() {
        let file = open_bff_file("test_acl.bff").unwrap();
        let archive = Archive::new(file).unwrap();
        let acl = archive.records()[0].acl().unwrap().as_aixc().unwrap();

        // num_entries=5: 3 base identities + 2 extended = 2 AclEntry values
        assert_eq!(acl.entries.len(), 2);
    }

    #[test]
    fn test_acl_user_entry() {
        let file = open_bff_file("test_acl.bff").unwrap();
        let archive = Archive::new(file).unwrap();
        let acl = archive.records()[0].acl().unwrap().as_aixc().unwrap();

        let user_entry = &acl.entries[0];
        assert_eq!(user_entry.principal_type, AclPrincipalType::User);
        assert_eq!(user_entry.principal_id, 204);
        assert!(user_entry.is_allow());
        assert_eq!(user_entry.rwx(), 7);
    }

    #[test]
    fn test_acl_group_entry() {
        let file = open_bff_file("test_acl.bff").unwrap();
        let archive = Archive::new(file).unwrap();
        let acl = archive.records()[0].acl().unwrap().as_aixc().unwrap();

        let group_entry = &acl.entries[1];
        assert_eq!(group_entry.principal_type, AclPrincipalType::Group);
        assert_eq!(group_entry.principal_id, 21800);
        assert!(group_entry.is_allow());
        assert_eq!(group_entry.rwx(), 7);
    }

    #[test]
    fn test_acl_file_still_extractable() {
        // Verify that ACL presence doesn't corrupt file_position for the
        // subsequent file record — we should still be able to extract it.
        let file = open_bff_file("test_acl.bff").unwrap();
        let temp_dir = tempdir().unwrap();
        let dest_path = temp_dir.path().join("out.txt");

        let mut archive = Archive::new(file).unwrap();
        let result = archive.extract_file_by_name_with_attr(
            "backup/file.txt",
            &dest_path,
            attribute::ATTRIBUTE_NONE,
        );

        assert!(result.is_ok());
        assert!(dest_path.exists());
        let contents = std::fs::read_to_string(&dest_path).unwrap();
        assert_eq!(contents, "hello from bff\n");
    }

    #[test]
    fn test_acl_aixc_nfs4_reads_all_records() {
        let file = open_bff_file("acl_aixc_nfs4.bff").unwrap();
        let archive = Archive::scan(file).unwrap();
        let records = archive.records();

        let names: Vec<_> = records
            .iter()
            .map(|record| record.filename().to_string_lossy().into_owned())
            .collect();

        assert_eq!(names.len(), 6);
        assert_eq!(
            names,
            vec![
                "acl",
                "acl/aixc",
                "acl/aixc.txt",
                "acl/nfs4",
                "acl/nfs4.txt",
                "acl/",
            ]
        );
    }

    #[test]
    fn test_acl_aixc_nfs4_detects_acl_kinds() {
        let file = open_bff_file("acl_aixc_nfs4.bff").unwrap();
        let archive = Archive::scan(file).unwrap();
        let records = archive.records();

        assert_eq!(records[1].acl().unwrap().as_aixc().is_some(), true);
        assert_eq!(records[3].acl().unwrap().as_nfs4().is_some(), true);
    }

    #[test]
    fn test_acl_aixc_nfs4_preserves_nfs4_text_payload() {
        let file = open_bff_file("acl_aixc_nfs4.bff").unwrap();
        let archive = Archive::scan(file).unwrap();
        let acl = archive.records()[3].acl().unwrap();

        assert!(
            acl.as_nfs4()
                .and_then(|nfs4| nfs4.text.as_deref())
                .is_some_and(|text| text.starts_with("*\n* ACL_type   NFS4"))
        );
    }

    #[test]
    fn test_acl_kind_prefers_parsed_compact_acl_shape() {
        let file = open_bff_file("test_acl.bff").unwrap();
        let archive = Archive::new(file).unwrap();
        let acl = archive.records()[0].acl().unwrap();

        assert_eq!(acl.as_aixc().is_some(), true);
    }

    #[test]
    fn test_format_acl_aix_text_formats_aixc() {
        let file = open_bff_file("acl_aixc_nfs4.bff").unwrap();
        let archive = Archive::scan(file).unwrap();
        let records = archive.records();
        let record = records
            .iter()
            .find(|record| record.filename() == Path::new("acl/aixc"))
            .unwrap();

        let output = record
            .format_acl(|uid| uid.to_string(), |gid| gid.to_string())
            .unwrap();

        assert!(output.contains("* ACL_type   AIXC"));
        assert!(output.contains("permit   rw-     g:214"));
    }

    #[test]
    fn test_format_acl_aix_text_formats_nfs4() {
        let file = open_bff_file("acl_aixc_nfs4.bff").unwrap();
        let archive = Archive::scan(file).unwrap();
        let records = archive.records();
        let record = records
            .iter()
            .find(|record| record.filename() == Path::new("acl/nfs4"))
            .unwrap();

        let output = record
            .format_acl(|uid| uid.to_string(), |gid| gid.to_string())
            .unwrap();

        assert!(output.contains("* ACL_type   NFS4"));
        assert!(output.contains("s:(OWNER@):     a       rwpRWxDaAdcCs   fidi"));
    }
}
