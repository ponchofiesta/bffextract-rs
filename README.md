# BFFextract

Simple Rust program to extract AIX BFF files.

## Install

### Cargo

To compile it from source you can just install it using cargo install.

```
cargo install bffextract
```

### Binary download

Each release is available in compiled binary from Github. Linux build is using
MUSL toolchain to make it work on older libc versions (e.g. CentOS 7) too.

https://github.com/ponchofiesta/bffextract-rs/releases

## Usage

```
Extract content of BFF file (AIX Backup file format)

Usage: bffextract.exe [OPTIONS] <FILENAME> [FILE_LIST]...

Arguments:
  <FILENAME>      Path to BFF file.
  [FILE_LIST]...  Extract specific source file(s) and folders recursively only.

Options:
  -C, --chdir <CHDIR>            Extract to directory. [default: .]
  -A, --attributes <ATTRIBUTES>  Restore only specified file attributes.
                                 Possible values: p = permissions (unix only)
                                                  o = owners (unix only)
                                                  t = timestamps
                                  [default: t]
  -t, --list                     List content of BFF archive.
  -v, --verbose                  Displays details while extracting.
  -n, --numeric                  List numeric user and group IDs.
  -a, --acl                      Print ACL of records in AIX text format.
  -h, --help                     Print help
  -V, --version                  Print version
```

## Extraction behavior

- Record paths that leave the target directory or pass through a symbolic link
  are rejected. An existing file or symlink at a record's destination is
  replaced, never written through.
- Attributes of a symbolic link are never applied to its target. Only the owner
  of a link is restored (`-A o`); its mode and timestamps are left as created.
- Directory attributes are restored after all files are extracted. The target
  directory (`-C`) itself keeps its attributes.
- `bffextract` exits with status 1 if the archive is damaged or truncated, or a
  record could not be extracted. Errors are printed to stderr.

## Limitations

- Symlinks are unsupported on Windows. Character devices, block devices,
  sockets and fifo are unsupported. I don't see a need for them.
- Bad file format may be ignored in some cases.

## Library parsing modes

- `Archive::new(...)` uses strict parsing and returns an error when a malformed
  record is encountered.
- `Archive::scan(...)` uses best-effort scanning and skips malformed records
  when the stream can continue. This is what the CLI uses.

## Credits

Based on:

- https://github.com/terorie/aix-bff-go
- https://github.com/ReFirmLabs/binwalk/blob/cddfede795971045d99422bd7a9676c8803ec5ee/src/binwalk/magic/archives#L226
- https://github.com/jtreml/firmware-mod-kit/blob/master/src/bff
