//! Decoding of compressed BFF record data
//!
//! The encoding is the one of the classic Unix `pack` tool: a canonical Huffman code where each tree level
//! numbers its internal nodes first and its leaves after them. The deepest level holds one extra code that
//! marks the end of the data.

use crate::{Error, Result};
use std::io::{self, BufRead, ErrorKind, Read};

/// Deepest supported tree. Every code then fits into the 57 bits the bit buffer holds after a refill, so
/// decoding never has to keep a partially read code. Encoders limit trees far below this (`pack` uses 24),
/// and a complete tree this deep needs symbol counts beyond 4 GiB.
const MAX_LEVELS: usize = 56;
/// Code bits resolved by one table lookup. Longer codes continue level by level.
const TABLE_BITS: u32 = 11;
const ENTRY_LEN_SHIFT: u16 = 8;
const ENTRY_LEN_MASK: u16 = 0x3f;
const ENTRY_END: u16 = 1 << 15;

/// A decoder for Huffman encoded BFF record data.
pub struct HuffmanDecoder<R> {
    /// Source reader containing compressed data
    reader: R,
    tree: Box<Tree>,
    bits: BitBuffer,
    /// Decoded bytes still expected
    remaining: u64,
}

impl<R: BufRead> HuffmanDecoder<R> {
    /// Create a new instance of `HuffmanDecoder` by providing a reader and the size of the decoded data.
    ///
    /// It will read the data header. If this fails or the header is invalid, an error will be returned.
    /// Reading fails with [ErrorKind::UnexpectedEof] if the data ends before `size` bytes were decoded.
    pub fn new(mut reader: R, size: u64) -> Result<Self> {
        let tree = Tree::read(&mut reader)?;
        Ok(Self {
            reader,
            tree,
            bits: BitBuffer::default(),
            remaining: size,
        })
    }
}

impl<R: BufRead> Read for HuffmanDecoder<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let want = buf
            .len()
            .min(usize::try_from(self.remaining).unwrap_or(usize::MAX));
        let mut produced = 0;
        while produced < want {
            let input = self.reader.fill_buf()?;
            let input_exhausted = input.is_empty();
            let (consumed, decoded, stop) =
                self.tree
                    .decode(&mut self.bits, input, &mut buf[produced..want]);
            self.reader.consume(consumed);
            produced += decoded;
            match stop {
                Stop::Full => {}
                Stop::NeedInput if !input_exhausted => {}
                // Hand out what was decoded; the next call stops at the same point and reports the error.
                Stop::NeedInput | Stop::EndMarker if produced > 0 => break,
                Stop::NeedInput | Stop::EndMarker => {
                    return Err(io::Error::new(
                        ErrorKind::UnexpectedEof,
                        Error::TruncatedData {
                            missing: self.remaining,
                        },
                    ));
                }
            }
        }
        self.remaining -= produced as u64;
        Ok(produced)
    }
}

/// Unconsumed input bits, most significant bit first.
#[derive(Default)]
struct BitBuffer {
    bits: u64,
    count: u32,
}

enum Stop {
    /// The output buffer is full.
    Full,
    /// The input ended inside a code.
    NeedInput,
    /// The end marker was decoded.
    EndMarker,
}

struct Tree {
    levels: usize,
    /// Indexed by the next [TABLE_BITS] bits: symbol in bits 0-7, code length in bits 8-13, end marker flag in
    /// bit 15. 0 marks a code longer than [TABLE_BITS].
    table: [u16; 1 << TABLE_BITS],
    /// Internal node count per level
    inodes: [u16; MAX_LEVELS],
    /// Index of the first leaf of each level in `symbols`
    first_leaf: [u16; MAX_LEVELS],
    /// Leaf symbols in level order. The end marker is the leaf following the last symbol.
    symbols: [u8; 256],
    symbol_count: usize,
}

impl Tree {
    /// Read and validate the data header and build the decoding tables.
    fn read<R: Read>(reader: &mut R) -> Result<Box<Self>> {
        let mut levels = [0u8; 1];
        reader.read_exact(&mut levels)?;
        let levels = levels[0] as usize;
        if !(1..=MAX_LEVELS).contains(&levels) {
            return Err(Error::InvalidTreelevel);
        }

        let mut counts = [0u8; MAX_LEVELS];
        reader.read_exact(&mut counts[..levels])?;
        let mut leaves = [0usize; MAX_LEVELS];
        for (leaf_count, count) in leaves.iter_mut().zip(&counts[..levels]) {
            *leaf_count = *count as usize;
        }
        // The deepest level stores its leaf count without one symbol and the end marker.
        leaves[levels - 1] += 2;

        let symbol_count = leaves[..levels].iter().sum::<usize>() - 1;
        if symbol_count > 256 {
            return Err(Error::BadSymbolTable);
        }
        let mut symbols = [0u8; 256];
        reader.read_exact(&mut symbols[..symbol_count])?;

        // A level's nodes are the children of the internal nodes above it. In a complete tree every level
        // below the first therefore has an even node count and the first level has exactly two nodes.
        let mut inodes = [0u16; MAX_LEVELS];
        let mut nodes = leaves[levels - 1];
        for level in (0..levels - 1).rev() {
            if nodes % 2 != 0 {
                return Err(Error::BadSymbolTable);
            }
            inodes[level] = (nodes / 2) as u16;
            nodes = nodes / 2 + leaves[level];
        }
        if nodes != 2 {
            return Err(Error::BadSymbolTable);
        }

        let mut first_leaf = [0u16; MAX_LEVELS];
        let mut leaf = 0;
        for level in 0..levels {
            first_leaf[level] = leaf as u16;
            leaf += leaves[level];
        }

        let mut tree = Box::new(Self {
            levels,
            table: [0; 1 << TABLE_BITS],
            inodes,
            first_leaf,
            symbols,
            symbol_count,
        });
        for level in 0..levels.min(TABLE_BITS as usize) {
            let len = level as u32 + 1;
            let shift = TABLE_BITS - len;
            let first_code = inodes[level] as usize;
            for code in first_code..first_code + leaves[level] {
                let entry = (len as u16) << ENTRY_LEN_SHIFT
                    | match tree.leaf(level, code - first_code) {
                        Some(symbol) => symbol as u16,
                        None => ENTRY_END,
                    };
                tree.table[code << shift..(code + 1) << shift].fill(entry);
            }
        }
        Ok(tree)
    }

    /// Symbol of a leaf, `None` for the end marker.
    fn leaf(&self, level: usize, index: usize) -> Option<u8> {
        let leaf = self.first_leaf[level] as usize + index;
        (leaf < self.symbol_count).then(|| self.symbols[leaf])
    }

    /// Resolve a code longer than [TABLE_BITS] from the left aligned `bits`. Returns the code length and the leaf.
    fn decode_long(&self, bits: u64) -> (u32, Option<u8>) {
        let mut code = (bits >> (64 - TABLE_BITS)) as usize;
        for level in TABLE_BITS as usize..self.levels {
            code = code << 1 | ((bits >> (63 - level)) & 1) as usize;
            let inodes = self.inodes[level] as usize;
            if code >= inodes {
                return (level as u32 + 1, self.leaf(level, code - inodes));
            }
        }
        unreachable!("the deepest level of a validated tree has no internal nodes")
    }

    /// Decode from the buffered bits and `input` into `out`. Returns the consumed input bytes, the decoded bytes
    /// and why decoding stopped.
    fn decode(&self, state: &mut BitBuffer, input: &[u8], out: &mut [u8]) -> (usize, usize, Stop) {
        let (mut bits, mut count) = (state.bits, state.count);
        let mut pos = 0;
        let mut produced = 0;
        let stop = loop {
            if produced == out.len() {
                break Stop::Full;
            }
            // Table codes need at most TABLE_BITS, so refilling every few symbols is enough.
            if count < 32 {
                refill(input, &mut pos, &mut bits, &mut count);
            }
            let entry = self.table[(bits >> (64 - TABLE_BITS)) as usize];
            let (len, symbol) = if entry != 0 {
                let len = ((entry >> ENTRY_LEN_SHIFT) & ENTRY_LEN_MASK) as u32;
                (len, (entry & ENTRY_END == 0).then_some(entry as u8))
            } else {
                self.decode_long(bits)
            };
            if len > count {
                // Codes are at most MAX_LEVELS bits, which a refill provides unless the input runs out.
                if pos < input.len() {
                    refill(input, &mut pos, &mut bits, &mut count);
                    continue;
                }
                break Stop::NeedInput;
            }
            let Some(symbol) = symbol else {
                break Stop::EndMarker;
            };
            out[produced] = symbol;
            produced += 1;
            bits <<= len;
            count -= len;
        };
        state.bits = bits;
        state.count = count;
        (pos, produced, stop)
    }
}

/// Top up `bits` from `input` to more than 56 bits, or as far as `input` reaches.
#[inline(always)]
fn refill(input: &[u8], pos: &mut usize, bits: &mut u64, count: &mut u32) {
    if *count > 56 {
        return;
    }
    if let Some(word) = input.get(*pos..*pos + 8) {
        // Bits past `count` are either zero or the stream bits that belong there, so loading a whole word
        // and accounting only for complete bytes is safe.
        *bits |= u64::from_be_bytes(word.try_into().unwrap()) >> *count;
        let bytes = (63 - *count) / 8;
        *pos += bytes as usize;
        *count += bytes * 8;
    } else {
        while *count <= 56 && *pos < input.len() {
            *bits |= (input[*pos] as u64) << (56 - *count);
            *pos += 1;
            *count += 8;
        }
    }
}

#[cfg(test)]
mod tests {
    use std::{
        fs::{self, File},
        io::{BufReader, Cursor, ErrorKind, Read, Result},
        path::PathBuf,
    };

    use super::HuffmanDecoder;
    use crate::Error;

    fn get_resources_path() -> PathBuf {
        let mut dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
        dir.push("../resources/test");
        dir
    }

    fn encoded() -> Vec<u8> {
        fs::read(get_resources_path().join("huffman_encoded.bin")).unwrap()
    }

    fn decoded() -> Vec<u8> {
        fs::read(get_resources_path().join("huffman_decoded.bin")).unwrap()
    }

    #[test]
    fn decode_file() -> Result<()> {
        let expected = decoded();
        let file = BufReader::new(File::open(get_resources_path().join("huffman_encoded.bin"))?);
        let mut decoder = HuffmanDecoder::new(file, expected.len() as u64).map_err(std::io::Error::other)?;
        let mut result = vec![];
        decoder.read_to_end(&mut result)?;
        assert_eq!(result, expected);
        Ok(())
    }

    #[test]
    fn decode_with_one_byte_input_buffer_and_small_reads() -> Result<()> {
        let expected = decoded();
        let reader = BufReader::with_capacity(1, Cursor::new(encoded()));
        let mut decoder = HuffmanDecoder::new(reader, expected.len() as u64).map_err(std::io::Error::other)?;
        let mut result = vec![];
        let mut chunk = [0u8; 7];
        loop {
            let n = decoder.read(&mut chunk)?;
            if n == 0 {
                break;
            }
            result.extend_from_slice(&chunk[..n]);
        }
        assert_eq!(result, expected);
        Ok(())
    }

    #[test]
    fn decode_stops_at_record_size() -> Result<()> {
        let expected = decoded();
        let mut decoder = HuffmanDecoder::new(Cursor::new(encoded()), 100).map_err(std::io::Error::other)?;
        let mut result = vec![];
        decoder.read_to_end(&mut result)?;
        assert_eq!(result, expected[..100]);
        Ok(())
    }

    #[test]
    fn decode_reports_end_marker_before_record_size() {
        let size = decoded().len() as u64 + 10;
        let mut decoder = HuffmanDecoder::new(Cursor::new(encoded()), size).unwrap();
        let error = decoder.read_to_end(&mut vec![]).unwrap_err();
        assert_eq!(error.kind(), ErrorKind::UnexpectedEof);
        assert!(matches!(Error::from(error), Error::TruncatedData { missing: 10 }));
    }

    #[test]
    fn decode_reports_truncated_input() {
        let expected = decoded();
        let mut input = encoded();
        input.truncate(input.len() / 2);
        let mut decoder = HuffmanDecoder::new(Cursor::new(input), expected.len() as u64).unwrap();
        let mut result = vec![];
        let error = decoder.read_to_end(&mut result).unwrap_err();
        assert_eq!(error.kind(), ErrorKind::UnexpectedEof);
        assert!(!result.is_empty());
        assert_eq!(result, expected[..result.len()]);
    }

    #[test]
    fn rejects_zero_tree_levels() {
        let result = HuffmanDecoder::new(Cursor::new([0u8, 0, 0]), 1);
        assert!(matches!(result, Err(Error::InvalidTreelevel)));
    }

    #[test]
    fn rejects_incomplete_tree() {
        // One leaf on the first level leaves a single internal node, which cannot parent the 3 + 2 leaves of
        // the second level.
        let result = HuffmanDecoder::new(Cursor::new([2u8, 1, 3, b'a', b'b', b'c', b'd', b'e']), 1);
        assert!(matches!(result, Err(Error::BadSymbolTable)));
    }

    #[test]
    fn decodes_256_leaves_on_deepest_level() -> Result<()> {
        // 'z' has the 1-bit code `1`. Level 9 holds the 255 bytes 0x00..=0xFE and the end marker as the
        // 9-bit codes `0` + index.
        let mut input = vec![9u8, 1, 0, 0, 0, 0, 0, 0, 0, 254, b'z'];
        input.extend(0..=254u8);
        // 1 | 0 00000000 | 0 11111110 | 0 11111111 | padding
        input.extend([0b1000_0000, 0b0001_1111, 0b1100_1111, 0b1111_0000]);
        let mut decoder = HuffmanDecoder::new(Cursor::new(input), 3).map_err(std::io::Error::other)?;
        let mut result = vec![];
        decoder.read_to_end(&mut result)?;
        assert_eq!(result, [b'z', 0x00, 0xFE]);
        Ok(())
    }
}
