//! Pure Rust E01 (Expert Witness Format) reader.
//!
//! Reads E01 files produced by FTK Imager, EnCase, ewf-rs, etc.
//! Decompresses zlib chunks on demand with an LRU cache, keeping memory
//! usage bounded regardless of image size. Provides Read+Seek over
//! the original disk data. No libewf dependency.

use flate2::read::ZlibDecoder;
use std::collections::HashMap;
use std::fs::File;
use std::io::{self, Read, Seek, SeekFrom};
use std::path::Path;

const EWF_SIGNATURE: &[u8] = b"EVF\x09\x0d\x0a\xff\x00";

/// Max number of decompressed chunks to keep in cache (~32KB each = ~32MB default).
const CHUNK_CACHE_SIZE: usize = 1024;

/// Parsed E01 case metadata from the header section.
#[derive(Debug, Clone, Default, serde::Serialize)]
pub struct EwfCaseMetadata {
    pub case_number: String,
    pub description: String,
    pub examiner: String,
    pub evidence_number: String,
    pub notes: String,
    pub tool: String,
}

/// Location of a compressed chunk within an E01 segment file.
#[derive(Debug, Clone, Copy)]
struct ChunkLocation {
    /// Absolute file offset where compressed data starts (within its segment).
    file_offset: u64,
    /// Length of compressed data in bytes.
    compressed_len: u32,
    /// Whether this chunk is actually compressed (MSB of offset entry).
    is_compressed: bool,
    /// Segment index (0-based) for multi-segment images.
    segment_idx: u16,
}

/// E01 image reader — decompresses chunks on demand, provides Read+Seek.
///
/// Only keeps a bounded number of decompressed chunks in memory at once,
/// allowing it to handle multi-GB E01 files without exhausting RAM.
pub struct EwfReader {
    /// Source: either a file handle or in-memory bytes
    source: EwfSource,
    /// Chunk table: maps chunk index -> file location
    chunk_table: Vec<ChunkLocation>,
    /// LRU cache of decompressed chunks
    cache: HashMap<usize, CachedChunk>,
    /// LRU order tracking (most recently used at back)
    cache_order: Vec<usize>,
    /// Chunk size (typically 32KB or 64 sectors * 512)
    chunk_size: usize,
    /// Total media size in bytes
    media_size: u64,
    /// Sector size
    sector_size: u32,
    /// Current read position
    position: u64,
    /// Case metadata
    pub case_info: EwfCaseMetadata,
}

impl std::fmt::Debug for EwfReader {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EwfReader")
            .field("media_size", &self.media_size)
            .field("chunks", &self.chunk_table.len())
            .finish()
    }
}

enum EwfSourceInner {
    File(File),
    Memory(io::Cursor<Vec<u8>>),
}

impl EwfSourceInner {
    fn read_exact_at(&mut self, offset: u64, buf: &mut [u8]) -> io::Result<()> {
        match self {
            EwfSourceInner::File(f) => {
                f.seek(SeekFrom::Start(offset))?;
                f.read_exact(buf)
            }
            EwfSourceInner::Memory(c) => {
                c.set_position(offset);
                c.read_exact(buf)
            }
        }
    }
}

enum EwfSource {
    Single(EwfSourceInner),
    Multi(Vec<EwfSourceInner>),
}

impl EwfSource {
    fn read_exact_at(&mut self, offset: u64, buf: &mut [u8]) -> io::Result<()> {
        match self {
            EwfSource::Single(inner) => inner.read_exact_at(offset, buf),
            EwfSource::Multi(segments) => {
                // Default to first segment for non-chunk reads (headers etc.)
                segments
                    .first_mut()
                    .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "No segments"))?
                    .read_exact_at(offset, buf)
            }
        }
    }

    /// Read from a specific segment by index.
    fn read_exact_at_segment(
        &mut self,
        segment_idx: u16,
        offset: u64,
        buf: &mut [u8],
    ) -> io::Result<()> {
        match self {
            EwfSource::Single(inner) => inner.read_exact_at(offset, buf),
            EwfSource::Multi(segments) => segments
                .get_mut(segment_idx as usize)
                .ok_or_else(|| {
                    io::Error::new(
                        io::ErrorKind::NotFound,
                        format!("Segment {} not found", segment_idx),
                    )
                })?
                .read_exact_at(offset, buf),
        }
    }
}

struct CachedChunk {
    data: Vec<u8>,
}

/// Parsed section header metadata.
struct SectionHeader {
    type_str: String,
    next_offset: u64,
    #[allow(dead_code)]
    section_size: u64,
    data_start: u64,
    data_len: usize,
}

impl EwfReader {
    /// Open an E01 file (or multi-segment set) for lazy reading.
    /// Automatically discovers .E02, .E03, etc. segments in the same directory.
    pub fn open(path: &Path) -> anyhow::Result<Self> {
        // Discover all segments
        let segments = Self::discover_segments(path)?;

        if segments.len() == 1 {
            // Single segment — simple path
            let file = File::open(&segments[0])?;
            let file_size = file.metadata()?.len();
            let mut source = EwfSource::Single(EwfSourceInner::File(file));
            Self::parse_structure(&mut source, file_size)
        } else {
            // Multi-segment: parse each segment and combine chunk tables
            Self::open_multi_segment(&segments)
        }
    }

    /// Discover all segment files for a given E01 path.
    /// Returns sorted list: .E01, .E02, ... .E99, .E100, ...
    fn discover_segments(path: &Path) -> anyhow::Result<Vec<std::path::PathBuf>> {
        let parent = path.parent().unwrap_or(Path::new("."));
        let stem = path
            .file_stem()
            .and_then(|s| s.to_str())
            .ok_or_else(|| anyhow::anyhow!("Invalid E01 path"))?;

        let mut segments: Vec<(u32, std::path::PathBuf)> = Vec::new();

        if let Ok(entries) = std::fs::read_dir(parent) {
            for entry in entries.flatten() {
                let fname = entry.file_name();
                let fname_str = fname.to_string_lossy();

                // Match pattern: stem.E01, stem.E02, ..., stem.E99, stem.E100, ...
                if let Some(rest) = fname_str.strip_prefix(stem) {
                    if let Some(ext) = rest.strip_prefix('.') {
                        if ext.starts_with('E') || ext.starts_with('e') {
                            if let Ok(num) = ext[1..].parse::<u32>() {
                                segments.push((num, entry.path()));
                            }
                        }
                    }
                }
            }
        }

        if segments.is_empty() {
            // Fall back to just the given path
            segments.push((1, path.to_path_buf()));
        }

        segments.sort_by_key(|(num, _)| *num);
        Ok(segments.into_iter().map(|(_, p)| p).collect())
    }

    /// Open a multi-segment E01 set.
    fn open_multi_segment(segments: &[std::path::PathBuf]) -> anyhow::Result<Self> {
        let mut all_chunks: Vec<ChunkLocation> = Vec::new();
        let mut case_info = EwfCaseMetadata::default();
        let mut sector_size = 512u32;
        let mut media_size = 0u64;
        let mut chunk_size = 32768usize;
        let mut segment_sources: Vec<EwfSourceInner> = Vec::new();

        for (seg_idx, seg_path) in segments.iter().enumerate() {
            let file = File::open(seg_path)?;
            let file_size = file.metadata()?.len();
            let mut source = EwfSourceInner::File(file);

            // Verify signature
            let mut sig = [0u8; 8];
            source.read_exact_at(0, &mut sig)?;
            if &sig != EWF_SIGNATURE {
                anyhow::bail!("Bad signature in segment: {}", seg_path.display());
            }

            let mut pos = 13u64;
            let mut sectors_data_start = 0u64;
            let mut sectors_data_len = 0u64;
            let mut sectors_per_chunk = 64u32;
            let mut local_sector_size = 512u32;
            let mut media_sectors = 0u64;

            // Parse sections in this segment
            while pos + 76 <= file_size {
                let section = Self::read_section_header_inner(&mut source, pos)?;

                match section.type_str.as_str() {
                    "header" => {
                        if seg_idx == 0
                            && section.data_len > 0
                            && section.data_start + section.data_len as u64 <= file_size
                        {
                            let mut compressed = vec![0u8; section.data_len];
                            source.read_exact_at(section.data_start, &mut compressed)?;
                            if let Ok(decompressed) = decompress_zlib(&compressed) {
                                case_info = parse_ewf_header(&decompressed);
                            }
                        }
                    }
                    "volume" => {
                        if section.data_start + 24 <= file_size {
                            let mut vd = [0u8; 24];
                            source.read_exact_at(section.data_start, &mut vd)?;
                            sectors_per_chunk =
                                u32::from_le_bytes(vd[8..12].try_into().unwrap_or([0; 4]));
                            local_sector_size =
                                u32::from_le_bytes(vd[12..16].try_into().unwrap_or([0; 4]));
                            media_sectors =
                                u64::from_le_bytes(vd[16..24].try_into().unwrap_or([0; 8]));
                            if sectors_per_chunk == 0 {
                                sectors_per_chunk = 64;
                            }
                            if local_sector_size == 0 {
                                local_sector_size = 512;
                            }
                            if seg_idx == 0 {
                                sector_size = local_sector_size;
                            }
                        }
                    }
                    "sectors" => {
                        sectors_data_start = section.data_start;
                        sectors_data_len = section.data_len as u64;
                    }
                    "table" => {
                        if section.data_start + 24 <= file_size {
                            let mut table_hdr = [0u8; 24];
                            source.read_exact_at(section.data_start, &mut table_hdr)?;
                            let num_entries =
                                u32::from_le_bytes(table_hdr[0..4].try_into().unwrap_or([0; 4]))
                                    as usize;
                            let base_offset =
                                u64::from_le_bytes(table_hdr[8..16].try_into().unwrap_or([0; 8]));

                            let offsets_start = section.data_start + 24;
                            let table_bytes = num_entries * 4;
                            let mut offsets_buf = vec![0u8; table_bytes];
                            source.read_exact_at(offsets_start, &mut offsets_buf)?;

                            let base = if base_offset > 0 { base_offset } else { 0 };

                            for i in 0..num_entries {
                                let raw = u32::from_le_bytes(
                                    offsets_buf[i * 4..i * 4 + 4].try_into().unwrap_or([0; 4]),
                                );
                                let is_compressed = raw & 0x80000000 != 0;
                                let offset_val = (raw & 0x7FFFFFFF) as u64;
                                let chunk_start_offset = base + offset_val;

                                let chunk_end = if i + 1 < num_entries {
                                    let next_raw = u32::from_le_bytes(
                                        offsets_buf[(i + 1) * 4..(i + 1) * 4 + 4]
                                            .try_into()
                                            .unwrap_or([0; 4]),
                                    );
                                    base + (next_raw & 0x7FFFFFFF) as u64
                                } else {
                                    sectors_data_start + sectors_data_len
                                };

                                all_chunks.push(ChunkLocation {
                                    file_offset: chunk_start_offset,
                                    compressed_len: chunk_end.saturating_sub(chunk_start_offset)
                                        as u32,
                                    is_compressed,
                                    segment_idx: seg_idx as u16,
                                });
                            }
                        }
                    }
                    "table2" => {}
                    "done" => break,
                    _ => {}
                }

                if section.next_offset == 0 || section.next_offset <= pos {
                    break;
                }
                pos = section.next_offset;
            }

            chunk_size = sectors_per_chunk as usize * local_sector_size as usize;
            if seg_idx == 0 && media_sectors > 0 {
                media_size = media_sectors * local_sector_size as u64;
            }

            segment_sources.push(source);
        }

        if media_size == 0 {
            media_size = all_chunks.len() as u64 * chunk_size as u64;
        }

        Ok(Self {
            source: EwfSource::Multi(segment_sources),
            chunk_table: all_chunks,
            cache: HashMap::new(),
            cache_order: Vec::new(),
            chunk_size,
            media_size,
            sector_size,
            position: 0,
            case_info,
        })
    }

    /// Parse E01 from in-memory bytes (used by tests and small files).
    pub fn from_bytes(data: Vec<u8>) -> anyhow::Result<Self> {
        let file_size = data.len() as u64;
        let mut source = EwfSource::Single(EwfSourceInner::Memory(io::Cursor::new(data)));
        Self::parse_structure(&mut source, file_size)
    }

    /// Parse the E01 structure (headers, volume info, chunk table) without
    /// decompressing any media data.
    fn parse_structure(source: &mut EwfSource, file_size: u64) -> anyhow::Result<Self> {
        // Verify signature
        let mut sig = [0u8; 8];
        source.read_exact_at(0, &mut sig)?;
        if &sig != EWF_SIGNATURE {
            anyhow::bail!("Not a valid E01 file (bad signature)");
        }

        let mut pos = 13u64; // Skip: 8 (sig) + 1 (fields_start) + 2 (segment#) + 2 (reserved)

        let mut case_info = EwfCaseMetadata::default();
        let mut sector_size = 512u32;
        let mut media_sectors = 0u64;
        let mut sectors_per_chunk = 64u32;
        let mut chunk_table: Vec<ChunkLocation> = Vec::new();
        let mut sectors_data_start = 0u64;
        let mut sectors_data_len = 0u64;

        // Parse sections
        while pos + 76 <= file_size {
            let section = Self::read_section_header(source, pos)?;

            match section.type_str.as_str() {
                "header" => {
                    if section.data_len > 0
                        && section.data_start + section.data_len as u64 <= file_size
                    {
                        let mut compressed = vec![0u8; section.data_len];
                        source.read_exact_at(section.data_start, &mut compressed)?;
                        if let Ok(decompressed) = decompress_zlib(&compressed) {
                            case_info = parse_ewf_header(&decompressed);
                        }
                    }
                }
                "volume" => {
                    if section.data_start + 24 <= file_size {
                        let mut vd = [0u8; 24];
                        source.read_exact_at(section.data_start, &mut vd)?;
                        sectors_per_chunk =
                            u32::from_le_bytes(vd[8..12].try_into().unwrap_or([0; 4]));
                        sector_size = u32::from_le_bytes(vd[12..16].try_into().unwrap_or([0; 4]));
                        media_sectors = u64::from_le_bytes(vd[16..24].try_into().unwrap_or([0; 8]));
                        if sectors_per_chunk == 0 {
                            sectors_per_chunk = 64;
                        }
                        if sector_size == 0 {
                            sector_size = 512;
                        }
                    }
                }
                "sectors" => {
                    sectors_data_start = section.data_start;
                    sectors_data_len = section.data_len as u64;
                }
                "table" => {
                    if section.data_start + 24 <= file_size {
                        let mut table_hdr = [0u8; 24];
                        source.read_exact_at(section.data_start, &mut table_hdr)?;
                        let num_entries =
                            u32::from_le_bytes(table_hdr[0..4].try_into().unwrap_or([0; 4]))
                                as usize;
                        let base_offset =
                            u64::from_le_bytes(table_hdr[8..16].try_into().unwrap_or([0; 8]));

                        let offsets_start = section.data_start + 24;
                        let table_bytes = num_entries * 4;
                        let mut offsets_buf = vec![0u8; table_bytes];
                        source.read_exact_at(offsets_start, &mut offsets_buf)?;

                        let base = if base_offset > 0 { base_offset } else { 0 };

                        for i in 0..num_entries {
                            let raw = u32::from_le_bytes(
                                offsets_buf[i * 4..i * 4 + 4].try_into().unwrap_or([0; 4]),
                            );
                            let is_compressed = raw & 0x80000000 != 0;
                            let offset_val = (raw & 0x7FFFFFFF) as u64;
                            let chunk_start = base + offset_val;

                            let chunk_end = if i + 1 < num_entries {
                                let next_raw = u32::from_le_bytes(
                                    offsets_buf[(i + 1) * 4..(i + 1) * 4 + 4]
                                        .try_into()
                                        .unwrap_or([0; 4]),
                                );
                                base + (next_raw & 0x7FFFFFFF) as u64
                            } else {
                                sectors_data_start + sectors_data_len
                            };

                            chunk_table.push(ChunkLocation {
                                file_offset: chunk_start,
                                compressed_len: chunk_end.saturating_sub(chunk_start) as u32,
                                is_compressed,
                                segment_idx: 0,
                            });
                        }
                    }
                }
                "table2" => {
                    // table2 is a duplicate/backup of table — skip it
                }
                "done" => break,
                _ => {}
            }

            if section.next_offset == 0 || section.next_offset <= pos {
                break;
            }
            pos = section.next_offset;
        }

        let chunk_size = sectors_per_chunk as usize * sector_size as usize;
        let media_size = if media_sectors > 0 {
            media_sectors * sector_size as u64
        } else {
            chunk_table.len() as u64 * chunk_size as u64
        };

        Ok(Self {
            source: std::mem::replace(
                source,
                EwfSource::Single(EwfSourceInner::Memory(io::Cursor::new(Vec::new()))),
            ),
            chunk_table,
            cache: HashMap::new(),
            cache_order: Vec::new(),
            chunk_size,
            media_size,
            sector_size,
            position: 0,
            case_info,
        })
    }

    fn read_section_header(source: &mut EwfSource, pos: u64) -> anyhow::Result<SectionHeader> {
        let mut header = [0u8; 76];
        source.read_exact_at(pos, &mut header)?;
        Self::parse_section_header_bytes(&header, pos)
    }

    fn read_section_header_inner(
        source: &mut EwfSourceInner,
        pos: u64,
    ) -> anyhow::Result<SectionHeader> {
        let mut header = [0u8; 76];
        source.read_exact_at(pos, &mut header)?;
        Self::parse_section_header_bytes(&header, pos)
    }

    fn parse_section_header_bytes(header: &[u8; 76], pos: u64) -> anyhow::Result<SectionHeader> {
        let type_bytes = &header[0..16];
        let type_str = std::str::from_utf8(
            &type_bytes[..type_bytes.iter().position(|&b| b == 0).unwrap_or(16)],
        )
        .unwrap_or("")
        .to_string();

        let next_offset = u64::from_le_bytes(header[16..24].try_into()?);
        let section_size = u64::from_le_bytes(header[24..32].try_into()?);
        let data_start = pos + 76;
        let data_len = section_size.saturating_sub(76) as usize;

        Ok(SectionHeader {
            type_str,
            next_offset,
            section_size,
            data_start,
            data_len,
        })
    }

    /// Decompress a chunk on demand, using the LRU cache.
    fn get_chunk(&mut self, chunk_idx: usize) -> io::Result<&[u8]> {
        if !self.cache.contains_key(&chunk_idx) {
            // Evict oldest if cache is full
            if self.cache_order.len() >= CHUNK_CACHE_SIZE {
                let evict = self.cache_order.remove(0);
                self.cache.remove(&evict);
            }

            let loc = self.chunk_table.get(chunk_idx).ok_or_else(|| {
                io::Error::new(io::ErrorKind::InvalidInput, "chunk index out of range")
            })?;

            let mut compressed = vec![0u8; loc.compressed_len as usize];
            self.source
                .read_exact_at_segment(loc.segment_idx, loc.file_offset, &mut compressed)?;

            let data = if loc.is_compressed {
                match decompress_zlib(&compressed) {
                    Ok(d) => d,
                    Err(_) => compressed, // fallback: treat as uncompressed
                }
            } else {
                compressed
            };

            self.cache.insert(chunk_idx, CachedChunk { data });
            self.cache_order.push(chunk_idx);
        } else {
            // Move to back of LRU order
            if let Some(pos) = self.cache_order.iter().position(|&x| x == chunk_idx) {
                self.cache_order.remove(pos);
                self.cache_order.push(chunk_idx);
            }
        }

        Ok(&self.cache[&chunk_idx].data)
    }

    /// Total size of the original media.
    pub fn media_size(&self) -> u64 {
        self.media_size
    }

    /// Sector size.
    pub fn sector_size(&self) -> u32 {
        self.sector_size
    }

    /// Number of chunks.
    pub fn chunk_count(&self) -> usize {
        self.chunk_table.len()
    }

    /// Read bytes at a specific offset without changing position.
    pub fn read_at(&mut self, offset: u64, buf: &mut [u8]) -> usize {
        let mut bytes_read = 0;
        let mut pos = offset;

        while bytes_read < buf.len() && pos < self.media_size {
            let chunk_idx = (pos / self.chunk_size as u64) as usize;
            let chunk_offset = (pos % self.chunk_size as u64) as usize;

            // Beyond last chunk: zero-fill up to media_size.
            if chunk_idx >= self.chunk_table.len() {
                let remaining_media = (self.media_size - pos) as usize;
                let to_fill = remaining_media.min(buf.len() - bytes_read);
                buf[bytes_read..bytes_read + to_fill].fill(0);
                bytes_read += to_fill;
                break;
            }

            let chunk_data = match self.get_chunk(chunk_idx) {
                Ok(d) => d,
                Err(_) => {
                    // Unreadable chunk: zero-fill this chunk's worth of data
                    let remaining = (self.chunk_size - chunk_offset).min(buf.len() - bytes_read);
                    let capped = ((self.media_size - pos) as usize).min(remaining);
                    buf[bytes_read..bytes_read + capped].fill(0);
                    bytes_read += capped;
                    pos += capped as u64;
                    continue;
                }
            };

            let available = chunk_data.len().saturating_sub(chunk_offset);
            let to_copy = available.min(buf.len() - bytes_read);
            if to_copy == 0 {
                // Chunk shorter than expected: zero-fill remainder
                let remaining = (self.chunk_size - chunk_offset).min(buf.len() - bytes_read);
                let capped = ((self.media_size - pos) as usize).min(remaining);
                if capped == 0 {
                    break;
                }
                buf[bytes_read..bytes_read + capped].fill(0);
                bytes_read += capped;
                pos += capped as u64;
                continue;
            }

            buf[bytes_read..bytes_read + to_copy]
                .copy_from_slice(&chunk_data[chunk_offset..chunk_offset + to_copy]);

            bytes_read += to_copy;
            pos += to_copy as u64;
        }

        bytes_read
    }
}

impl Read for EwfReader {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.read_at(self.position, buf);
        self.position += n as u64;
        Ok(n)
    }
}

impl Seek for EwfReader {
    fn seek(&mut self, pos: SeekFrom) -> io::Result<u64> {
        let new_pos = match pos {
            SeekFrom::Start(p) => p as i64,
            SeekFrom::Current(p) => self.position as i64 + p,
            SeekFrom::End(p) => self.media_size as i64 + p,
        };
        if new_pos < 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "seek before start",
            ));
        }
        self.position = new_pos as u64;
        Ok(self.position)
    }
}

/// Decompress zlib data.
fn decompress_zlib(data: &[u8]) -> anyhow::Result<Vec<u8>> {
    let mut decoder = ZlibDecoder::new(data);
    let mut out = Vec::new();
    decoder.read_to_end(&mut out)?;
    Ok(out)
}

/// Parse EWF header text into case metadata.
fn parse_ewf_header(data: &[u8]) -> EwfCaseMetadata {
    let text = String::from_utf8_lossy(data);
    let mut info = EwfCaseMetadata::default();

    // Format: "1\nmain\nc\tn\ta\te\tt\tav\tov\tm\tu\tp\nVAL\tVAL\t...\n\n"
    let lines: Vec<&str> = text.lines().collect();
    if lines.len() >= 4 {
        // Line 3 has tab-separated keys, line 4 has tab-separated values
        let keys: Vec<&str> = lines[2].split('\t').collect();
        let vals: Vec<&str> = lines[3].split('\t').collect();

        for (i, key) in keys.iter().enumerate() {
            if i < vals.len() {
                match *key {
                    "c" => info.case_number = vals[i].to_string(),
                    "n" => info.description = vals[i].to_string(),
                    "a" => info.examiner = vals[i].to_string(),
                    "e" => info.evidence_number = vals[i].to_string(),
                    "t" => info.notes = vals[i].to_string(),
                    "av" => info.tool = vals[i].to_string(),
                    _ => {}
                }
            }
        }
    }

    info
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::writer::{EwfCaseInfo, EwfWriter, EwfWriterConfig};
    use tempfile::TempDir;

    #[test]
    fn test_e01_roundtrip() {
        let dir = TempDir::new().unwrap();
        let config = EwfWriterConfig::new(dir.path(), "roundtrip");
        let original_data =
            b"Hello forensic world! This is test data for E01 roundtrip verification.";

        // Write E01
        let mut writer = EwfWriter::create(&config, original_data.len() as u64, 512).unwrap();
        writer.write_chunk(original_data, 0).unwrap();
        let segments = writer.finalize().unwrap();

        // Read it back
        let mut reader = EwfReader::open(&segments[0]).unwrap();
        assert_eq!(reader.chunk_count(), 1);

        let mut recovered = vec![0u8; original_data.len()];
        let n = reader.read_at(0, &mut recovered);
        assert_eq!(n, original_data.len());
        assert_eq!(&recovered, original_data);
    }

    #[test]
    fn test_e01_roundtrip_large() {
        let dir = TempDir::new().unwrap();
        let config = EwfWriterConfig::new(dir.path(), "large");
        // 128KB — spans multiple 32KB chunks
        let original_data: Vec<u8> = (0..128 * 1024).map(|i| (i % 256) as u8).collect();

        let mut writer = EwfWriter::create(&config, original_data.len() as u64, 512).unwrap();
        writer.write_chunk(&original_data, 0).unwrap();
        let segments = writer.finalize().unwrap();

        let mut reader = EwfReader::open(&segments[0]).unwrap();
        assert_eq!(reader.chunk_count(), 4); // 128KB / 32KB = 4 chunks

        let mut recovered = vec![0u8; original_data.len()];
        let n = reader.read_at(0, &mut recovered);
        assert_eq!(n, original_data.len());
        assert_eq!(recovered, original_data);
    }

    #[test]
    fn test_e01_case_metadata_roundtrip() {
        let dir = TempDir::new().unwrap();
        let config = EwfWriterConfig::new(dir.path(), "metadata");
        let data = b"test";

        let mut writer = EwfWriter::create(&config, data.len() as u64, 512).unwrap();
        writer.set_case_info(EwfCaseInfo {
            case_number: "CASE-2026-001".into(),
            evidence_number: "EV-42".into(),
            examiner: "Brad Roughan".into(),
            description: "Test evidence".into(),
            notes: "Unit test".into(),
        });
        writer.write_chunk(data, 0).unwrap();
        let segments = writer.finalize().unwrap();

        let reader = EwfReader::open(&segments[0]).unwrap();
        assert_eq!(reader.case_info.case_number, "CASE-2026-001");
        assert_eq!(reader.case_info.evidence_number, "EV-42");
        assert_eq!(reader.case_info.examiner, "Brad Roughan");
    }

    #[test]
    fn test_e01_seek_and_read() {
        let dir = TempDir::new().unwrap();
        let config = EwfWriterConfig::new(dir.path(), "seek");
        let original_data: Vec<u8> = (0..64 * 1024).map(|i| (i % 256) as u8).collect();

        let mut writer = EwfWriter::create(&config, original_data.len() as u64, 512).unwrap();
        writer.write_chunk(&original_data, 0).unwrap();
        let segments = writer.finalize().unwrap();

        let mut reader = EwfReader::open(&segments[0]).unwrap();

        // Seek to middle and read
        reader.seek(SeekFrom::Start(1024)).unwrap();
        let mut buf = [0u8; 512];
        let n = reader.read(&mut buf).unwrap();
        assert_eq!(n, 512);
        assert_eq!(&buf[..], &original_data[1024..1536]);
    }

    #[test]
    fn test_e01_cache_eviction() {
        let dir = TempDir::new().unwrap();
        let config = EwfWriterConfig::new(dir.path(), "cache");
        // 1MB of data = ~32 chunks (at 32KB each)
        let original_data: Vec<u8> = (0..1024 * 1024).map(|i| (i % 256) as u8).collect();

        let mut writer = EwfWriter::create(&config, original_data.len() as u64, 512).unwrap();
        writer.write_chunk(&original_data, 0).unwrap();
        let segments = writer.finalize().unwrap();

        let mut reader = EwfReader::open(&segments[0]).unwrap();

        // Read every chunk
        for chunk_idx in 0..reader.chunk_count() {
            let offset = chunk_idx as u64 * reader.chunk_size as u64;
            let mut buf = [0u8; 16];
            let n = reader.read_at(offset, &mut buf);
            assert!(n > 0);
        }
    }
}
