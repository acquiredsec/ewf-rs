//! Pure Rust E01 (Expert Witness Format) writer with parallel compression.
//!
//! Streams compressed chunks directly to disk — no memory accumulation.
//! Uses rayon for parallel zlib compression across all CPU cores.

use flate2::Compression;
use flate2::write::ZlibEncoder;
use rayon::prelude::*;
use std::io::{BufWriter, Seek, SeekFrom, Write};
use std::path::PathBuf;

const CHUNK_SIZE: usize = 32 * 1024; // 32KB per chunk (EWF standard)

/// Batch size: compress this many chunks in parallel before writing.
/// 512 chunks x 32KB = 16MB per batch — better utilization of 24+ cores.
const BATCH_SIZE: usize = 512;

const EWF_SIGNATURE: &[u8] = b"EVF\x09\x0d\x0a\xff\x00";
const SECTION_HEADER: &[u8; 16] = b"header\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00";
const SECTION_VOLUME: &[u8; 16] = b"volume\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00";
const SECTION_SECTORS: &[u8; 16] = b"sectors\x00\x00\x00\x00\x00\x00\x00\x00\x00";
const SECTION_TABLE: &[u8; 16] = b"table\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00";
const SECTION_DONE: &[u8; 16] = b"done\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00";

/// Configuration for writing E01 files.
#[derive(Debug, Clone)]
pub struct EwfWriterConfig {
    pub output_dir: PathBuf,
    pub base_name: String,
    /// Segment size limit in bytes. Default: 2 GB. Set to 0 for no segmentation.
    pub segment_size: u64,
}

impl EwfWriterConfig {
    pub fn new(output_dir: impl Into<PathBuf>, base_name: impl Into<String>) -> Self {
        Self {
            output_dir: output_dir.into(),
            base_name: base_name.into(),
            segment_size: 2_147_483_648,
        }
    }

    pub fn with_segment_size(mut self, size: u64) -> Self {
        self.segment_size = size;
        self
    }
}

/// Case metadata to embed in the E01 header.
pub struct EwfCaseInfo {
    pub case_number: String,
    pub evidence_number: String,
    pub examiner: String,
    pub description: String,
    pub notes: String,
}

/// Streaming E01 writer with parallel compression.
///
/// Architecture:
/// 1. Incoming data is split into 32KB chunks and buffered
/// 2. When BATCH_SIZE chunks accumulate, they're compressed in parallel via rayon
/// 3. Compressed chunks are written to disk immediately
/// 4. Chunk offsets are tracked for the table section
/// 5. On finalize, the table and done sections are appended
pub struct EwfWriter {
    config: EwfWriterConfig,
    case_info: Option<EwfCaseInfo>,
    media_size: u64,
    sector_size: u32,
    /// Tool name to embed in the header (default: "ewf-rs")
    tool_name: String,
    /// Output file handle (streaming writes)
    file: Option<BufWriter<std::fs::File>>,
    /// Buffer of uncompressed chunks waiting for parallel compression
    pending_chunks: Vec<Vec<u8>>,
    /// Chunk offsets for the CURRENT segment's table section
    chunk_offsets: Vec<u64>,
    /// Whether each chunk is compressed
    chunk_compressed: Vec<bool>,
    /// Current file position within current segment
    file_pos: u64,
    /// Position where sectors data begins in current segment
    sectors_data_start: u64,
    /// Total chunks written across all segments
    total_chunks: u32,
    /// Leftover bytes from write_chunk that don't fill a full 32KB chunk
    leftover: Vec<u8>,
    /// Current segment number (1-based)
    segment_number: u16,
    /// All output segment paths
    segment_paths: Vec<PathBuf>,
    finalized: bool,
}

impl EwfWriter {
    /// Create a new E01 writer.
    ///
    /// - `config`: Output directory, base filename, and segment size
    /// - `media_size`: Total size of the source media in bytes
    /// - `sector_size`: Sector size (typically 512)
    pub fn create(
        config: &EwfWriterConfig,
        media_size: u64,
        sector_size: u32,
    ) -> anyhow::Result<Self> {
        // Guard: total chunk count must fit in u32 (~128TB at 32KB chunks)
        let total_chunks_needed =
            (media_size + CHUNK_SIZE as u64 - 1) / CHUNK_SIZE as u64;
        if total_chunks_needed > u32::MAX as u64 {
            anyhow::bail!(
                "EWF format limit: image requires {} chunks but the format supports at most {} (u32::MAX). \
                 Use raw/dd format for images this large.",
                total_chunks_needed,
                u32::MAX
            );
        }

        std::fs::create_dir_all(&config.output_dir)?;

        Ok(Self {
            config: config.clone(),
            case_info: None,
            media_size,
            sector_size,
            tool_name: "ewf-rs".to_string(),
            file: None,
            pending_chunks: Vec::with_capacity(BATCH_SIZE),
            chunk_offsets: Vec::new(),
            chunk_compressed: Vec::new(),
            file_pos: 0,
            sectors_data_start: 0,
            total_chunks: 0,
            leftover: Vec::new(),
            segment_number: 0, // incremented to 1 on first init
            segment_paths: Vec::new(),
            finalized: false,
        })
    }

    /// Set case metadata to embed in the E01 header.
    pub fn set_case_info(&mut self, info: EwfCaseInfo) {
        self.case_info = Some(info);
    }

    /// Set the tool name embedded in the header (default: "ewf-rs").
    pub fn set_tool_name(&mut self, name: impl Into<String>) {
        self.tool_name = name.into();
    }

    /// Write a chunk of source data. Data is automatically split into 32KB
    /// EWF chunks, buffered, and flushed in parallel-compressed batches.
    pub fn write_chunk(&mut self, data: &[u8], _offset: u64) -> anyhow::Result<()> {
        // Initialize first segment on first write
        if self.file.is_none() {
            self.start_new_segment()?;
        }

        // Combine with leftover from previous call
        let input = if self.leftover.is_empty() {
            data.to_vec()
        } else {
            let mut combined = std::mem::take(&mut self.leftover);
            combined.extend_from_slice(data);
            combined
        };

        // Split into 32KB chunks
        let mut pos = 0;
        while pos + CHUNK_SIZE <= input.len() {
            self.pending_chunks
                .push(input[pos..pos + CHUNK_SIZE].to_vec());
            pos += CHUNK_SIZE;

            // Flush batch when full
            if self.pending_chunks.len() >= BATCH_SIZE {
                self.flush_batch()?;
            }
        }

        // Save leftover
        if pos < input.len() {
            self.leftover = input[pos..].to_vec();
        }

        Ok(())
    }

    /// Finalize the E01 file: flush remaining data, write table and done sections.
    /// Returns the list of segment file paths.
    pub fn finalize(&mut self) -> anyhow::Result<Vec<PathBuf>> {
        if self.finalized {
            return Ok(self.segment_paths.clone());
        }

        // Flush any remaining leftover as a final (possibly short) chunk
        if !self.leftover.is_empty() {
            let last = std::mem::take(&mut self.leftover);
            self.pending_chunks.push(last);
        }
        // Flush pending chunks (may trigger segment splits internally)
        self.flush_batch()?;

        // Finalize the last segment (pending_chunks guaranteed empty after flush_batch)
        if self.file.is_some() {
            self.finalize_current_segment()?;
        }

        self.finalized = true;
        Ok(self.segment_paths.clone())
    }

    /// Get the path for a given segment number.
    fn segment_path(&self, segment: u16) -> PathBuf {
        if segment <= 1 {
            self.config
                .output_dir
                .join(format!("{}.E01", self.config.base_name))
        } else if segment <= 99 {
            self.config
                .output_dir
                .join(format!("{}.E{:02}", self.config.base_name, segment))
        } else {
            // E100+ uses three digits
            self.config
                .output_dir
                .join(format!("{}.E{}", self.config.base_name, segment))
        }
    }

    /// Finalize the current segment (write table + done) and start a new one.
    fn start_new_segment(&mut self) -> anyhow::Result<()> {
        // Finalize current segment if one is open
        if self.file.is_some() {
            self.finalize_current_segment()?;
        }

        // Guard: segment number must fit in u16 (max 65,535 segments)
        if self.segment_number >= 65534 {
            anyhow::bail!(
                "EWF format limit: maximum 65,535 segments reached. \
                 Use raw/dd format for images this large."
            );
        }
        self.segment_number += 1;
        let path = self.segment_path(self.segment_number);
        self.segment_paths.push(path.clone());

        let f = std::fs::File::create(&path)?;
        let mut file = BufWriter::with_capacity(1024 * 1024, f);

        // === File signature (13 bytes) ===
        file.write_all(EWF_SIGNATURE)?;
        file.write_all(&[0x01])?; // fields_start
        file.write_all(&self.segment_number.to_le_bytes())?; // segment number
        file.write_all(&[0x00, 0x00])?; // reserved
        let mut pos = 13u64;

        // === Header section ===
        let header_content = self.build_header_content();
        let header_compressed = compress_zlib(&header_content)?;
        let header_section_size = 76 + header_compressed.len() as u64;
        let next_after_header = pos + header_section_size;

        write_section_header(
            &mut file,
            SECTION_HEADER,
            next_after_header,
            header_section_size,
        )?;
        file.write_all(&header_compressed)?;
        pos = next_after_header;

        // === Second header section (backup — same "header" type, NOT "header2") ===
        let header2_section_size = 76 + header_compressed.len() as u64;
        let next_after_header2 = pos + header2_section_size;
        write_section_header(
            &mut file,
            SECTION_HEADER,
            next_after_header2,
            header2_section_size,
        )?;
        file.write_all(&header_compressed)?;
        pos = next_after_header2;

        // === Volume section (1052 bytes of data — matches EWF spec) ===
        let volume_data_size = 1052u64;
        let volume_section_size = 76 + volume_data_size;
        let next_after_volume = pos + volume_section_size;

        write_section_header(
            &mut file,
            SECTION_VOLUME,
            next_after_volume,
            volume_section_size,
        )?;

        let sectors_per_chunk = (CHUNK_SIZE / self.sector_size as usize) as u32;
        let sector_count = self.media_size / self.sector_size as u64;
        let chunk_count = ((self.media_size + CHUNK_SIZE as u64 - 1) / CHUNK_SIZE as u64) as u32;

        let mut vol_data = vec![0u8; 1052];
        // Media type: 1 = fixed disk
        vol_data[0..4].copy_from_slice(&1u32.to_le_bytes());
        // Chunk count (estimate — will be close to actual)
        vol_data[4..8].copy_from_slice(&chunk_count.to_le_bytes());
        // Sectors per chunk
        vol_data[8..12].copy_from_slice(&sectors_per_chunk.to_le_bytes());
        // Bytes per sector
        vol_data[12..16].copy_from_slice(&self.sector_size.to_le_bytes());
        // Sector count (u64)
        vol_data[16..24].copy_from_slice(&sector_count.to_le_bytes());
        // Bytes 24-35: CHS geometry (zeros = not specified)
        // Bytes 36-39: media flags (1 = physical media)
        vol_data[36..40].copy_from_slice(&0x01u32.to_le_bytes());
        // Bytes 40-55: palm/SMART sectors (zeros)
        // Bytes 56-59: compression type (1 = zlib/deflate)
        vol_data[56..60].copy_from_slice(&0x01u32.to_le_bytes());
        // Bytes 60-91: GUID (zeros for now)
        // Bytes 92-1047: reserved padding
        // CRC32 of first 1048 bytes
        let crc = adler32_of(&vol_data[..1048]);
        vol_data[1048..1052].copy_from_slice(&crc.to_le_bytes());
        file.write_all(&vol_data)?;
        pos = next_after_volume;

        // === Sectors section header (placeholder next_offset — we'll patch it later) ===
        // Write the 76-byte header with next_offset=0 (will be patched in finalize)
        self.sectors_data_start = pos + 76;
        write_section_header(&mut file, SECTION_SECTORS, 0, 0)?; // placeholder
        pos += 76;

        self.file = Some(file);
        self.file_pos = pos;
        self.chunk_offsets.clear();
        self.chunk_compressed.clear();
        Ok(())
    }

    /// Finalize the current segment: patch sectors header, write table + done.
    /// IMPORTANT: caller must ensure pending_chunks is empty before calling.
    fn finalize_current_segment(&mut self) -> anyhow::Result<()> {
        debug_assert!(
            self.pending_chunks.is_empty(),
            "pending_chunks must be empty before finalizing segment"
        );

        // Drop BufWriter and get raw File handle for seek operations.
        // BufWriter + seek is unreliable on Windows for large files.
        let buf_writer = self.file.take().unwrap();
        let mut file = buf_writer
            .into_inner()
            .map_err(|e| anyhow::anyhow!("Failed to flush buffer: {}", e.error()))?;
        let sectors_data_end = self.file_pos;

        // Patch sectors section header
        let sectors_section_start = self.sectors_data_start - 76;
        let sectors_section_size = sectors_data_end - sectors_section_start;
        file.seek(SeekFrom::Start(sectors_section_start))?;
        let mut hdr = vec![0u8; 76];
        hdr[0..16].copy_from_slice(SECTION_SECTORS);
        hdr[16..24].copy_from_slice(&sectors_data_end.to_le_bytes());
        hdr[24..32].copy_from_slice(&sectors_section_size.to_le_bytes());
        let crc = adler32_of(&hdr[..72]);
        hdr[72..76].copy_from_slice(&crc.to_le_bytes());
        file.write_all(&hdr)?;

        file.seek(SeekFrom::Start(sectors_data_end))?;
        self.file_pos = sectors_data_end;

        // Write table section
        let num_entries = self.chunk_offsets.len();
        let table_data_size = 24 + (num_entries * 4) + 4;
        let table_section_size = 76 + table_data_size as u64;

        // Build table data once (reused for table and table2)
        let mut table_body = Vec::with_capacity(table_data_size);
        // Table header (24 bytes): count + pad + base_offset + pad + CRC
        table_body.extend_from_slice(&(num_entries as u32).to_le_bytes());
        table_body.extend_from_slice(&[0u8; 4]); // padding
        table_body.extend_from_slice(&self.sectors_data_start.to_le_bytes()); // base_offset = sectors data start
        table_body.extend_from_slice(&[0u8; 4]); // padding
        let header_crc = adler32_of(&table_body[..20]); // CRC of first 20 bytes
        table_body.extend_from_slice(&header_crc.to_le_bytes());

        // Offset entries: relative to sectors_data_start, MSB = compressed flag
        // Note: rel_offset must fit in 31 bits (MSB is the compressed flag).
        // Overflow is prevented by segment-split logic in flush_batch().
        let entries_start = table_body.len();
        for (i, &offset) in self.chunk_offsets.iter().enumerate() {
            let rel_offset_u64 = offset - self.sectors_data_start;
            debug_assert!(
                rel_offset_u64 <= 0x7FFF_FFFF,
                "rel_offset {rel_offset_u64:#x} exceeds 31-bit limit — segment split should have prevented this",
            );
            let rel_offset = rel_offset_u64 as u32;
            let compressed_flag = if self.chunk_compressed[i] {
                0x80000000u32
            } else {
                0
            };
            let entry = rel_offset | compressed_flag;
            table_body.extend_from_slice(&entry.to_le_bytes());
        }
        // CRC of all offset entries
        let entries_crc = adler32_of(&table_body[entries_start..]);
        table_body.extend_from_slice(&entries_crc.to_le_bytes());

        // Write table section
        let next_after_table = self.file_pos + table_section_size;
        write_section_header(
            &mut file,
            SECTION_TABLE,
            next_after_table,
            table_section_size,
        )?;
        file.write_all(&table_body)?;
        self.file_pos = next_after_table;

        // Write table2 section (backup — required by FTK)
        let table2_section_size = table_section_size;
        let next_after_table2 = self.file_pos + table2_section_size;
        write_section_header(
            &mut file,
            b"table2\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00",
            next_after_table2,
            table2_section_size,
        )?;
        file.write_all(&table_body)?;
        self.file_pos = next_after_table2;

        // Write done section
        write_section_header(&mut file, SECTION_DONE, self.file_pos, 76)?;

        file.flush()?;
        // file handle is dropped here (not stored back)
        Ok(())
    }

    fn build_header_content(&self) -> Vec<u8> {
        let info = self.case_info.as_ref();
        let case_num = info
            .map(|i| i.case_number.as_str())
            .unwrap_or("UNSPECIFIED");
        let evidence_num = info
            .map(|i| i.evidence_number.as_str())
            .unwrap_or("UNSPECIFIED");
        let examiner = info.map(|i| i.examiner.as_str()).unwrap_or("unknown");
        let description = info.map(|i| i.description.as_str()).unwrap_or("");
        let notes = info.map(|i| i.notes.as_str()).unwrap_or("");

        format!(
            "1\nmain\nc\tn\ta\te\tt\tav\tov\tm\tu\tp\n{}\t{}\t{}\t{}\t{}\t{}\t\t0\t0\t\n\n",
            case_num, description, examiner, evidence_num, notes, self.tool_name
        )
        .into_bytes()
    }

    /// Flush pending chunks: compress in parallel and write to disk.
    fn flush_batch(&mut self) -> anyhow::Result<()> {
        if self.pending_chunks.is_empty() {
            return Ok(());
        }

        let chunks = std::mem::take(&mut self.pending_chunks);

        // Compress all chunks in parallel using rayon
        let compressed: Vec<(Vec<u8>, bool)> = chunks
            .par_iter()
            .map(|chunk| {
                match compress_zlib(chunk) {
                    Ok(c) if c.len() < chunk.len() => (c, true), // compressed is smaller
                    _ => (chunk.clone(), false),                  // store uncompressed
                }
            })
            .collect();

        // Write compressed chunks to disk sequentially (must maintain order)
        for (data, is_compressed) in &compressed {
            // Check if we need to start a new segment
            // Account for table overhead (~300KB) so we don't overshoot
            let table_overhead = (self.chunk_offsets.len() * 4 + 300) as u64;

            // Guard: rel_offset must fit in 31 bits (MSB = compressed flag).
            // If writing this chunk would push the relative offset past 0x7FFF_FFFF,
            // force a new segment to prevent silent u32 overflow / corruption.
            let rel_offset_after_write = self.file_pos + data.len() as u64 - self.sectors_data_start;
            let offset_would_overflow = rel_offset_after_write > 0x7FFF_FFFF;

            let segment_size_exceeded = self.config.segment_size > 0
                && self.file_pos + data.len() as u64 + table_overhead > self.config.segment_size;

            if segment_size_exceeded || offset_would_overflow {
                // Finalize current segment (pending_chunks is already empty since we took them above)
                self.finalize_current_segment()?;
                self.start_new_segment()?;
            }

            let file = self.file.as_mut().unwrap();
            self.chunk_offsets.push(self.file_pos);
            self.chunk_compressed.push(*is_compressed);
            file.write_all(data)?;
            self.file_pos += data.len() as u64;
            self.total_chunks += 1;
        }

        Ok(())
    }
}

fn compress_zlib(data: &[u8]) -> anyhow::Result<Vec<u8>> {
    let mut encoder = ZlibEncoder::new(Vec::new(), Compression::new(6));
    encoder.write_all(data)?;
    Ok(encoder.finish()?)
}

fn write_section_header<W: Write>(
    out: &mut W,
    section_type: &[u8; 16],
    next_offset: u64,
    section_size: u64,
) -> anyhow::Result<()> {
    let mut hdr = vec![0u8; 76];
    hdr[0..16].copy_from_slice(section_type);
    hdr[16..24].copy_from_slice(&next_offset.to_le_bytes());
    hdr[24..32].copy_from_slice(&section_size.to_le_bytes());
    let crc = adler32_of(&hdr[..72]);
    hdr[72..76].copy_from_slice(&crc.to_le_bytes());
    out.write_all(&hdr)?;
    Ok(())
}

/// Compute Adler-32 checksum (EWF format uses Adler-32).
fn adler32_of(data: &[u8]) -> u32 {
    let mut a: u32 = 1;
    let mut b: u32 = 0;
    for &byte in data {
        a = (a + byte as u32) % 65521;
        b = (b + a) % 65521;
    }
    (b << 16) | a
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn test_e01_write_produces_file() {
        let dir = TempDir::new().unwrap();
        let config = EwfWriterConfig::new(dir.path(), "test_evidence");
        let data = b"E01 test data for forensic verification 0123456789ABCDEF";

        let mut writer = EwfWriter::create(&config, data.len() as u64, 512).unwrap();
        writer.write_chunk(data, 0).unwrap();
        let segments = writer.finalize().unwrap();

        assert_eq!(segments.len(), 1);
        assert!(segments[0].exists());
        assert_eq!(segments[0].extension().unwrap(), "E01");

        let content = std::fs::read(&segments[0]).unwrap();
        assert!(content.len() > 100);
        assert_eq!(&content[..3], b"EVF");
    }

    #[test]
    fn test_e01_with_case_info() {
        let dir = TempDir::new().unwrap();
        let config = EwfWriterConfig::new(dir.path(), "case_test");
        let data = vec![0xABu8; 64 * 1024];

        let mut writer = EwfWriter::create(&config, data.len() as u64, 512).unwrap();
        writer.set_case_info(EwfCaseInfo {
            case_number: "CASE-001".into(),
            evidence_number: "EVD-001".into(),
            examiner: "Test Examiner".into(),
            description: "Test case".into(),
            notes: "".into(),
        });
        writer.write_chunk(&data, 0).unwrap();
        let segments = writer.finalize().unwrap();

        assert!(segments[0].exists());
    }

    #[test]
    fn test_e01_large_data() {
        let dir = TempDir::new().unwrap();
        let config = EwfWriterConfig::new(dir.path(), "large_test");
        let data: Vec<u8> = (0..=255u8).cycle().take(1024 * 1024).collect();

        let mut writer = EwfWriter::create(&config, data.len() as u64, 512).unwrap();
        for chunk in data.chunks(64 * 1024) {
            writer.write_chunk(chunk, 0).unwrap();
        }
        let segments = writer.finalize().unwrap();
        assert!(segments[0].exists());
    }
}
