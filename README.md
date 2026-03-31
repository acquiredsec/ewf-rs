# ewf-rs

Pure Rust implementation of the **EWF (Expert Witness Format)** / E01 forensic disk image format. Provides streaming write and lazy-read access to E01 images compatible with EnCase, FTK Imager, and other forensic tools.

**No libewf dependency** -- zero FFI, pure Rust.

## Features

- **Writer**: Parallel zlib compression via rayon, multi-segment support (2GB default), case metadata embedding
- **Reader**: Lazy chunk decompression with bounded LRU cache, multi-segment auto-discovery, Read+Seek traits
- **Round-trip verified**: Write an E01, read it back, get identical bytes
- **Forensically correct**: Zero-fills unacquired sectors, preserves all case metadata

## Quick Start

```rust
use ewf::{EwfWriter, EwfWriterConfig, EwfReader, EwfCaseInfo};
use std::path::Path;

// Write an E01 image
let config = EwfWriterConfig::new("./output", "evidence");
let mut writer = EwfWriter::create(&config, source_size, 512)?;
writer.set_case_info(EwfCaseInfo {
    case_number: "CASE-2026-001".into(),
    evidence_number: "EV-01".into(),
    examiner: "Jane Doe".into(),
    description: "Suspect workstation".into(),
    notes: "".into(),
});

// Stream source data in chunks
for chunk in source_data.chunks(64 * 1024) {
    writer.write_chunk(chunk, offset)?;
}
let segments = writer.finalize()?;

// Read it back
let mut reader = EwfReader::open(Path::new("./output/evidence.E01"))?;
println!("Media size: {} bytes", reader.media_size());
println!("Case: {:?}", reader.case_info);

let mut buf = vec![0u8; 4096];
reader.read_at(0, &mut buf);
```

## Installation

Add to your `Cargo.toml`:

```toml
[dependencies]
ewf = { git = "https://github.com/acquiredsec/ewf-rs" }
```

## API Overview

### Writer

| Type | Description |
|------|-------------|
| `EwfWriterConfig` | Output directory, base filename, segment size |
| `EwfCaseInfo` | Case metadata (case number, evidence number, examiner, etc.) |
| `EwfWriter` | Streaming E01 writer with parallel compression |

```rust
let config = EwfWriterConfig::new("./output", "evidence")
    .with_segment_size(2_147_483_648); // 2GB segments (default)

let mut writer = EwfWriter::create(&config, media_size, sector_size)?;
writer.set_case_info(case_info);
writer.set_tool_name("MyTool");     // embedded in E01 header (default: "ewf-rs")
writer.write_chunk(data, offset)?;  // call repeatedly with source data
let segments = writer.finalize()?;  // returns list of segment paths
```

### Reader

| Type | Description |
|------|-------------|
| `EwfCaseMetadata` | Parsed case metadata from E01 header |
| `EwfReader` | Lazy E01 reader with LRU chunk cache |

```rust
let mut reader = EwfReader::open(Path::new("image.E01"))?;  // auto-discovers .E02, .E03...
let mut reader = EwfReader::from_bytes(data)?;               // in-memory E01

reader.media_size()   // total original media size in bytes
reader.sector_size()  // sector size (typically 512)
reader.chunk_count()  // number of compressed chunks
reader.case_info      // EwfCaseMetadata struct

reader.read_at(offset, &mut buf)  // random read without changing position
// Also implements std::io::Read + Seek
```

## Technical Details

### EWF/E01 Format

The Expert Witness Format (EWF) is the de facto standard for forensic disk imaging, originated by EnCase. An E01 file stores a bit-for-bit copy of a disk in compressed, checksummed chunks with embedded case metadata.

### File Structure

Each E01 segment file contains:

```
[Signature]     8 bytes: "EVF\x09\x0d\x0a\xff\x00"
[Fields]        5 bytes: fields_start(1) + segment_number(2) + reserved(2)
[Header]        76-byte section header + zlib-compressed case metadata
[Header2]       Backup copy of header section
[Volume]        76-byte section header + 1052-byte volume descriptor
[Sectors]       76-byte section header + compressed chunk data (streaming)
[Table]         76-byte section header + chunk offset table
[Table2]        Backup copy of table section
[Done]          76-byte section header (marks end of segment)
```

### Section Headers

Every section begins with a 76-byte header:

| Offset | Size | Field |
|--------|------|-------|
| 0 | 16 | Section type (null-padded ASCII: "header", "volume", "sectors", etc.) |
| 16 | 8 | Next section offset (absolute file position, u64 LE) |
| 24 | 8 | Section size including header (u64 LE) |
| 32 | 40 | Padding (zeros) |
| 72 | 4 | Adler-32 checksum of bytes 0..72 |

### Chunk Compression

Source data is split into **32KB chunks** (EWF standard: 64 sectors x 512 bytes). Each chunk is independently compressed with zlib (deflate level 6). If compression doesn't reduce size, the chunk is stored uncompressed.

The writer batches 512 chunks (16MB) and compresses them in parallel using rayon across all CPU cores.

### Chunk Table

The table section maps chunk indices to file offsets:

- **Table header** (24 bytes): entry count (u32), padding, base offset (u64), padding, Adler-32
- **Offset entries** (4 bytes each): relative offset from base, MSB indicates compression
  - Bit 31 = 1: chunk is compressed
  - Bits 0-30: byte offset relative to sectors data start
- **Entry checksum** (4 bytes): Adler-32 of all offset entries

### Multi-Segment Support

Large images are split across multiple files:

| Segment | Extension |
|---------|-----------|
| 1 | `.E01` |
| 2-99 | `.E02` .. `.E99` |
| 100+ | `.E100`, `.E101`, ... |

Default segment size: **2GB**. The reader auto-discovers all segments in the same directory.

### Volume Descriptor

The 1052-byte volume section contains:

| Offset | Size | Field |
|--------|------|-------|
| 0 | 4 | Media type (1 = fixed disk) |
| 4 | 4 | Total chunk count |
| 8 | 4 | Sectors per chunk |
| 12 | 4 | Bytes per sector |
| 16 | 8 | Total sector count |
| 36 | 4 | Media flags |
| 56 | 4 | Compression type (1 = zlib) |
| 1048 | 4 | Adler-32 of bytes 0..1048 |

### Header / Case Metadata

Case metadata is stored as zlib-compressed tab-separated text:

```
1
main
c	n	a	e	t	av	ov	m	u	p
CASE-001	Description	Examiner	EV-01	Notes	ewf-rs		0	0	
```

| Key | Field |
|-----|-------|
| `c` | Case number |
| `n` | Description |
| `a` | Examiner |
| `e` | Evidence number |
| `t` | Notes |
| `av` | Acquisition tool |

### Checksums

EWF uses **Adler-32** (not CRC32) for all internal checksums: section headers, volume descriptor, and table entries. This is per the original EnCase specification.

### Memory Model

The reader uses a bounded **LRU cache** of decompressed chunks:
- Default: 1024 chunks x 32KB = **~32MB** max memory
- Chunks beyond the cache are evicted oldest-first
- Enables streaming reads of multi-GB images without loading everything into memory
- Unreadable or missing chunks are zero-filled (forensically correct behavior)

## Compatibility

Tested against:
- E01 files produced by FTK Imager
- E01 files produced by EnCase
- NIST CFReDS reference images (round-trip hash verification)
- Multi-segment images (50+ segments)

## License

MIT
