//! Pure Rust E01/EWF (Expert Witness Format) reader and writer.
//!
//! Provides streaming write and lazy-read access to E01 forensic disk images,
//! compatible with FTK Imager, EnCase, and other forensic tools.
//!
//! # Features
//! - **Writer**: Parallel zlib compression via rayon, multi-segment support (2GB default)
//! - **Reader**: Lazy chunk decompression with LRU cache, multi-segment auto-discovery
//! - **No libewf dependency** — pure Rust, no FFI
//!
//! # Quick start
//!
//! ```no_run
//! use ewf::{EwfWriter, EwfWriterConfig, EwfReader};
//! use std::path::Path;
//!
//! // Write an E01
//! let config = EwfWriterConfig::new("./output", "evidence");
//! let mut writer = EwfWriter::create(&config, 1024 * 1024, 512).unwrap();
//! writer.write_chunk(&[0u8; 4096], 0).unwrap();
//! let segments = writer.finalize().unwrap();
//!
//! // Read it back
//! let mut reader = EwfReader::open(Path::new("./output/evidence.E01")).unwrap();
//! let mut buf = vec![0u8; 4096];
//! let n = reader.read_at(0, &mut buf);
//! ```

mod reader;
mod writer;

pub use reader::{EwfCaseMetadata, EwfReader};
pub use writer::{EwfCaseInfo, EwfWriter, EwfWriterConfig};
