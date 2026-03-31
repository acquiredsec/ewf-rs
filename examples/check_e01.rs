use ewf::EwfReader;
use std::path::Path;

fn main() {
    let path = std::env::args()
        .nth(1)
        .expect("Usage: check_e01 <path-to-e01>");

    let reader = EwfReader::open(Path::new(&path)).unwrap();
    println!("Media size: {} bytes", reader.media_size());
    println!("Chunk count: {}", reader.chunk_count());
    println!("Sector size: {}", reader.sector_size());
    println!("Case info: {:?}", reader.case_info);
    println!(
        "\nMedia size in GB: {:.4}",
        reader.media_size() as f64 / (1024.0 * 1024.0 * 1024.0)
    );
    println!("Media size in sectors (512): {}", reader.media_size() / 512);
}
