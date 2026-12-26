pub use caduceus::error;

fn main() {
    std::process::exit(caduceus::run(std::env::args().skip(1)));
}
