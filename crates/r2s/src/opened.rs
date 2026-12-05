//! The one `Source` r2s hands the engine, from the shell and the radare2 plugin alike: an image,
//! whose patch layer holds every write (doc/adr-radare2-host.md).

use r2engine::program::{Container, Source};
use r2image::Image;

/// An opened binary, as the engine reads it: the image is the source, and
/// what its container states is handed over as the loader read it.
pub struct Opened {
    pub image: Image,
}

impl Opened {
    pub const fn of(image: Image) -> Self {
        Self { image }
    }
}

impl Source for Opened {
    fn read(&self, vaddr: u64, max: usize) -> Option<Vec<u8>> {
        self.image
            .read_upto(vaddr, max)
            .map(std::borrow::Cow::into_owned)
    }

    fn container(&self) -> &Container {
        self.image.container()
    }

    fn identity(&self) -> u64 {
        self.image.identity()
    }

    fn byte_revision(&self) -> u64 {
        self.image.byte_revision()
    }

    fn written_since(&self, revision: u64, range: &std::ops::Range<u64>) -> bool {
        self.image.written_since(revision, range)
    }

    fn patched(&self, vaddr: u64) -> bool {
        self.image.patched(vaddr)
    }
}
