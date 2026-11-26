//! Validate the physical layout before advertising 64 KiB DMA segments.
pub const CHUNK_SIZE: usize = 65536;

pub fn host_chunk(capset: &[u8]) -> usize {
    if capset.get(0..4) == Some(&2u32.to_le_bytes())
        && capset.get(16..20) == Some(&1u32.to_le_bytes())
        && capset.get(112..116) == Some(b"BPG1") {
        match capset.get(116..120) {
            Some([0, 16, 0, 0]) => return 4096,
            Some([0, 64, 0, 0]) => return 16384,
            _ => (),
        }
    }
    CHUNK_SIZE
}

pub fn allocation_chunk(bytes: usize, advertised: usize, page_size: usize) -> usize {
    let chunk = advertised.max(page_size);
    if bytes / chunk <= 65536 { chunk } else { CHUNK_SIZE }
}

pub fn valid_chunks(pages: &[u64], bytes: usize, page_size: usize, chunk_size: usize) -> bool {
    if page_size == 0 || chunk_size == 0 || chunk_size % page_size != 0 || bytes == 0
        || bytes % chunk_size != 0 || pages.len() != bytes / page_size {
        return false;
    }
    pages.chunks_exact(chunk_size / page_size).all(|chunk| {
        chunk[0].checked_mul(page_size as u64)
            .is_some_and(|addr| addr % chunk_size as u64 == 0)
            && chunk.iter().enumerate().all(|(i, &page)| chunk[0].checked_add(i as u64) == Some(page))
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    fn valid_chunks(pages: &[u64], bytes: usize, page_size: usize) -> bool {
        super::valid_chunks(pages, bytes, page_size, CHUNK_SIZE)
    }

    #[test]
    fn negotiated_chunks() {
        let mut caps = [0u8; 120];
        caps[0] = 2;
        caps[16] = 1;
        caps[112..116].copy_from_slice(b"BPG1");
        caps[116..120].copy_from_slice(&4096u32.to_le_bytes());
        assert_eq!(host_chunk(&caps), 4096);
        assert_eq!(host_chunk(&caps[..119]), CHUNK_SIZE);
        caps[16] = 2;
        assert_eq!(host_chunk(&caps), CHUNK_SIZE);
        assert_eq!(allocation_chunk(65536 * 4096, 4096, 4096), 4096);
        assert_eq!(allocation_chunk(65536 * 4096 + CHUNK_SIZE, 4096, 4096), CHUNK_SIZE);
        assert!(super::valid_chunks(&[1, 7], 8192, 4096, 4096));
    }

    #[test]
    fn separate_aligned_chunks_are_valid() {
        let pages: Vec<u64> = (16..32).chain(128..144).collect();
        assert!(valid_chunks(&pages, 2 * CHUNK_SIZE, 4096));
    }

    #[test]
    fn rejects_hole_within_chunk() {
        let mut pages: Vec<u64> = (16..32).collect();
        pages[8] = 100;
        assert!(!valid_chunks(&pages, CHUNK_SIZE, 4096));
    }

    #[test]
    fn rejects_misalignment_and_partial_allocation() {
        assert!(!valid_chunks(&(17..33).collect::<Vec<_>>(), CHUNK_SIZE, 4096));
        assert!(!valid_chunks(&(16..31).collect::<Vec<_>>(), CHUNK_SIZE, 4096));
        assert!(!valid_chunks(&[], 0, 4096));
    }

    #[test]
    fn validates_other_page_sizes_and_overflow() {
        assert!(valid_chunks(&[4, 5, 6, 7, 16, 17, 18, 19], 2 * CHUNK_SIZE, 16384));
        assert!(valid_chunks(&[1, 5], 2 * CHUNK_SIZE, 65536));
        assert!(!valid_chunks(&[u64::MAX], CHUNK_SIZE, 65536));
        assert!(!valid_chunks(&[], CHUNK_SIZE, 0));
    }
}
