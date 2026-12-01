use super::*;
struct Memory(Vec<u8>);
impl DiskImage for Memory {
    fn sector_size(&self) -> u32 {
        512
    }
    fn len(&self) -> u64 {
        self.0.len() as u64
    }
    fn read_at(&mut self, offset: u64, buffer: &mut [u8]) -> Result<usize> {
        let start = (offset as usize).min(self.0.len());
        let n = buffer.len().min(self.0.len() - start);
        buffer[..n].copy_from_slice(&self.0[start..start + n]);
        Ok(n)
    }
}
fn put16(d: &mut [u8], o: usize, v: u16, be: bool) {
    d[o..o + 2].copy_from_slice(&if be { v.to_be_bytes() } else { v.to_le_bytes() });
}
fn put32(d: &mut [u8], o: usize, v: u32, be: bool) {
    d[o..o + 4].copy_from_slice(&if be { v.to_be_bytes() } else { v.to_le_bytes() });
}
fn put64(d: &mut [u8], o: usize, v: u64, be: bool) {
    d[o..o + 8].copy_from_slice(&if be { v.to_be_bytes() } else { v.to_le_bytes() });
}
fn descriptor(d: &mut [u8], o: usize, size: u64, p: u32, be: bool) {
    put64(d, o, size, be);
    for n in 0..16 {
        put32(d, o + 8 + n * 4, u32::MAX, be);
    }
    put32(d, o + 8, p, be);
}
fn fixture(be: bool) -> Memory {
    let base = 12288;
    let backup = base + 16 * 512;
    let mut d = vec![0; backup + 4096];
    put32(&mut d, 8192, MAGIC, be);
    put64(&mut d, 8200, 1, be);
    put32(&mut d, 8192 + 48, 512, be);
    put32(&mut d, 8192 + 52, 4, be);
    put32(&mut d, 8192 + 60, 16, be);
    descriptor(&mut d, 8192 + 72, 512, 0, be);
    descriptor(&mut d, 8192 + 232, 512, 9, be);
    for (id, size, mode, p, level, status) in [
        (1, 128, 0x41ed, 1, 0, 1),
        (2, 7, 0x81a4, 2, 0, 3),
        (3, 900, 0x81a4, 5, 2, 3),
    ] {
        let off = base + (id - 1) * 128;
        descriptor(&mut d, off + 28, size, p, be);
        put64(&mut d, off, size, be);
        put16(&mut d, off + 32, mode, be);
        d[off + 100] = level;
        d[off + 101] = status;
    }
    for (n, id, name) in [(0, 1, "."), (1, 1, ".."), (2, 2, "hello")] {
        let o = base + 512 + n * 32;
        put32(&mut d, o, id, be);
        d[o + 4] = name.len() as u8;
        d[o + 5..o + 5 + name.len()].copy_from_slice(name.as_bytes());
    }
    let o = base + 512 + 96;
    put32(&mut d, o, 3, be);
    d[o + 4] = 255;
    put32(&mut d, o + 8, 0, be);
    let name = b"a-very-long-original-evidence-filename.bin";
    put16(&mut d, base + 9 * 512, name.len() as u16, be);
    d[base + 9 * 512 + 2..base + 9 * 512 + 2 + name.len()].copy_from_slice(name);
    d[base + 2 * 512..base + 2 * 512 + 7].copy_from_slice(b"older!\n");
    for p in [5, 6] {
        for n in 0..128 {
            put32(&mut d, base + p * 512 + n * 4, u32::MAX, be);
        }
    }
    put32(&mut d, base + 5 * 512, 6, be);
    put32(&mut d, base + 6 * 512, 7, be);
    put32(&mut d, base + 6 * 512 + 4, 8, be);
    d[base + 7 * 512..base + 8 * 512].fill(b'A');
    d[base + 8 * 512..base + 9 * 512].fill(b'B');
    let table = d[base..base + 512].to_vec();
    d[base + 10 * 512..base + 11 * 512].copy_from_slice(&table);
    put32(&mut d, base + 10 * 512 + 128 + 36, 11, be);
    d[base + 11 * 512..base + 11 * 512 + 7].copy_from_slice(b"active\n");
    let checksum = crc(&d[8200..8704]);
    put32(&mut d, 8196, checksum, be);
    let mut sb = d[8192..8704].to_vec();
    put64(&mut sb, 8, 2, be);
    put32(&mut sb, 80, 10, be);
    let checksum = crc(&sb[8..]);
    put32(&mut sb, 4, checksum, be);
    d[backup..backup + 512].copy_from_slice(&sb);
    Memory(d)
}
#[test]
fn qnx6_endian_snapshots_long_names_and_double_indirect_reads() {
    for be in [false, true] {
        let mut image = fixture(be);
        let mut fs = super::super::FileSystem::open(&mut image).unwrap();
        assert_eq!(fs.info().filesystem, FsType::Qnx6);
        let id = fs.resolve("/hello").unwrap();
        let mut bytes = [0; 7];
        assert_eq!(fs.read_file(id, None, 0, &mut bytes).unwrap(), 7);
        assert_eq!(&bytes, b"active\n");
        let id = fs
            .resolve("/a-very-long-original-evidence-filename.bin")
            .unwrap();
        let mut bytes = [0; 100];
        assert_eq!(fs.read_file(id, None, 500, &mut bytes).unwrap(), 100);
        assert_eq!(&bytes[..12], &[b'A'; 12]);
        assert_eq!(&bytes[12..], &[b'B'; 88]);
        assert_eq!(fs.read_file(id, None, 900, &mut bytes).unwrap(), 0);
    }
}
#[test]
fn qnx6_crc_fallback_sparse_and_invalid_pointers() {
    let mut image = fixture(false);
    image.0[8196] ^= 1;
    assert!(Qnx6::open(&mut image, Limits::default()).is_ok());
    image.0[12288 + 16 * 512 + 4] ^= 1;
    assert!(Qnx6::open(&mut image, Limits::default()).is_err());
    let mut image = fixture(false);
    put32(&mut image.0, 12288 + 10 * 512 + 128 + 36, u32::MAX, false);
    let mut fs = Qnx6::open(&mut image, Limits::default()).unwrap();
    let mut buf = [1; 7];
    fs.read_file(2, None, 0, &mut buf).unwrap();
    assert_eq!(buf, [0; 7]);
    drop(fs);
    put32(&mut image.0, 12288 + 10 * 512 + 128 + 36, 99, false);
    let mut fs = Qnx6::open(&mut image, Limits::default()).unwrap();
    assert!(fs.read_file(2, None, 0, &mut buf).is_err());
}
#[test]
fn qnx6_directory_limits_are_enforced() {
    let mut image = fixture(false);
    let limits = Limits {
        max_directory_entries: 1,
        ..Limits::default()
    };
    let mut fs = Qnx6::open(&mut image, limits).unwrap();
    assert!(matches!(fs.read_dir(1), Err(Error::ResourceLimit(_))));
}

#[test]
fn qnx6_long_name_reference_is_a_filesystem_block_not_a_512_byte_record() {
    let old = fixture(false).0;
    let base = 12288;
    let backup = base + 16 * 1024;
    let mut data = vec![0; backup + 4096];
    data[..base].copy_from_slice(&old[..base]);
    for block in 0..16 {
        data[base + block * 1024..base + block * 1024 + 512]
            .copy_from_slice(&old[base + block * 512..base + (block + 1) * 512]);
    }
    data[backup..backup + 512].copy_from_slice(&old[base + 16 * 512..base + 17 * 512]);
    data[base + 12 * 1024..base + 12 * 1024 + 512]
        .copy_from_slice(&old[base + 9 * 512..base + 10 * 512]);
    data[base + 9 * 1024..base + 10 * 1024].fill(0);
    put32(&mut data, base + 1024 + 96 + 8, 1, false);
    for sb in [8192, backup] {
        put32(&mut data, sb + 48, 1024, false);
        descriptor(&mut data, sb + 232, 2048, 9, false);
        put32(&mut data, sb + 244, 12, false);
        let checksum = crc(&data[sb + 8..sb + 512]);
        put32(&mut data, sb + 4, checksum, false);
    }
    let mut image = Memory(data);
    let mut fs = super::super::FileSystem::open(&mut image).unwrap();
    assert_eq!(
        fs.resolve("/a-very-long-original-evidence-filename.bin")
            .unwrap(),
        3
    );
}
