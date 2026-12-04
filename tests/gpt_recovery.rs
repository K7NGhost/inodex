mod layers_support;
use inodex::{
    filesystem::{FileSystem, FsType},
    image::{DiskImage, Image, RawImage},
    partition::PartitionTable,
};
use layers_support::*;

#[test]
fn forensic_gpt_recovers_missing_or_damaged_redundant_copy() {
    for damage in 0..4 {
        let mut data = raw("gpt.raw");
        let tail = data.len() - 512;
        match damage {
            0 => data[512..1024].fill(0),
            1 => data[512 + 40] ^= 1,
            2 => data[tail..].fill(0),
            _ => data.truncate(data.len() - 33 * 512),
        }
        assert!(PartitionTable::read(&mut Memory::new(data.clone())).is_err());
        let table = PartitionTable::read_forensic(&mut Memory::new(data))
            .unwrap()
            .unwrap();
        assert_eq!(table.partitions.len(), 2, "damage {damage}");
        assert!(!table.warnings.is_empty());
    }
}

#[test]
fn forensic_gpt_handles_android_style_inconsistent_protective_mbr() {
    for missing in [false, true] {
        let mut data = raw("gpt.raw");
        if missing {
            data[..512].fill(0);
        } else {
            put32(&mut data, 458, u32::MAX);
        }
        assert!(PartitionTable::read(&mut Memory::new(data.clone())).is_err());
        let table = PartitionTable::read_forensic(&mut Memory::new(data))
            .unwrap()
            .unwrap();
        assert_eq!(table.partitions.len(), 2);
        assert!(table.warnings.iter().any(|w| w.contains("Protective MBR")));
    }
}

#[test]
fn padded_capture_does_not_mistake_recovery_notices_for_table_disagreement() {
    let mut data = raw("gpt.raw");
    data.extend_from_slice(&[0; 512]);
    let table = PartitionTable::read_forensic(&mut Memory::new(data))
        .unwrap()
        .unwrap();
    assert_eq!(table.partitions.len(), 2);
    assert!(!table.warnings.is_empty());
    assert!(!table.warnings.iter().any(|w| w.contains("disagree")));
}

#[test]
fn forensic_gpt_warns_about_checksums_and_bad_identity_metadata() {
    let mut data = raw("gpt.raw");
    data[1040..1056].fill(0);
    put16(&mut data, 1024 + 56, 0xd800);
    fix_gpt(&mut data);
    let table = PartitionTable::read_forensic(&mut Memory::new(data))
        .unwrap()
        .unwrap();
    assert_eq!(table.partitions.len(), 2);
    assert!(table.warnings.iter().any(|w| w.contains("GUID")));
    assert!(table.warnings.iter().any(|w| w.contains("UTF-16")));
    let mut data = raw("gpt.raw");
    let backup = data.len() - 512;
    data[512 + 16] ^= 1;
    data[backup + 16] ^= 1;
    let table = PartitionTable::read_forensic(&mut Memory::new(data))
        .unwrap()
        .unwrap();
    assert_eq!(table.partitions.len(), 2);
    assert!(table.warnings.iter().any(|w| w.contains("CRC32")));
}

#[test]
fn truncated_capture_only_exposes_fully_available_partitions() {
    let mut data = raw("gpt.raw");
    data.truncate(4096 * 512);
    let table = PartitionTable::read_forensic(&mut Memory::new(data))
        .unwrap()
        .unwrap();
    assert_eq!(table.partitions.len(), 1);
    assert_eq!(table.partitions[0].index, 1);
    assert!(
        table
            .warnings
            .iter()
            .any(|w| w.contains("Partition 2") && w.contains("omitted"))
    );
}

#[test]
fn forensic_gpt_keeps_geometry_overlap_and_resource_guards() {
    for malformed in 0..3 {
        let mut data = raw("gpt.raw");
        match malformed {
            0 => put32(&mut data, 512 + 80, u32::MAX),
            1 => {
                let first = u64at(&data, 1024 + 32);
                put64(&mut data, 1024 + 128 + 32, first);
                fix_gpt(&mut data);
            }
            _ => {
                put64(&mut data, 1024 + 40, u64::MAX);
                fix_gpt(&mut data);
            }
        }
        if malformed == 0 {
            let tail = data.len() - 512;
            put32(&mut data, tail + 80, u32::MAX);
        }
        assert!(PartitionTable::read_forensic(&mut Memory::new(data)).is_err());
    }
}

#[test]
fn forensic_short_media_with_large_sector_geometry_is_an_error() {
    let mut data = raw("gpt.raw");
    data.truncate(512);
    let mut image = Memory {
        data,
        sector_size: 4096,
    };
    assert!(PartitionTable::read_forensic(&mut image).is_err());
}

fn four_k() -> Vec<u8> {
    let source = raw("gpt.raw");
    let mut data = vec![0; 8192 * 4096];
    data[..512].copy_from_slice(&source[..512]);
    for lba in [1, 8191] {
        data[lba * 4096..lba * 4096 + 512].copy_from_slice(&source[lba * 512..lba * 512 + 512]);
    }
    for lba in [2, 8159] {
        data[lba * 4096..lba * 4096 + 16384].copy_from_slice(&source[lba * 512..lba * 512 + 16384]);
    }
    data[2048 * 4096..2048 * 4096 + 8].copy_from_slice(b"EVIDENCE");
    data
}

#[test]
fn raw_and_split_raw_infer_4k_gpt_and_keep_partition_offsets_correct() {
    let data = four_k();
    let temp = tempfile::tempdir().unwrap();
    let raw = temp.path().join("chipoff.bin");
    std::fs::write(&raw, &data).unwrap();
    assert_eq!(
        RawImage::with_sector_size(&raw, 512).unwrap().sector_size(),
        512
    );
    assert_eq!(RawImage::open(&raw).unwrap().sector_size(), 4096);
    let mut image = Image::open(&raw).unwrap();
    let table = PartitionTable::read_forensic(&mut image).unwrap().unwrap();
    let mut volume = table.get(1).unwrap().volume(&mut image).unwrap();
    let mut marker = [0; 8];
    volume.read_exact_at(0, &mut marker).unwrap();
    assert_eq!(&marker, b"EVIDENCE");
    std::fs::write(temp.path().join("split.001"), &data[..500000]).unwrap();
    std::fs::write(temp.path().join("split.002"), &data[500000..]).unwrap();
    let mut split = Image::open(temp.path().join("split.001")).unwrap();
    assert_eq!(split.sector_size(), 4096);
    let table = PartitionTable::read_forensic(&mut split).unwrap().unwrap();
    let mut volume = table.get(1).unwrap().volume(&mut split).unwrap();
    volume.read_exact_at(0, &mut marker).unwrap();
    assert_eq!(&marker, b"EVIDENCE");
}

fn qnx_crc(data: &[u8]) -> u32 {
    let mut crc = 0u32;
    for byte in data {
        crc ^= u32::from(*byte) << 24;
        for _ in 0..8 {
            crc = (crc << 1) ^ if crc & 0x80000000 != 0 { 0x04c11db7 } else { 0 };
        }
    }
    crc
}

fn qnx6() -> Vec<u8> {
    let mut data = vec![0; 65536];
    let mut sb = vec![0; 512];
    put32(&mut sb, 0, 0x68191122);
    put64(&mut sb, 8, 1);
    put32(&mut sb, 48, 512);
    put32(&mut sb, 52, 2);
    put32(&mut sb, 60, 32);
    put64(&mut sb, 72, 256);
    let crc = qnx_crc(&sb[8..]);
    put32(&mut sb, 4, crc);
    data[8192..8704].copy_from_slice(&sb);
    data[28672..29184].copy_from_slice(&sb);
    for (inode, size, mode, block) in [(12288, 32, 0x41ed, 1), (12416, 8, 0x81a4, 2)] {
        put64(&mut data, inode, size);
        put16(&mut data, inode + 32, mode);
        put32(&mut data, inode + 36, block);
        data[inode + 101] = 1;
    }
    put32(&mut data, 12800, 2);
    data[12804] = 12;
    data[12805..12817].copy_from_slice(b"EVIDENCE.TXT");
    data[13312..13320].copy_from_slice(b"QNX DATA");
    data
}

#[test]
fn gpt_qnx6_filesystem_lists_and_reads_evidence() {
    let mut data = raw("gpt.raw");
    data[2048 * 512..2176 * 512].copy_from_slice(&qnx6());
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("gpt-qnx6.img");
    std::fs::write(&path, &data).unwrap();
    let mut image = Image::open(&path).unwrap();
    let table = PartitionTable::read_forensic(&mut image).unwrap().unwrap();
    let mut volume = table.get(1).unwrap().volume(&mut image).unwrap();
    let mut fs = FileSystem::open(&mut volume).unwrap();
    assert_eq!(fs.info().filesystem, FsType::Qnx6);
    let id = fs.resolve("/EVIDENCE.TXT").unwrap();
    let mut contents = Vec::new();
    fs.copy_file(id, None, &mut contents).unwrap();
    assert_eq!(contents, b"QNX DATA");
    if let Ok(folder) = std::env::var("INODEX_GPT_FIXTURES_DIR") {
        std::fs::create_dir_all(&folder).unwrap();
        std::fs::write(std::path::Path::new(&folder).join("gpt-qnx6.img"), data).unwrap();
    }
}
