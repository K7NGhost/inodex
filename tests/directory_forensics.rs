mod layers_support;
use inodex::{
    Error, Result,
    filesystem::{DirEntry, DirectoryEntrySource, FileKind, FileSystem, Limits},
    image::{DiskImage, Image},
    partition::PartitionTable,
};
use layers_support::*;
use std::{
    io,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
};

fn identities(entries: &[DirEntry]) -> Vec<(String, u64)> {
    let mut result: Vec<_> = entries
        .iter()
        .map(|entry| (entry.name.clone(), entry.id))
        .collect();
    result.sort();
    result
}

fn record_at(data: &[u8], id: u64) -> usize {
    let mut image = Memory::new(data.to_vec());
    let mut fs = FileSystem::open(&mut image).unwrap();
    let mut record = vec![0; 1024];
    assert_eq!(
        fs.read_file(0, None, id * 1024, &mut record).unwrap(),
        record.len()
    );
    data.windows(record.len())
        .position(|bytes| bytes == record)
        .unwrap()
}

fn attribute(data: &[u8], record: usize, kind: u32) -> usize {
    let mut at = record + u16at(data, record + 20) as usize;
    while u32at(data, at) != kind {
        assert_ne!(u32at(data, at), u32::MAX, "fixture attribute must exist");
        at += u32at(data, at + 4) as usize;
        assert!(at < record + 1024 - 24);
    }
    at
}

fn damage_index(data: &mut [u8], id: u64) {
    let record = record_at(data, id);
    let attr = attribute(data, record, 0x90);
    let field = attr + u16at(data, attr + 20) as usize + 8;
    assert!((field - record) % 512 < 507);
    put32(data, field, 0); // invalid INDEX_ROOT index-record size, not invalid MFT metadata
}

#[test]
fn healthy_listings_keep_native_provenance_and_strict_behavior() {
    for name in ["ntfs.raw", "fat12.raw"] {
        let mut image = Memory::new(raw(name));
        let mut fs = FileSystem::open(&mut image).unwrap();
        let root = fs.info().root_id;
        let expected = fs.read_dir(root).unwrap();
        let mut checkpoints = Vec::new();
        let report = fs
            .read_dir_forensic_with_progress(root, &mut |at, total| {
                checkpoints.push((at, total));
                Ok(())
            })
            .unwrap();
        assert_eq!(identities(&report.entries), identities(&expected));
        assert_eq!(report.source, DirectoryEntrySource::FilesystemDirectory);
        assert!(report.warnings.is_empty());
        assert_eq!(checkpoints, [(0, 0)]);
        if let Some(file) = expected.iter().find(|entry| entry.kind == FileKind::File) {
            assert!(fs.read_dir_forensic(file.id).is_err());
        }
    }
}

#[test]
fn damaged_indexes_recover_allocated_names_once_without_repairing_the_image() {
    let mut data = raw("ntfs.raw");
    let mut original = Memory::new(data.clone());
    let mut fs = FileSystem::open(&mut original).unwrap();
    let root = fs.info().root_id;
    let child = fs.resolve("/A_DIRECTORY").unwrap();
    let root_names = identities(&fs.read_dir(root).unwrap());
    let child_names = identities(&fs.read_dir(child).unwrap());
    damage_index(&mut data, root);
    damage_index(&mut data, child);
    let unchanged = data.clone();
    let mut image = Memory::new(data);
    let mut fs = FileSystem::open(&mut image).unwrap();
    assert!(matches!(fs.read_dir(root), Err(Error::Corrupt { .. })));
    let mut checkpoints = Vec::new();
    let report = fs
        .read_dir_forensic_with_progress(root, &mut |at, total| {
            checkpoints.push((at, total));
            Ok(())
        })
        .unwrap();
    assert_eq!(identities(&report.entries), root_names);
    assert_eq!(report.source, DirectoryEntrySource::NtfsMftFilenames);
    assert!(
        report
            .warnings
            .iter()
            .any(|message| message.contains("index membership could not be verified"))
    );
    assert!(
        checkpoints
            .iter()
            .any(|&(at, total)| total > 0 && at == total)
    );
    let mut second = Vec::new();
    let report = fs
        .read_dir_forensic_with_progress(child, &mut |at, total| {
            second.push((at, total));
            Ok(())
        })
        .unwrap();
    assert_eq!(identities(&report.entries), child_names);
    assert_eq!(second, [(0, 0)], "reuse the completed per-reader MFT index");
    assert_eq!(
        identities(&fs.read_dir_forensic(root).unwrap().entries),
        root_names,
        "cached listings are repeatable"
    );
    assert!(
        fs.read_dir(root).is_err(),
        "strict reads must still reject the damaged index"
    );
    drop(fs);
    assert_eq!(image.data, unchanged);
}

#[test]
fn invalid_child_records_are_warned_and_do_not_hide_healthy_siblings() {
    let mut data = raw("ntfs.raw");
    let mut original = Memory::new(data.clone());
    let mut fs = FileSystem::open(&mut original).unwrap();
    let root = fs.info().root_id;
    let expected = fs.read_dir(root).unwrap();
    let damaged = expected
        .iter()
        .find(|entry| entry.kind == FileKind::File && !entry.name.starts_with('$'))
        .unwrap()
        .id;
    let at = record_at(&data, damaged);
    data[at..at + 4].copy_from_slice(b"BAAD");
    let mut image = Memory::new(data);
    let mut fs = FileSystem::open(&mut image).unwrap();
    assert!(fs.read_dir(root).is_err());
    let report = fs.read_dir_forensic(root).unwrap();
    assert_eq!(
        identities(&report.entries),
        identities(
            &expected
                .into_iter()
                .filter(|entry| entry.id != damaged)
                .collect::<Vec<_>>()
        )
    );
    assert!(
        report
            .warnings
            .iter()
            .any(|message| message.contains("omitted 1 allocated records"))
    );
    assert!(
        fs.metadata(damaged).is_err(),
        "recovery must not weaken record validation"
    );
}

#[test]
fn deleted_and_stale_parent_references_are_not_recovered_as_allocated_names() {
    let mut data = raw("ntfs.raw");
    let mut original = Memory::new(data.clone());
    let mut fs = FileSystem::open(&mut original).unwrap();
    let root = fs.info().root_id;
    let child = fs.resolve("/A_DIRECTORY").unwrap();
    let stale = fs
        .read_dir(root)
        .unwrap()
        .into_iter()
        .find(|entry| entry.kind == FileKind::File && !entry.name.starts_with('$'))
        .unwrap()
        .id;
    let deleted = fs.resolve("/A_DIRECTORY/ANOTHER_FILE").unwrap();
    let sequence = fs.metadata(root).unwrap().sequence.unwrap();
    let start = record_at(&data, stale);
    let mut at = start + u16at(&data, start + 20) as usize;
    while u32at(&data, at) != u32::MAX {
        if u32at(&data, at) == 0x30 {
            let value = at + u16at(&data, at + 20) as usize;
            if u64at(&data, value) & 0x0000_ffff_ffff_ffff == root {
                put16(&mut data, value + 6, sequence.wrapping_add(1));
            }
        }
        at += u32at(&data, at + 4) as usize;
    }
    let deleted_at = record_at(&data, deleted);
    let flags = u16at(&data, deleted_at + 22);
    put16(&mut data, deleted_at + 22, flags & !1);
    damage_index(&mut data, root);
    damage_index(&mut data, child);
    let mut image = Memory::new(data);
    let mut fs = FileSystem::open(&mut image).unwrap();
    let root = fs.read_dir_forensic(root).unwrap();
    assert!(!root.entries.iter().any(|entry| entry.id == stale));
    assert!(root.entries.iter().any(|entry| entry.id == child));
    assert!(
        !fs.read_dir_forensic(child)
            .unwrap()
            .entries
            .iter()
            .any(|entry| entry.id == deleted)
    );
}

#[test]
fn unreadable_parent_records_are_not_accepted_as_empty_directories() {
    let mut data = raw("ntfs.raw");
    let mut original = Memory::new(data.clone());
    let mut fs = FileSystem::open(&mut original).unwrap();
    let child = fs.resolve("/A_DIRECTORY").unwrap();
    let at = record_at(&data, child);
    data[at..at + 4].copy_from_slice(b"BAAD");
    let mut image = Memory::new(data);
    let mut fs = FileSystem::open(&mut image).unwrap();
    assert!(matches!(
        fs.read_dir_forensic(child),
        Err(Error::Corrupt { .. })
    ));
}

#[test]
fn cancelled_scans_are_not_cached_and_entry_limits_are_enforced() {
    let mut data = raw("ntfs.raw");
    damage_index(&mut data, 5);
    let mut image = Memory::new(data.clone());
    let mut fs = FileSystem::open(&mut image).unwrap();
    let result = fs.read_dir_forensic_with_progress(5, &mut |_, total| {
        if total > 0 {
            Err(Error::Io(io::ErrorKind::Interrupted.into()))
        } else {
            Ok(())
        }
    });
    assert!(matches!(result, Err(Error::Io(error)) if error.kind() == io::ErrorKind::Interrupted));
    let mut completed = false;
    let report = fs
        .read_dir_forensic_with_progress(5, &mut |at, total| {
            completed |= total > 0 && at == total;
            Ok(())
        })
        .unwrap();
    assert!(completed && !report.entries.is_empty());
    let mut image = Memory::new(data);
    let mut fs = FileSystem::with_limits(
        &mut image,
        Limits {
            max_directory_entries: 1,
            ..Limits::default()
        },
    )
    .unwrap();
    assert!(matches!(
        fs.read_dir_forensic(5),
        Err(Error::ResourceLimit(_))
    ));
}

#[test]
fn malformed_mft_filenames_are_omitted_rather_than_presented_as_recovered_paths() {
    for malformed in [0, 1, 2] {
        let mut data = raw("ntfs.raw");
        let mut original = Memory::new(data.clone());
        let mut fs = FileSystem::open(&mut original).unwrap();
        let root = fs.info().root_id;
        let id = fs
            .read_dir(root)
            .unwrap()
            .into_iter()
            .find(|entry| entry.kind == FileKind::File && !entry.name.starts_with('$'))
            .unwrap()
            .id;
        let record = record_at(&data, id);
        let attr = attribute(&data, record, 0x30);
        let value = attr + u16at(&data, attr + 20) as usize;
        match malformed {
            0 => data[value + 65] = 4, // unknown filename namespace
            1 => put16(&mut data, value + 66, 0),
            _ => put16(&mut data, value + 66, u16::from(b'/')),
        }
        damage_index(&mut data, root);
        let mut image = Memory::new(data);
        let mut fs = FileSystem::open(&mut image).unwrap();
        let report = fs.read_dir_forensic(root).unwrap();
        assert!(!report.entries.iter().any(|entry| entry.id == id));
        assert!(
            report
                .warnings
                .iter()
                .any(|warning| warning.contains("omitted 1 allocated records"))
        );
    }
}

struct Faulting {
    image: Memory,
    fail: Arc<AtomicBool>,
    checksum: bool,
}
impl DiskImage for Faulting {
    fn len(&self) -> u64 {
        self.image.len()
    }
    fn sector_size(&self) -> u32 {
        self.image.sector_size()
    }
    fn read_at(&mut self, offset: u64, bytes: &mut [u8]) -> Result<usize> {
        if self.fail.load(Ordering::Relaxed) && bytes.len() >= 512 {
            return Err(if self.checksum {
                Error::Checksum {
                    context: "test media",
                    offset,
                    stored: 0,
                    calculated: 1,
                }
            } else {
                Error::Io(io::ErrorKind::NotConnected.into())
            });
        }
        self.image.read_at(offset, bytes)
    }
}

#[test]
fn media_io_and_checksum_failures_are_not_hidden_as_directory_recovery() {
    for checksum in [false, true] {
        for during_recovery in [false, true] {
            let fail = Arc::new(AtomicBool::new(false));
            let mut data = raw("ntfs.raw");
            if during_recovery {
                damage_index(&mut data, 5);
            }
            let mut image = Faulting {
                image: Memory::new(data),
                fail: fail.clone(),
                checksum,
            };
            let mut fs = FileSystem::open(&mut image).unwrap();
            fail.store(!during_recovery, Ordering::Relaxed);
            let error = fs
                .read_dir_forensic_with_progress(5, &mut |_, total| {
                    if during_recovery && total > 0 {
                        fail.store(true, Ordering::Relaxed);
                    }
                    Ok(())
                })
                .unwrap_err();
            assert!(if checksum {
                matches!(error, Error::Checksum { .. })
            } else {
                matches!(error, Error::Io(_))
            });
            fail.store(false, Ordering::Relaxed);
            if during_recovery {
                let mut scanned = false;
                assert!(
                    !fs.read_dir_forensic_with_progress(5, &mut |_, total| {
                        scanned |= total > 0;
                        Ok(())
                    })
                    .unwrap()
                    .entries
                    .is_empty()
                );
                assert!(scanned, "failed scans must not leave an incomplete cache");
            }
        }
    }
}

#[test]
#[ignore = "requires INODEX_DELL_E01 laptop evidence"]
fn dell_directory_recovers_the_tsk_allocated_entries_and_file_content() {
    use sha2::{Digest, Sha256};
    let path = std::env::var("INODEX_DELL_E01").unwrap();
    let before = std::fs::metadata(&path).unwrap();
    let mut image = Image::open(&path).unwrap();
    let table = PartitionTable::read_forensic(&mut image).unwrap().unwrap();
    let mut volume = table.get(3).unwrap().volume(&mut image).unwrap();
    let mut fs = FileSystem::with_limits(
        &mut volume,
        Limits {
            max_metadata_bytes: 256 * 1024 * 1024,
            max_directory_entries: 2_000_000,
            ..Limits::default()
        },
    )
    .unwrap();
    let directory = fs
        .resolve("/Windows/Temp/F95851A1-07A5-43E3-9A2C-F3654A906848")
        .unwrap();
    assert!(fs.read_dir(directory).is_err());
    let report = fs.read_dir_forensic(directory).unwrap();
    assert_eq!(report.source, DirectoryEntrySource::NtfsMftFilenames);
    let expected = [
        "9B703CD0-8C93-46FD-8012-2B3E9C99C998",
        "Catalogs",
        "DefenderCSP.dll",
        "MpAsDesc.dll",
        "MpAzSubmit.dll",
        "MpClient.dll",
        "MpUpdate.dll",
        "NisSrv.exe",
        "Powershell",
        "com.microsoft.defender.be.chrome.json",
        "com.microsoft.defender.be.firefox.json",
    ];
    assert_eq!(
        report
            .entries
            .iter()
            .map(|entry| entry.name.as_str())
            .collect::<Vec<_>>(),
        expected
    );
    let sample = report
        .entries
        .iter()
        .find(|entry| entry.name == "DefenderCSP.dll")
        .unwrap();
    let mut prefix = vec![0; 4096];
    assert_eq!(fs.read_file(sample.id, None, 0, &mut prefix).unwrap(), 4096);
    assert_eq!(
        format!("{:x}", Sha256::digest(prefix)),
        "ea1bc37bbc5ca612140545288f4543d4e5b9af74bb83287230a2770bafbf3997"
    );
    assert_eq!(
        std::fs::metadata(&path).unwrap().modified().unwrap(),
        before.modified().unwrap()
    );
}
