use super::*;
use std::{cell::Cell, io::Read, rc::Rc};

struct Tracked {
    data: Vec<u8>,
    reads: Rc<Cell<usize>>,
}
impl DiskImage for Tracked {
    fn len(&self) -> u64 {
        self.data.len() as u64
    }
    fn sector_size(&self) -> u32 {
        512
    }
    fn read_at(&mut self, offset: u64, out: &mut [u8]) -> Result<usize> {
        self.reads.set(self.reads.get() + 1);
        let count = self.len().saturating_sub(offset).min(out.len() as u64) as usize;
        if count != 0 {
            out[..count].copy_from_slice(&self.data[offset as usize..offset as usize + count]);
        }
        Ok(count)
    }
}
fn fixture(name: &str) -> Tracked {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/layers")
        .join(format!("{name}.raw.gz"));
    let mut data = vec![];
    flate2::read::GzDecoder::new(std::fs::File::open(path).unwrap())
        .read_to_end(&mut data)
        .unwrap();
    if matches!(name, "ufs1" | "ufs2") {
        data.drain(..8192);
    }
    Tracked {
        data,
        reads: Rc::new(Cell::new(0)),
    }
}
fn exercise(name: &str) {
    let mut image = fixture(name);
    let reads = image.reads.clone();
    let mut fs = FileSystem::open(&mut image).unwrap();
    let root = fs.info().root_id;
    let FileSystem::Indexed(index) = &fs else {
        panic!("expected shared indexed reader");
    };
    assert_eq!(index.nodes.len(), 1, "{name} must mount only its root");
    let open_reads = reads.get();
    let children = fs.read_dir(root).unwrap();
    assert!(!children.is_empty(), "{name}");
    let listed_reads = reads.get();
    fs.read_dir(root).unwrap();
    assert_eq!(
        reads.get(),
        listed_reads,
        "{name}: cached listing reread its source"
    );
    if let Some(file) = children.iter().find(|e| e.kind == FileKind::File) {
        assert!(matches!(fs.read_dir(file.id), Err(Error::NotDirectory(_))));
        fs.read_dir(root).unwrap();
    }
    if let Some(folder) = children.iter().find(|e| e.kind == FileKind::Directory) {
        fs.read_dir(folder.id).unwrap();
        let listed = reads.get();
        fs.read_dir(folder.id).unwrap();
        assert_eq!(
            reads.get(),
            listed,
            "{name}: cached subfolder reread its source"
        );
    }
    eprintln!(
        "{name}: mount {open_reads} reads, root listing {} reads",
        listed_reads - open_reads
    );
}
macro_rules! check {
    ($test:ident,$name:literal) => {
        #[test]
        fn $test() {
            exercise($name);
        }
    };
}
check!(iso_mounts_only_root, "iso9660");
check!(hfs_mounts_only_root, "hfsplus");
check!(hfsx_mounts_only_root, "hfsx");
check!(apfs_mounts_only_root, "apfs");
check!(apfs_internal_tree_mounts_only_root, "apfs-internal");
check!(ufs1_mounts_only_root, "ufs1");
check!(ufs2_mounts_only_root, "ufs2");
check!(yaffs_reconstruction_is_deferred, "yaffs2");

#[test]
fn failed_directory_read_never_returns_partial_cached_entries() {
    let mut image = fixture("iso9660");
    let root = u32::from_le_bytes(image.data[32768 + 158..32768 + 162].try_into().unwrap());
    let at = root as usize * 2048 + 68;
    image.data[at + 2..at + 6].copy_from_slice(&root.to_le_bytes());
    image.data[at + 6..at + 10].copy_from_slice(&root.to_be_bytes());
    let mut fs = FileSystem::open(&mut image).unwrap();
    let entries = fs.read_dir(0).unwrap();
    let child = entries
        .iter()
        .find(|e| e.kind == FileKind::Directory)
        .unwrap();
    assert!(fs.read_dir(child.id).is_err());
    assert!(fs.read_dir(child.id).is_err());
    assert_eq!(
        fs.read_dir(0).unwrap().len(),
        entries.len(),
        "healthy cached siblings must remain available"
    );
}

#[test]
fn large_sparse_ufs_files_do_not_build_a_complete_block_map_to_list_or_read_a_window() {
    for (name, v2) in [("ufs1", false), ("ufs2", true)] {
        let mut image = fixture(name);
        let id = {
            let mut fs = FileSystem::open(&mut image).unwrap();
            fs.read_dir(2)
                .unwrap()
                .into_iter()
                .find(|e| e.kind == FileKind::File)
                .unwrap()
                .id
        };
        let sb = if v2 { 65536 } else { 8192 };
        let u32_at =
            |at: usize| u32::from_le_bytes(image.data[at..at + 4].try_into().unwrap()) as usize;
        let frag = u32_at(sb + 52);
        let ipg = u32_at(sb + 184);
        let group = id as usize / ipg;
        let base = group * u32_at(sb + 188)
            + if v2 {
                0
            } else {
                u32_at(sb + 24) * (group & !u32_at(sb + 28))
            };
        let size = if v2 { 256 } else { 128 };
        let inode = (base + u32_at(sb + 16)) * frag + (id as usize % ipg) * size;
        let at = inode + if v2 { 16 } else { 8 };
        image.data[at..at + 8].copy_from_slice(&120_000_000_000u64.to_le_bytes());
        let start = inode + if v2 { 112 } else { 40 };
        let pointers = 15 * if v2 { 8 } else { 4 };
        image.data[start..start + pointers].fill(0);
        let mut fs = FileSystem::open(&mut image).unwrap();
        fs.read_dir(2).unwrap();
        assert_eq!(fs.metadata(id).unwrap().size, 120_000_000_000);
        for offset in [0, 119_999_999_936] {
            let mut bytes = [1; 64];
            assert_eq!(fs.read_file(id, None, offset, &mut bytes).unwrap(), 64);
            assert_eq!(bytes, [0; 64]);
        }
    }
}
