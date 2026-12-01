//! QNX6 Power-Safe: bounded random reads, dual superblocks and indirect block trees.
//! Wire offsets follow Kevin Argueta's MIT QNX6Parser models; no extraction code is reused.
use super::{
    DirEntry, FileKind, FsInfo, FsType, Limits, Metadata, Times,
    indexed::{kind, metadata, utc},
};
use crate::{
    Error, Result,
    image::{DiskImage, read_vec},
    wire::*,
};
use std::collections::{HashMap, HashSet};
const MAGIC: u32 = 0x68191122;
#[derive(Clone)]
struct Stream {
    size: u64,
    pointers: [u32; 16],
    levels: u8,
}
#[derive(Clone)]
struct Inode {
    meta: Metadata,
    data: Stream,
}
#[derive(Clone, Copy)]
struct Endian(bool);
impl Endian {
    fn u16(self, d: &[u8], o: usize) -> Result<u16> {
        if self.0 { u16be(d, o) } else { u16le(d, o) }
    }
    fn u32(self, d: &[u8], o: usize) -> Result<u32> {
        if self.0 { u32be(d, o) } else { u32le(d, o) }
    }
    fn u64(self, d: &[u8], o: usize) -> Result<u64> {
        if self.0 { u64be(d, o) } else { u64le(d, o) }
    }
    fn stream(self, d: &[u8], o: usize) -> Result<Stream> {
        let mut pointers = [0; 16];
        for (i, p) in pointers.iter_mut().enumerate() {
            *p = self.u32(d, o + 8 + i * 4)?;
        }
        Ok(Stream {
            size: self.u64(d, o)?,
            pointers,
            levels: bytes(d, o + 72, 1)?[0],
        })
    }
}
fn bad(reason: impl Into<String>) -> Error {
    corrupt("QNX6", 0, reason)
}
fn crc(data: &[u8]) -> u32 {
    let mut crc = 0u32;
    for b in data {
        crc ^= u32::from(*b) << 24;
        for _ in 0..8 {
            crc = (crc << 1) ^ if crc & 0x80000000 != 0 { 0x04c11db7 } else { 0 };
        }
    }
    crc
}
pub(super) fn detect(image: &mut dyn DiskImage) -> Result<bool> {
    for off in [8192, 0] {
        if image.len() >= off + 512 {
            let b = read_vec(image, off, 4)?;
            if u32le(&b, 0)? == MAGIC || u32be(&b, 0)? == MAGIC {
                return Ok(true);
            }
        }
    }
    Ok(false)
}
pub struct Qnx6<'a> {
    image: &'a mut dyn DiskImage,
    info: FsInfo,
    limits: Limits,
    e: Endian,
    base: u64,
    blocks: u32,
    inodes: u32,
    inode_tree: Stream,
    long_names: Stream,
    cache: HashMap<u32, Vec<u8>>,
    inode_cache: HashMap<u64, Inode>,
}
impl<'a> Qnx6<'a> {
    pub(super) fn open(image: &'a mut dyn DiskImage, limits: Limits) -> Result<Self> {
        let mut found = None;
        for off in [8192u64, 0] {
            if image.len() < off + 512 {
                continue;
            }
            let sb = read_vec(image, off, 512)?;
            if u32le(&sb, 0)? == MAGIC {
                found = Some((off, sb, Endian(false)));
                break;
            }
            if u32be(&sb, 0)? == MAGIC {
                found = Some((off, sb, Endian(true)));
                break;
            }
        }
        let (off, mut sb, e) = found.ok_or_else(|| bad("superblock magic"))?;
        let block = e.u32(&sb, 48)?;
        let blocks = e.u32(&sb, 60)?;
        if !(512..=65536).contains(&block) || !block.is_power_of_two() || blocks == 0 {
            return Err(bad("block geometry"));
        }
        let base = off + 4096;
        let backup = base
            .checked_add(u64::from(blocks) * u64::from(block))
            .ok_or_else(|| bad("volume overflow"))?;
        checked_region(
            base,
            u64::from(blocks) * u64::from(block),
            image.len(),
            "QNX6 data",
        )?;
        let valid = |d: &[u8]| -> Result<bool> {
            Ok(e.u32(d, 0)? == MAGIC
                && e.u32(d, 48)? == block
                && e.u32(d, 60)? == blocks
                && e.u32(d, 4)? == crc(&d[8..512]))
        };
        let primary_valid = valid(&sb)?;
        if backup + 512 <= image.len() {
            let second = read_vec(image, backup, 512)?;
            if valid(&second)? && (!primary_valid || e.u64(&second, 8)? > e.u64(&sb, 8)?) {
                sb = second;
            }
        }
        if !valid(&sb)? {
            return Err(bad("neither superblock has a valid QNX6 CRC"));
        }
        let inode_tree = e.stream(&sb, 72)?;
        let long_names = e.stream(&sb, 232)?;
        let inodes = e.u32(&sb, 52)?;
        if inodes == 0
            || u64::from(inodes) * 128 > inode_tree.size
            || inode_tree.levels > 5
            || long_names.levels > 5
        {
            return Err(bad("inode table geometry"));
        }
        if limits.max_metadata_bytes < (block as usize) * 2 + 128 {
            return Err(Error::ResourceLimit("QNX6 metadata cache"));
        }
        checked_region(0, backup + 4096, image.len(), "QNX6 volume")?;
        let info = FsInfo {
            filesystem: FsType::Qnx6,
            label: String::new(),
            block_size: block,
            total_bytes: backup + 4096,
            root_id: 1,
            needs_journal_recovery: false,
        };
        let mut fs = Self {
            image,
            info,
            limits,
            e,
            base,
            blocks,
            inodes,
            inode_tree,
            long_names,
            cache: HashMap::new(),
            inode_cache: HashMap::new(),
        };
        if fs.metadata(1)?.kind != FileKind::Directory {
            return Err(bad("root inode is not a directory"));
        }
        Ok(fs)
    }
    pub fn info(&self) -> &FsInfo {
        &self.info
    }
    fn block(&mut self, stream: &Stream, index: u64) -> Result<Option<u64>> {
        if stream.levels > 5 {
            return Err(bad("indirection depth"));
        }
        let fan = u64::from(self.info.block_size / 4);
        let span = fan
            .checked_pow(u32::from(stream.levels))
            .ok_or_else(|| bad("pointer span overflow"))?;
        let top = index / span;
        if top >= 16 {
            return Err(bad("stream exceeds pointer tree capacity"));
        }
        let mut p = stream.pointers[top as usize];
        let mut remaining = index % span;
        let mut seen = HashSet::new();
        for level in (0..stream.levels).rev() {
            if p == u32::MAX {
                return Ok(None);
            }
            if p >= self.blocks || !seen.insert(p) {
                return Err(bad("invalid or cyclic indirect block"));
            }
            if !self.cache.contains_key(&p) {
                let capacity =
                    (self.limits.max_metadata_bytes / 2 / (self.info.block_size as usize))
                        .clamp(1, 64);
                if self.cache.len() >= capacity {
                    self.cache.clear();
                }
                let data = read_vec(
                    self.image,
                    self.base + u64::from(p) * u64::from(self.info.block_size),
                    self.info.block_size as usize,
                )?;
                self.cache.insert(p, data);
            }
            let div = fan.pow(u32::from(level));
            let slot = remaining / div;
            remaining %= div;
            p = self.e.u32(&self.cache[&p], slot as usize * 4)?;
        }
        if p == u32::MAX {
            return Ok(None);
        }
        if p >= self.blocks {
            return Err(bad("data block outside filesystem"));
        }
        Ok(Some(
            self.base + u64::from(p) * u64::from(self.info.block_size),
        ))
    }
    fn read_stream(&mut self, stream: &Stream, offset: u64, buffer: &mut [u8]) -> Result<usize> {
        if offset >= stream.size {
            return Ok(0);
        }
        let count = (stream.size - offset).min(buffer.len() as u64) as usize;
        let block = u64::from(self.info.block_size);
        let mut done = 0;
        while done < count {
            let pos = offset + done as u64;
            let inside = pos % block;
            let n = (block - inside).min((count - done) as u64) as usize;
            if let Some(physical) = self.block(stream, pos / block)? {
                self.image
                    .read_exact_at(physical + inside, &mut buffer[done..done + n])?;
            } else {
                buffer[done..done + n].fill(0);
            }
            done += n;
        }
        Ok(done)
    }
    fn inode(&mut self, id: u64) -> Result<Inode> {
        if let Some(i) = self.inode_cache.get(&id) {
            return Ok(i.clone());
        }
        if id == 0 || id > u64::from(self.inodes) {
            return Err(bad("inode outside table"));
        }
        let mut raw = [0; 128];
        let tree = self.inode_tree.clone();
        if self.read_stream(&tree, (id - 1) * 128, &mut raw)? != 128 {
            return Err(bad("truncated inode"));
        }
        let e = self.e;
        let size = e.u64(&raw, 0)?;
        let mode = e.u16(&raw, 32)?;
        let status = raw[101];
        let mut meta = metadata(id, mode, size);
        meta.allocated = matches!(status, 1 | 3);
        meta.uid = Some(e.u32(&raw, 8)?);
        meta.gid = Some(e.u32(&raw, 12)?);
        meta.times = Times {
            created: Some(utc(i64::from(e.u32(&raw, 16)?), 0)?),
            modified: Some(utc(i64::from(e.u32(&raw, 20)?), 0)?),
            accessed: Some(utc(i64::from(e.u32(&raw, 24)?), 0)?),
            changed: Some(utc(i64::from(e.u32(&raw, 28)?), 0)?),
        };
        let mut data = e.stream(&raw, 28)?;
        data.size = size; // inode pointers start at 36, levels at 100 (root descriptors start with size).
        if data.levels > 5 {
            return Err(bad("inode pointer depth"));
        }
        let inode = Inode { meta, data };
        let cap = (self.limits.max_metadata_bytes / 2 / 512).clamp(1, 256);
        if self.inode_cache.len() >= cap {
            self.inode_cache.clear();
        }
        self.inode_cache.insert(id, inode.clone());
        Ok(inode)
    }
    pub fn metadata(&mut self, id: u64) -> Result<Metadata> {
        Ok(self.inode(id)?.meta)
    }
    pub fn read_file(
        &mut self,
        id: u64,
        stream: Option<&str>,
        offset: u64,
        buffer: &mut [u8],
    ) -> Result<usize> {
        if stream.is_some_and(|s| !s.is_empty()) {
            return Err(Error::Unsupported("QNX6 named streams".into()));
        }
        let inode = self.inode(id)?;
        self.read_stream(&inode.data, offset, buffer)
    }
    pub fn read_dir(&mut self, id: u64) -> Result<Vec<DirEntry>> {
        let inode = self.inode(id)?;
        if inode.meta.kind != FileKind::Directory {
            return Err(Error::NotDirectory(id.to_string()));
        }
        if inode.data.size > self.limits.max_directory_bytes {
            return Err(Error::ResourceLimit("QNX6 directory bytes"));
        }
        if !inode.data.size.is_multiple_of(32) {
            return Err(bad("directory record alignment"));
        }
        let mut entries = Vec::new();
        let mut seen = HashSet::new();
        let mut offset = 0;
        let mut buf = vec![0; self.info.block_size as usize];
        while offset < inode.data.size {
            let n = self.read_stream(&inode.data, offset, &mut buf)?;
            for d in buf[..n].as_chunks::<32>().0 {
                let child = self.e.u32(d, 0)?;
                if child == 0 {
                    continue;
                }
                let len = d[4] as usize;
                let raw = if len == 255 {
                    let index = self.e.u32(d, 8)?;
                    let names = self.long_names.clone();
                    let mut name = [0; 512];
                    if self.read_stream(
                        &names,
                        u64::from(index) * u64::from(self.info.block_size),
                        &mut name,
                    )? != 512
                    {
                        return Err(bad("long filename outside table"));
                    }
                    let n = self.e.u16(&name, 0)? as usize;
                    if n == 0 || n > 510 {
                        return Err(bad("long filename length"));
                    }
                    name[2..2 + n].to_vec()
                } else {
                    if len == 0 || len > 27 {
                        return Err(bad("short filename length"));
                    }
                    d[5..5 + len].to_vec()
                };
                if raw == b"." || raw == b".." {
                    continue;
                }
                if raw.contains(&0) || raw.contains(&b'/') {
                    return Err(bad("invalid filename"));
                }
                let name = String::from_utf8_lossy(&raw).into_owned();
                if !seen.insert(name.clone()) {
                    return Err(bad("duplicate directory name"));
                }
                let m = self.metadata(u64::from(child))?;
                if !m.allocated {
                    continue;
                }
                if entries.len() >= self.limits.max_directory_entries {
                    return Err(Error::ResourceLimit("QNX6 directory entries"));
                }
                entries.push(DirEntry {
                    id: u64::from(child),
                    name,
                    kind: kind(m.mode.unwrap_or(0)),
                    size: m.size,
                    allocated: true,
                    aliases: vec![],
                    raw_name: Some(raw),
                });
            }
            offset += n as u64;
        }
        Ok(entries)
    }
}

#[cfg(test)]
#[path = "qnx6_tests.rs"]
mod tests;
