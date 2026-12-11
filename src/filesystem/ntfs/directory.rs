//! Optional recovery of allocated directory names; strict index validation is unchanged.
use super::*;
use crate::filesystem::{DirectoryEntrySource, DirectoryRead};

pub(super) struct DirectoryIndex {
    children: HashMap<u64, Vec<(u16, DirEntry)>>,
    unreadable_records: u64,
}

impl Ntfs<'_> {
    /// Forensic counterpart of `read_dir`; recovered names always carry provenance.
    pub fn read_dir_forensic(&mut self, id: u64) -> Result<DirectoryRead> {
        self.read_dir_forensic_with_progress(id, &mut |_, _| Ok(()))
    }

    /// Checkpoints may return an error to cancel an MFT scan. I/O, container
    /// integrity errors, and resource limits are propagated rather than hidden.
    pub fn read_dir_forensic_with_progress(
        &mut self,
        id: u64,
        progress: &mut dyn FnMut(u64, u64) -> Result<()>,
    ) -> Result<DirectoryRead> {
        progress(0, 0)?;
        let failure = match self.read_dir(id) {
            Ok(entries) => return Ok(DirectoryRead::native(entries)),
            Err(error @ Error::Corrupt { .. }) => error,
            Err(error) => return Err(error),
        };
        // Recovery still requires a valid allocated base-directory record.
        // Never guess parent identities from an unreadable or reused MFT record.
        let parent = self.record(id)?;
        if parent.flags & 3 != 3 || parent.base != 0 {
            return Err(failure);
        }
        if self.directory_recovery.is_none() {
            let index = self.scan_directory_names(progress)?;
            self.directory_recovery = Some(index);
        }
        let index = self.directory_recovery.as_ref().unwrap();
        let mut entries: Vec<_> = index
            .children
            .get(&id)
            .into_iter()
            .flatten()
            .filter(|(sequence, _)| *sequence == parent.sequence)
            .map(|(_, entry)| entry.clone())
            .collect();
        entries.sort_by(|a, b| a.name.cmp(&b.name).then(a.id.cmp(&b.id)));
        // A record may contain equivalent POSIX and Win32 names. Do not invent
        // duplicate directory members for the same file and spelling.
        entries.dedup_by(|a, b| a.id == b.id && a.name == b.name);
        let mut warnings = vec![format!(
            "Directory record {id}: {failure}. Recovered {} allocated entries from NTFS MFT filename records; directory index membership could not be verified.",
            entries.len()
        )];
        if index.unreadable_records != 0 {
            warnings.push(format!("NTFS directory recovery omitted {} allocated records with unreadable or invalid metadata.", index.unreadable_records));
        }
        Ok(DirectoryRead {
            entries,
            source: DirectoryEntrySource::NtfsMftFilenames,
            warnings,
        })
    }

    fn scan_directory_names(
        &mut self,
        progress: &mut dyn FnMut(u64, u64) -> Result<()>,
    ) -> Result<DirectoryIndex> {
        let records = self.mft.size / self.record_size as u64;
        let mut index = DirectoryIndex {
            children: HashMap::new(),
            unreadable_records: 0,
        };
        let mut budget = 0usize;
        let mut header = [0u8; 48];
        for id in 0..records {
            if id % 256 == 0 {
                progress(id, records)?;
            }
            let offset = id * self.record_size as u64;
            if read_stream(
                self.image,
                self.cluster_size,
                &self.mft,
                offset,
                &mut header,
            )? != header.len()
            {
                return Err(corrupt(
                    "NTFS directory recovery",
                    offset,
                    "short MFT header read",
                ));
            }
            if u16le(&header, 22)? & 1 == 0 {
                continue;
            }
            if &header[..4] != b"FILE" {
                index.unreadable_records += 1;
                continue;
            }
            if u64le(&header, 32)? != 0 {
                continue;
            } // attribute extension, not a base file
            let details = match self.details(id) {
                Ok(details) => details,
                Err(Error::Corrupt { .. } | Error::NotFound(_) | Error::Unsupported(_)) => {
                    index.unreadable_records += 1;
                    continue;
                }
                Err(error) => return Err(error),
            };
            if !details.metadata.allocated {
                continue;
            }
            if details.names.iter().any(|name| {
                name.namespace > 3 || name.name.is_empty() || name.name.contains(['\0', '/'])
            }) {
                index.unreadable_records += 1;
                continue;
            }
            for name in &details.names {
                if name.namespace == 2
                    || name.name == "."
                    || name.name == ".."
                    || name.parent_id == id
                {
                    continue;
                }
                let mut aliases: Vec<_> = details
                    .names
                    .iter()
                    .filter(|alias| {
                        alias.namespace == 2
                            && alias.parent_id == name.parent_id
                            && alias.parent_sequence == name.parent_sequence
                    })
                    .map(|alias| alias.name.clone())
                    .collect();
                aliases.sort();
                aliases.dedup();
                let cost = std::mem::size_of::<(u16, DirEntry)>()
                    + 32
                    + name.name.len()
                    + aliases
                        .iter()
                        .map(|alias| alias.len() + std::mem::size_of::<String>())
                        .sum::<usize>();
                budget = budget
                    .checked_add(cost)
                    .ok_or(Error::ResourceLimit("NTFS directory recovery metadata"))?;
                if budget > self.limits.max_metadata_bytes {
                    return Err(Error::ResourceLimit("NTFS directory recovery metadata"));
                }
                let entries = index.children.entry(name.parent_id).or_default();
                if entries.len() >= self.limits.max_directory_entries {
                    return Err(Error::ResourceLimit("NTFS directory recovery entries"));
                }
                entries.push((
                    name.parent_sequence,
                    DirEntry {
                        id,
                        name: name.name.clone(),
                        kind: details.metadata.kind,
                        size: details.metadata.size,
                        allocated: true,
                        aliases,
                        raw_name: None,
                    },
                ));
            }
        }
        progress(records, records)?;
        Ok(index)
    }
}
