//! Identifies which `deja` build a daemon runs, so clients can replace one left over from before an
//! upgrade or rebuild.

use std::fs::{self, File, Metadata};
use std::io::{self, Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock, PoisonError};
use std::time::SystemTime;

use sha2::{Digest, Sha256};

/// Keeps IDs made from a linker's build ID apart from digests of a whole file.
const LINKER_ID_DOMAIN: &[u8] = b"deja/build-id/linker/v1\0";
/// Limits on what is read from headers. Real ones are a few KiB; anything larger is not trusted.
const MAX_HEADER_BYTES: u64 = 1024 * 1024;
const MAX_FAT_SLICES: u32 = 16;

/// What makes a cached build ID stale: a rebuild or upgrade replaces or rewrites the file.
#[derive(Clone, PartialEq, Eq)]
struct ExeStamp {
    path: PathBuf,
    len: u64,
    modified: Option<SystemTime>,
}

impl ExeStamp {
    fn new(path: &Path, meta: &Metadata) -> Self {
        Self {
            path: path.to_path_buf(),
            len: meta.len(),
            modified: meta.modified().ok(),
        }
    }
}

/// Build ID (hex) of the executable at `exe`, or `None` if it cannot be read. See [`identify_exe`].
///
/// Cached until the file changes. A long-lived client such as `deja mcp` therefore compares daemons
/// with the binary it would start now, not with the one it was started from; otherwise, after an
/// upgrade, it would keep replacing daemons that are already up to date.
#[must_use]
pub fn build_id_for_exe(exe: &Path) -> Option<String> {
    static CACHE: Mutex<Option<(ExeStamp, String)>> = Mutex::new(None);

    let stamp = ExeStamp::new(exe, &fs::metadata(exe).ok()?);
    let mut cache = CACHE.lock().unwrap_or_else(PoisonError::into_inner);
    if let Some((cached, id)) = cache.as_ref()
        && *cached == stamp
    {
        return Some(id.clone());
    }
    let id = identify_exe(exe).ok()?;
    *cache = Some((stamp, id.clone()));
    Some(id)
}

/// SHA-256 of what the linker and later tools wrote about the executable, see [`linked_image`], or of
/// the whole file if that is not enough to identify it.
///
/// Every `deja` process computes this, and hashing all of an unoptimized binary takes seconds. Linkers
/// derive their build ID from everything they write. Tools that edit the result, such as
/// `install_name_tool`, `codesign` or `patchelf`, keep that ID, but they change the length, the headers
/// or the loader's data.
fn identify_exe(exe: &Path) -> io::Result<String> {
    identify(&mut File::open(exe)?)
}

fn identify(file: &mut (impl Read + Seek)) -> io::Result<String> {
    let mut hasher = Sha256::new();
    if let Some(image) = linked_image(file) {
        hasher.update(LINKER_ID_DOMAIN);
        hasher.update(file.seek(SeekFrom::End(0))?.to_le_bytes());
        for part in [image.build_id, image.metadata] {
            hasher.update((part.len() as u64).to_le_bytes());
            hasher.update(&part);
        }
    } else {
        file.seek(SeekFrom::Start(0))?;
        let mut buffer = vec![0; 256 * 1024];
        loop {
            match file.read(&mut buffer) {
                Ok(0) => break,
                Ok(len) => hasher.update(&buffer[..len]),
                Err(err) if err.kind() == io::ErrorKind::Interrupted => {}
                Err(err) => return Err(err),
            }
        }
    }
    Ok(hex::encode(hasher.finalize()))
}

/// What identifies an executable without reading its code.
#[derive(Debug, Default, PartialEq)]
struct LinkedImage {
    /// `LC_UUID` in Mach-O, for a universal binary those of all its slices, or the
    /// `.note.gnu.build-id` note in ELF.
    build_id: Vec<u8>,
    /// The parts that tools edit after linking: all headers, and what the loader reads through them.
    metadata: Vec<u8>,
}

/// `None` if there is no linker's build ID or anything in the headers is unclear.
fn linked_image(file: &mut (impl Read + Seek)) -> Option<LinkedImage> {
    let magic: [u8; 4] = read_at(file, 0, 4)?.try_into().ok()?;
    match magic {
        [0xcf | 0xce, 0xfa, 0xed, 0xfe] => macho_image(file, 0),
        [0xca, 0xfe, 0xba, 0xbe] => fat_image(file, false),
        [0xca, 0xfe, 0xba, 0xbf] => fat_image(file, true),
        [0x7f, b'E', b'L', b'F'] => elf_image(file),
        _ => None,
    }
}

fn read_at(file: &mut (impl Read + Seek), offset: u64, len: u64) -> Option<Vec<u8>> {
    if len > MAX_HEADER_BYTES {
        return None;
    }
    file.seek(SeekFrom::Start(offset)).ok()?;
    let mut bytes = vec![0; usize::try_from(len).ok()?];
    file.read_exact(&mut bytes).ok()?;
    Some(bytes)
}

/// Integers in the byte order of a header. Reads outside of it give `None`.
struct Fields<'a> {
    bytes: &'a [u8],
    big_endian: bool,
}

impl Fields<'_> {
    fn uint(&self, offset: usize, len: usize) -> Option<u64> {
        let bytes = self.bytes.get(offset..offset.checked_add(len)?)?;
        let push = |value: u64, byte: &u8| value << 8 | u64::from(*byte);
        Some(if self.big_endian {
            bytes.iter().fold(0, push)
        } else {
            bytes.iter().rev().fold(0, push)
        })
    }

    fn u16(&self, offset: usize) -> Option<u64> {
        self.uint(offset, 2)
    }

    fn u32(&self, offset: usize) -> Option<u64> {
        self.uint(offset, 4)
    }

    fn u64(&self, offset: usize) -> Option<u64> {
        self.uint(offset, 8)
    }
}

/// An ID of only zeros is a placeholder, which many builds could share.
fn is_real_id(id: &[u8]) -> bool {
    id.iter().any(|byte| *byte != 0)
}

/// The little-endian Mach-O file that starts at `start`: its header, all load commands, which hold the
/// library and search paths, and the start of its code signature.
fn macho_image(file: &mut (impl Read + Seek), start: u64) -> Option<LinkedImage> {
    const LC_UUID: u64 = 0x1b;
    const LC_CODE_SIGNATURE: u64 = 0x1d;
    /// Has the signer, flags and entitlements. The rest are digests of the code, which would take too
    /// long to read.
    const SIGNATURE_START_LEN: u64 = 4096;
    let header_len = match read_at(file, start, 4)?[..] {
        [0xcf, 0xfa, 0xed, 0xfe] => 32,
        [0xce, 0xfa, 0xed, 0xfe] => 28,
        _ => return None,
    };
    let mut metadata = read_at(file, start, header_len)?;
    let header = Fields {
        bytes: &metadata,
        big_endian: false,
    };
    let (count, size) = (header.u32(16)?, header.u32(20)?);
    let commands = read_at(file, start.checked_add(header_len)?, size)?;
    metadata.extend_from_slice(&commands);
    let fields = Fields {
        bytes: &commands,
        big_endian: false,
    };
    let mut build_id = None;
    let mut offset = 0;
    for _ in 0..count {
        let len = usize::try_from(fields.u32(offset + 4)?).ok()?;
        if len < 8 {
            return None;
        }
        match fields.u32(offset)? {
            LC_UUID => {
                let uuid = commands.get(offset + 8..offset + 24)?;
                if len != 24 || !is_real_id(uuid) || build_id.is_some() {
                    return None;
                }
                build_id = Some(uuid.to_vec());
            }
            LC_CODE_SIGNATURE => {
                let at = start.checked_add(fields.u32(offset + 8)?)?;
                let len = fields.u32(offset + 12)?.min(SIGNATURE_START_LEN);
                metadata.extend(read_at(file, at, len)?);
            }
            _ => {}
        }
        offset = offset.checked_add(len)?;
    }
    if offset != commands.len() {
        return None;
    }
    Some(LinkedImage {
        build_id: build_id?,
        metadata,
    })
}

/// All slices of a universal binary, and its header. A slice without a build ID could change
/// unnoticed, so then there is no image.
fn fat_image(file: &mut (impl Read + Seek), wide: bool) -> Option<LinkedImage> {
    let mut metadata = read_at(file, 0, 8)?;
    let count = u32::from_be_bytes(metadata[4..].try_into().ok()?);
    if count == 0 || count > MAX_FAT_SLICES {
        return None;
    }
    let entry_len = if wide { 32 } else { 20 };
    let table = read_at(file, 8, u64::from(count) * entry_len as u64)?;
    metadata.extend_from_slice(&table);
    let mut build_id = Vec::new();
    for entry in table.chunks_exact(entry_len) {
        let fields = Fields {
            bytes: entry,
            big_endian: true,
        };
        let start = if wide { fields.u64(8)? } else { fields.u32(8)? };
        let slice = macho_image(file, start)?;
        build_id.extend(slice.build_id);
        metadata.extend(slice.metadata);
    }
    Some(LinkedImage { build_id, metadata })
}

/// An ELF file: its header, program and section headers, and the loader's data, which has the
/// interpreter, library names and search paths.
fn elf_image(file: &mut (impl Read + Seek)) -> Option<LinkedImage> {
    const PT_DYNAMIC: u64 = 2;
    const PT_INTERP: u64 = 3;
    const PT_NOTE: u64 = 4;
    const MANY_PROGRAM_HEADERS: u64 = 0xffff;
    const SHT_STRTAB: u64 = 3;
    const SHF_ALLOC: u64 = 2;
    let ident = read_at(file, 0, 16)?;
    let wide = match ident[4] {
        1 => false,
        2 => true,
        _ => return None,
    };
    let big_endian = match ident[5] {
        1 => false,
        2 => true,
        _ => return None,
    };
    let mut metadata = read_at(file, 0, if wide { 64 } else { 52 })?;
    let header = Fields {
        bytes: &metadata,
        big_endian,
    };
    let (segments_at, sections_at, sizes) = if wide {
        (header.u64(32)?, header.u64(40)?, 54)
    } else {
        (header.u32(28)?, header.u32(32)?, 42)
    };
    let (segment_len, segment_count) = (header.u16(sizes)?, header.u16(sizes + 2)?);
    let (section_len, section_count) = (header.u16(sizes + 4)?, header.u16(sizes + 6)?);
    // Without section headers, the loader's strings are hard to find. A count of zero can also mean
    // that it is stored elsewhere.
    if segment_len < if wide { 56 } else { 32 }
        || segment_count == MANY_PROGRAM_HEADERS
        || section_len < if wide { 64 } else { 40 }
        || section_count == 0
    {
        return None;
    }
    let segments = read_at(file, segments_at, segment_len * segment_count)?;
    let sections = read_at(file, sections_at, section_len * section_count)?;
    metadata.extend_from_slice(&segments);
    metadata.extend_from_slice(&sections);

    let mut build_id = None;
    for entry in segments.chunks_exact(usize::try_from(segment_len).ok()?) {
        let entry = Fields {
            bytes: entry,
            big_endian,
        };
        let (offset, len, align) = if wide {
            (entry.u64(8)?, entry.u64(32)?, entry.u64(48)?)
        } else {
            (entry.u32(4)?, entry.u32(16)?, entry.u32(28)?)
        };
        match entry.u32(0)? {
            PT_DYNAMIC | PT_INTERP => metadata.extend(read_at(file, offset, len)?),
            PT_NOTE if build_id.is_none() => {
                // Other notes, for example of a packager, may be malformed or large without harm.
                build_id = read_at(file, offset, len)
                    .and_then(|notes| gnu_build_id_note(&notes, big_endian, align));
            }
            _ => {}
        }
    }
    for entry in sections.chunks_exact(usize::try_from(section_len).ok()?) {
        let entry = Fields {
            bytes: entry,
            big_endian,
        };
        let (flags, offset, len) = if wide {
            (entry.u64(8)?, entry.u64(24)?, entry.u64(32)?)
        } else {
            (entry.u32(8)?, entry.u32(16)?, entry.u32(20)?)
        };
        // `.dynstr`: unlike the names of symbols and sections, it is loaded.
        if entry.u32(4)? == SHT_STRTAB && flags & SHF_ALLOC != 0 {
            metadata.extend(read_at(file, offset, len)?);
        }
    }
    Some(LinkedImage {
        build_id: build_id?,
        metadata,
    })
}

fn gnu_build_id_note(notes: &[u8], big_endian: bool, align: u64) -> Option<Vec<u8>> {
    const NT_GNU_BUILD_ID: u64 = 3;
    // Linkers write 8 bytes (`fast`) to 32 bytes (SHA-256).
    const ID_LEN: std::ops::RangeInclusive<usize> = 8..=64;
    // Notes are aligned to 4 bytes, except in segments aligned to 8.
    let align = if align == 8 { 8 } else { 4 };
    let fields = Fields {
        bytes: notes,
        big_endian,
    };
    let mut at = 0_usize;
    loop {
        let name_len = usize::try_from(fields.u32(at)?).ok()?;
        let id_len = usize::try_from(fields.u32(at + 4)?).ok()?;
        let kind = fields.u32(at + 8)?;
        let name_at = at + 12;
        let name_end = name_at.checked_add(name_len)?;
        let id_at = name_end.checked_next_multiple_of(align)?;
        let id_end = id_at.checked_add(id_len)?;
        if kind == NT_GNU_BUILD_ID && notes.get(name_at..name_end)? == b"GNU\0" {
            let id = notes.get(id_at..id_end)?;
            return (ID_LEN.contains(&id_len) && is_real_id(id)).then(|| id.to_vec());
        }
        at = id_end.checked_next_multiple_of(align)?;
    }
}

/// Build ID of the running process, computed once.
#[must_use]
pub fn current_build_id() -> Option<String> {
    static CURRENT: OnceLock<Option<String>> = OnceLock::new();
    CURRENT
        .get_or_init(|| build_id_for_exe(&std::env::current_exe().ok()?))
        .clone()
}

/// How a daemon's build compares with an executable.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BuildMatch {
    Same,
    /// Confirmed to be another build.
    Different,
    /// The versions agree, but one side could not hash its executable. Not a reason to replace a
    /// daemon: its successor would be just as unknown, so every run would replace it again.
    Unknown,
}

/// Compares a daemon with the binary at `exe`.
///
/// `reports_build_ids` is false for daemons that predate build IDs. They cannot run a binary whose
/// build ID is known, because that binary would report one.
#[must_use]
pub fn compare_daemon_with_exe(
    daemon_version: &str,
    daemon_build_id: Option<&str>,
    reports_build_ids: bool,
    exe: &Path,
) -> BuildMatch {
    compare(
        daemon_version,
        daemon_build_id,
        reports_build_ids,
        build_id_for_exe(exe).as_deref(),
    )
}

fn compare(
    version: &str,
    build_id: Option<&str>,
    reports_build_ids: bool,
    expected: Option<&str>,
) -> BuildMatch {
    match (build_id, expected) {
        (Some(actual), Some(expected)) if actual == expected => BuildMatch::Same,
        (Some(_), Some(_)) => BuildMatch::Different,
        _ if version != env!("CARGO_PKG_VERSION") => BuildMatch::Different,
        (None, Some(_)) if !reports_build_ids => BuildMatch::Different,
        _ => BuildMatch::Unknown,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_confirmed_differences_count_as_another_build() {
        use BuildMatch::{Different, Same, Unknown};
        let ours = env!("CARGO_PKG_VERSION");
        for (version, build_id, reports_build_ids, expected, result) in [
            (ours, Some("a"), true, Some("a"), Same),
            (ours, Some("a"), true, Some("b"), Different),
            // One side could not read its executable.
            (ours, Some("a"), true, None, Unknown),
            (ours, None, true, Some("a"), Unknown),
            (ours, None, true, None, Unknown),
            ("0.0.0", Some("a"), true, None, Different),
            ("0.0.0", None, true, Some("a"), Different),
            // The daemon predates build IDs.
            (ours, None, false, Some("a"), Different),
            (ours, None, false, None, Unknown),
            ("0.0.0", None, false, None, Different),
        ] {
            assert_eq!(
                compare(version, build_id, reports_build_ids, expected),
                result,
                "{version} {build_id:?} {reports_build_ids} {expected:?}"
            );
        }
    }

    /// An empty private directory, deleted on drop.
    struct TempDir(PathBuf);

    impl TempDir {
        fn new(tag: &str) -> Self {
            let dir = std::env::temp_dir().join(format!(
                "deja-build-id-{tag}-{}",
                crate::fs_safe::temp_nonce()
            ));
            fs::create_dir(&dir).unwrap();
            Self(dir)
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn linker_id(bytes: &[u8]) -> Option<Vec<u8>> {
        linked_image(&mut io::Cursor::new(bytes)).map(|image| image.build_id)
    }

    fn id_of(bytes: &[u8]) -> String {
        identify(&mut io::Cursor::new(bytes)).unwrap()
    }

    const UUID_A: [u8; 16] = *b"0123456789abcdef";
    const UUID_B: [u8; 16] = *b"fedcba9876543210";

    const RPATH: &[u8; 16] = b"/opt/deja/lib-a\0";
    const SIGNATURE: &[u8] = b"signed by A";

    /// A Mach-O file with `LC_RPATH`, `LC_UUID` if given, `LC_CODE_SIGNATURE`, `body` and the signature.
    fn macho(wide: bool, uuid: Option<[u8; 16]>, body: &[u8]) -> Vec<u8> {
        let mut commands = Vec::new();
        commands.extend(0x8000_001c_u32.to_le_bytes()); // LC_RPATH
        commands.extend(28_u32.to_le_bytes());
        commands.extend(12_u32.to_le_bytes());
        commands.extend(RPATH);
        if let Some(uuid) = uuid {
            commands.extend(0x1b_u32.to_le_bytes());
            commands.extend(24_u32.to_le_bytes());
            commands.extend(uuid);
        }
        let header_len = if wide { 32 } else { 28 };
        let signature_at = header_len + commands.len() + 16 + body.len();
        for field in [0x1d, 16, signature_at as u32, SIGNATURE.len() as u32] {
            commands.extend(field.to_le_bytes());
        }
        let magic = if wide { 0xfeed_facf_u32 } else { 0xfeed_face };
        let count = if uuid.is_some() { 3 } else { 2 };
        let mut file = Vec::new();
        for field in [magic, 0x0100_000c, 0, 2, count, commands.len() as u32, 0] {
            file.extend(field.to_le_bytes());
        }
        if wide {
            file.extend([0; 4]);
        }
        file.extend(commands);
        file.extend(body);
        file.extend(SIGNATURE);
        file
    }

    fn fat(wide: bool, slices: &[Vec<u8>]) -> Vec<u8> {
        let mut file = if wide { 0xcafe_babf_u32 } else { 0xcafe_babe }
            .to_be_bytes()
            .to_vec();
        file.extend((slices.len() as u32).to_be_bytes());
        let mut start = 4096_u64;
        for (cpu, slice) in slices.iter().enumerate() {
            file.extend((cpu as u32 + 1).to_be_bytes());
            file.extend(0_u32.to_be_bytes());
            if wide {
                file.extend(start.to_be_bytes());
                file.extend((slice.len() as u64).to_be_bytes());
                file.extend([0; 8]);
            } else {
                file.extend((start as u32).to_be_bytes());
                file.extend((slice.len() as u32).to_be_bytes());
                file.extend([0; 4]);
            }
            start += 4096;
        }
        for (at, slice) in slices.iter().enumerate() {
            file.resize(4096 * (at + 1), 0);
            file.extend(slice);
        }
        file
    }

    struct Elf {
        wide: bool,
        big_endian: bool,
        align: usize,
    }

    impl Elf {
        fn put(&self, out: &mut Vec<u8>, value: u64, len: usize) {
            let bytes = value.to_be_bytes();
            let bytes = &bytes[8 - len..];
            if self.big_endian {
                out.extend(bytes);
            } else {
                out.extend(bytes.iter().rev());
            }
        }

        fn note(&self, name: &[u8], kind: u64, desc: &[u8]) -> Vec<u8> {
            let mut note = Vec::new();
            self.put(&mut note, name.len() as u64, 4);
            self.put(&mut note, desc.len() as u64, 4);
            self.put(&mut note, kind, 4);
            for part in [name, desc] {
                note.extend(part);
                note.resize(note.len().next_multiple_of(self.align), 0);
            }
            note
        }

        /// A file with `PT_LOAD`, `PT_INTERP`, `PT_DYNAMIC` and `PT_NOTE` segments, `body`, and the
        /// headers of a null section, `.dynstr` and `.strtab`.
        fn file(&self, notes: &[u8], body: &[u8]) -> Vec<u8> {
            let word = if self.wide { 8 } else { 4 };
            let (header_len, segment_len, section_len) = if self.wide {
                (64, 56, 64)
            } else {
                (52, 32, 40)
            };
            let mut contents: Vec<u8> = Vec::new();
            let mut place = |bytes: &[u8]| {
                let at = header_len + segment_len * 4 + contents.len() as u64;
                contents.extend(bytes);
                (at, bytes.len() as u64)
            };
            let segments = [
                (1, (0, 0)),
                (3, place(INTERPRETER)),
                (2, place(DYNAMIC)),
                (4, place(notes)),
            ];
            place(body);
            let sections = [
                (0, 0, (0, 0)),
                (3, 2, place(DYNSTR)),
                (3, 0, place(b"\0symbol names")),
            ];
            let sections_at = header_len + segment_len * 4 + contents.len() as u64;

            let mut out = b"\x7fELF".to_vec();
            out.push(if self.wide { 2 } else { 1 });
            out.push(if self.big_endian { 2 } else { 1 });
            out.resize(16, 0);
            self.put(&mut out, 3, 2);
            self.put(&mut out, 0x3e, 2);
            self.put(&mut out, 1, 4);
            self.put(&mut out, 0, word); // entry
            self.put(&mut out, header_len, word);
            self.put(&mut out, sections_at, word);
            self.put(&mut out, 0, 4);
            for field in [header_len, segment_len, 4, section_len, 3, 0] {
                self.put(&mut out, field, 2);
            }
            for (kind, (at, len)) in segments {
                self.put(&mut out, kind, 4);
                if self.wide {
                    self.put(&mut out, 4, 4); // flags
                }
                for field in [at, at, at, len, len] {
                    self.put(&mut out, field, word);
                }
                if !self.wide {
                    self.put(&mut out, 4, 4); // flags
                }
                self.put(&mut out, self.align as u64, word);
            }
            out.extend(contents);
            for (kind, flags, (at, len)) in sections {
                self.put(&mut out, 0, 4); // name
                self.put(&mut out, kind, 4);
                for field in [flags, 0, at, len] {
                    self.put(&mut out, field, word);
                }
                self.put(&mut out, 0, 4);
                self.put(&mut out, 0, 4);
                self.put(&mut out, 1, word);
                self.put(&mut out, 0, word);
            }
            out
        }
    }

    const INTERPRETER: &[u8] = b"/lib64/ld-a.so\0";
    const DYNAMIC: &[u8] = b"dynamic entries";
    const DYNSTR: &[u8] = b"\0libc.so.6\0/opt/rpath-a\0";

    /// `file` with the only occurrence of `from` replaced by `to`, which is as long.
    fn edited(file: &[u8], from: &[u8], to: &[u8]) -> Vec<u8> {
        assert_eq!(from.len(), to.len());
        let mut found = (0..file.len()).filter(|&at| file[at..].starts_with(from));
        let at = found.next().expect("nothing to edit");
        assert_eq!(found.next(), None);
        let mut file = file.to_vec();
        file[at..at + to.len()].copy_from_slice(to);
        file
    }

    /// As `install_name_tool -rpath` or signing again with another identity does.
    #[test]
    fn editing_a_macho_file_after_linking_changes_its_build_id() {
        let thin = macho(true, Some(UUID_A), b"code");
        let other = macho(true, Some(UUID_B), b"code");
        for file in [
            thin.clone(),
            macho(false, Some(UUID_A), b"code"),
            fat(false, &[other.clone(), thin.clone()]),
            fat(true, &[other, thin]),
        ] {
            let changes: [(&[u8], &[u8]); 2] =
                [(RPATH, b"/opt/deja/lib-b\0"), (SIGNATURE, b"signed by B")];
            for (from, to) in changes {
                // Every slice of a universal binary has them; edit the last one.
                let at = (0..file.len())
                    .rfind(|&at| file[at..].starts_with(from))
                    .unwrap();
                let mut changed = file.clone();
                changed[at..at + to.len()].copy_from_slice(to);
                assert_eq!(changed.len(), file.len());
                assert_eq!(linker_id(&changed), linker_id(&file));
                assert!(linker_id(&file).is_some());
                assert_ne!(id_of(&changed), id_of(&file));
            }
            let mut longer = file.clone();
            longer.push(0);
            assert_eq!(linker_id(&longer), linker_id(&file));
            assert_ne!(id_of(&longer), id_of(&file));
        }
    }

    /// As `patchelf` or `chrpath` does, also when the new value fits in the place of the old one.
    #[test]
    fn editing_an_elf_file_after_linking_changes_its_build_id() {
        for (wide, big_endian) in [(true, false), (true, true), (false, false), (false, true)] {
            let elf = Elf {
                wide,
                big_endian,
                align: 4,
            };
            let file = elf.file(&elf.note(b"GNU\0", 3, &[0xab; 20]), b"code");
            let mut changed = vec![
                edited(&file, INTERPRETER, b"/lib64/ld-b.so\0"),
                edited(&file, DYNAMIC, b"dynamic ENTRIES"),
                edited(&file, b"/opt/rpath-a", b"/opt/rpath-b"),
            ];
            let (header_len, segment_len, flags) = if wide { (64, 56, 4) } else { (52, 32, 24) };
            let sections_at = file.len() - 3 * if wide { 64 } else { 40 };
            // The entry point, the flags of the first and second segment, and a section's name.
            for at in [
                24,
                header_len + flags,
                header_len + segment_len + flags,
                sections_at,
            ] {
                let mut file = file.clone();
                file[at] ^= 1;
                changed.push(file);
            }
            changed.push([&file[..], &[0]].concat());
            let mut ids = vec![id_of(&file)];
            for changed in &changed {
                assert_eq!(linker_id(changed).as_deref(), Some(&[0xab; 20][..]));
                ids.push(id_of(changed));
            }
            ids.sort();
            ids.dedup();
            assert_eq!(ids.len(), changed.len() + 1, "{wide} {big_endian}");
        }
    }

    #[test]
    fn unclear_headers_fall_back_to_the_digest_of_the_file() {
        let macho = macho(true, Some(UUID_A), b"code");
        let elf = Elf {
            wide: true,
            big_endian: false,
            align: 4,
        };
        let elf = elf.file(&elf.note(b"GNU\0", 3, &[0xab; 20]), b"code");
        let with = |file: &[u8], at: usize, value: u8| {
            let mut file = file.to_vec();
            file[at] = value;
            file
        };
        for (what, file) in [
            ("fewer load commands than their size", with(&macho, 16, 2)),
            ("more load commands than their size", with(&macho, 16, 4)),
            ("no section headers", with(&elf, 60, 0)),
            (
                "interpreter outside of the file",
                with(&elf, 64 + 56 + 8 + 5, 1),
            ),
        ] {
            assert_eq!(linker_id(&file), None, "{what}");
            assert_eq!(id_of(&file), hex::encode(Sha256::digest(&file)), "{what}");
        }
    }

    #[test]
    fn macho_uuid_is_read_from_the_load_commands() {
        for wide in [true, false] {
            let file = macho(wide, Some(UUID_A), b"code");
            assert_eq!(linker_id(&file).as_deref(), Some(&UUID_A[..]), "{wide}");
            assert_eq!(linker_id(&macho(wide, None, &[0x1b; 256])), None);
            assert_eq!(linker_id(&macho(wide, Some([0; 16]), b"")), None);
        }
    }

    #[test]
    fn universal_binaries_are_identified_by_every_slice() {
        let slice = |uuid| macho(true, uuid, b"code");
        for wide in [false, true] {
            let both = linker_id(&fat(wide, &[slice(Some(UUID_A)), slice(Some(UUID_B))])).unwrap();
            assert!(both.windows(16).any(|id| id == UUID_A));
            assert!(both.windows(16).any(|id| id == UUID_B));
            let rebuilt = fat(
                wide,
                &[slice(Some(UUID_A)), slice(Some(*b"another slice id"))],
            );
            assert_ne!(linker_id(&rebuilt).unwrap(), both);
            assert_eq!(
                linker_id(&fat(wide, &[slice(Some(UUID_A)), slice(None)])),
                None,
                "one slice could change unnoticed"
            );
        }
        assert_eq!(linker_id(&fat(false, &[])), None);
        // A Java class file has the same magic number.
        assert_eq!(linker_id(b"\xca\xfe\xba\xbe\0\0\0\x41class file"), None);
    }

    #[test]
    fn elf_build_id_is_read_from_the_notes() {
        for (wide, big_endian, align) in [
            (true, false, 4),
            (true, false, 8),
            (true, true, 4),
            (false, false, 4),
            (false, true, 4),
        ] {
            let elf = Elf {
                wide,
                big_endian,
                align,
            };
            let id = [0xab; 20];
            let abi = elf.note(b"GNU\0", 1, &[1; 16]);
            let other = elf.note(b"stapsdt\0", 3, &[2; 9]);
            let notes = [abi.clone(), other, elf.note(b"GNU\0", 3, &id)].concat();
            assert_eq!(
                linker_id(&elf.file(&notes, b"code")).as_deref(),
                Some(&id[..]),
                "wide {wide}, big endian {big_endian}, align {align}"
            );
            assert_eq!(linker_id(&elf.file(&[], b"code")), None);
            assert_eq!(linker_id(&elf.file(&abi, b"code")), None);
            for useless in [&[][..], &[1; 4], &[0; 20]] {
                let note = elf.note(b"GNU\0", 3, useless);
                assert_eq!(linker_id(&elf.file(&note, b"code")), None, "{useless:?}");
            }
        }
    }

    #[test]
    fn malformed_headers_have_no_linker_id() {
        let elf = Elf {
            wide: true,
            big_endian: false,
            align: 4,
        };
        let note = elf.note(b"GNU\0", 3, &[0xab; 20]);
        for file in [
            macho(true, Some(UUID_A), b""),
            fat(false, &[macho(true, Some(UUID_A), b"")]),
            elf.file(&note, b""),
        ] {
            assert!(linker_id(&file).is_some());
            for len in 0..file.len() {
                assert_eq!(linker_id(&file[..len]), None, "cut off after {len} bytes");
            }
            // Any single corrupted byte must neither panic nor loop forever.
            for at in 0..file.len() {
                let mut corrupt = file.clone();
                corrupt[at] = 0xff;
                let _ = linker_id(&corrupt);
            }
        }
    }

    #[test]
    fn build_id_without_a_linker_id_is_the_file_digest_and_follows_rebuilds() {
        let dir = TempDir::new("digest");
        let exe = dir.0.join("deja");
        fs::write(&exe, b"abc").unwrap();
        let first = build_id_for_exe(&exe);
        assert_eq!(
            first.as_deref(),
            Some("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")
        );
        fs::write(&exe, b"rebuilt").unwrap();
        assert_ne!(build_id_for_exe(&exe), first);
        fs::remove_file(&exe).unwrap();
        assert_eq!(build_id_for_exe(&exe), None);
    }

    #[test]
    fn any_changed_byte_of_a_large_executable_without_a_linker_id_changes_its_build_id() {
        const LEN: usize = 3 * 1024 * 1024 + 17;
        let dir = TempDir::new("large");
        let exe = dir.0.join("deja");
        let original = macho(true, None, &vec![7; LEN]);
        fs::write(&exe, &original).unwrap();
        let id = identify_exe(&exe).unwrap();
        assert_eq!(id, hex::encode(Sha256::digest(&original)));
        // Between the samples that used to stand for the whole file, and its last byte.
        for at in [
            LEN / 8,
            LEN / 8 * 3,
            LEN / 8 * 5,
            LEN / 8 * 7,
            original.len() - 1,
        ] {
            let mut changed = original.clone();
            changed[at] ^= 1;
            fs::write(&exe, &changed).unwrap();
            assert_ne!(identify_exe(&exe).unwrap(), id, "byte {at}");
        }
    }

    #[test]
    fn large_executables_with_a_linker_id_are_not_read_completely() {
        let dir = TempDir::new("linker");
        let exe = dir.0.join("deja");
        let mut ids = Vec::new();
        for uuid in [UUID_A, UUID_B] {
            fs::write(&exe, macho(true, Some(uuid), b"code")).unwrap();
            // Sparse, so it takes no disk space.
            let file = File::options().write(true).open(&exe).unwrap();
            file.set_len(2 * 1024 * 1024 * 1024).unwrap();
            let started = std::time::Instant::now();
            ids.push(identify_exe(&exe).unwrap());
            // Hashing all of it takes many seconds in a debug build.
            assert!(started.elapsed() < std::time::Duration::from_millis(500));
        }
        assert_ne!(ids[0], ids[1]);
        assert!(ids.iter().all(|id| id.len() == 64));
    }

    /// Checks the parser against a real linker. Linux linkers can be set up to write no build ID.
    #[cfg(target_os = "macos")]
    #[test]
    fn own_executable_has_a_linker_id() {
        let mut exe = File::open(std::env::current_exe().unwrap()).unwrap();
        assert!(linked_image(&mut exe).is_some());
    }

    #[test]
    fn current_build_id_is_stable() {
        let id = current_build_id().expect("own executable is readable");
        assert_eq!(id.len(), 64);
        assert_eq!(current_build_id(), Some(id));
    }
}
