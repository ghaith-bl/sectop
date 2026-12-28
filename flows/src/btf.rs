//! Where fields are in this kernel's structures, from its own description of them
//! (`/sys/kernel/btf/vmlinux`, Documentation/bpf/btf.rst). Rust cannot write CO-RE relocations
//! yet, so the loader looks the few offsets up and hands them to the kernel part.

use std::collections::HashMap;

const MAGIC: u16 = 0xeb9f;
const STRUCT: u32 = 4;
const UNION: u32 = 5;
const DEEPEST: u32 = 8;

struct Member {
    name: usize,
    kind: usize,
    offset: u64,
}

/// The structures and unions of a kernel.
pub struct Btf<'a> {
    strings: &'a [u8],
    /// By type id; other types are empty.
    members: Vec<Vec<Member>>,
    structs: HashMap<&'a [u8], usize>,
}

fn u32_at(data: &[u8], at: usize) -> Option<u32> {
    let end = at.checked_add(4)?;
    Some(u32::from_ne_bytes(data.get(at..end)?.try_into().ok()?))
}

fn size_at(data: &[u8], at: usize) -> Option<usize> {
    usize::try_from(u32_at(data, at)?).ok()
}

fn text(strings: &[u8], at: usize) -> Option<&[u8]> {
    strings.get(at..)?.split(|b| *b == 0).next()
}

impl<'a> Btf<'a> {
    /// `None`: not BTF, or a kind of type that this code does not know.
    #[must_use]
    pub fn parse(data: &'a [u8]) -> Option<Self> {
        if u16::from_ne_bytes(data.get(..2)?.try_into().ok()?) != MAGIC {
            return None;
        }
        let head = size_at(data, 4)?;
        let part = |offset, length| {
            let start = head.checked_add(size_at(data, offset)?)?;
            data.get(start..start.checked_add(size_at(data, length)?)?)
        };
        let (types, strings) = (part(8, 12)?, part(16, 20)?);
        let mut members = vec![Vec::new()];
        let mut structs = HashMap::new();
        let mut at = 0_usize;
        while at < types.len() {
            let name = size_at(types, at)?;
            let info = u32_at(types, at.checked_add(4)?)?;
            at = at.checked_add(12)?;
            let (kind, n) = ((info >> 24) & 31, usize::try_from(info & 0xffff).ok()?);
            let bits = info >> 31 == 1;
            let mut list = Vec::new();
            if kind == STRUCT || kind == UNION {
                for i in 0..n {
                    let m = at.checked_add(i.checked_mul(12)?)?;
                    let raw = u32_at(types, m.checked_add(8)?)?;
                    let offset = u64::from(if bits { raw & 0x00ff_ffff } else { raw }) / 8;
                    let kind = size_at(types, m.checked_add(4)?)?;
                    list.push(Member { name: size_at(types, m)?, kind, offset });
                }
                if kind == STRUCT && n > 0 {
                    structs.entry(text(strings, name)?).or_insert(members.len());
                }
            }
            members.push(list);
            // what follows the common part, per kind
            let more = match kind {
                1 | 14 | 17 => 4,
                3 => 12,
                4 | 5 | 19 => n.checked_mul(12)?,
                6 | 13 | 15 => n.checked_mul(if kind == 15 { 12 } else { 8 })?,
                2 | 7..=12 | 16 | 18 => 0,
                _ => return None,
            };
            at = at.checked_add(more)?;
        }
        Some(Self { strings, members, structs })
    }

    /// Offset of `field` in `structure`, also inside unnamed structures and unions.
    #[must_use]
    pub fn offset(&self, structure: &str, field: &str) -> Option<u64> {
        self.find(*self.structs.get(structure.as_bytes())?, field.as_bytes(), 0)
    }

    fn find(&self, id: usize, field: &[u8], depth: u32) -> Option<u64> {
        for m in self.members.get(id)? {
            let name = text(self.strings, m.name)?;
            if name == field {
                return Some(m.offset);
            }
            if name.is_empty()
                && depth < DEEPEST
                && let Some(inner) = self.find(m.kind, field, depth.checked_add(1)?)
            {
                return m.offset.checked_add(inner);
            }
        }
        None
    }
}

#[cfg(test)]
mod tests {
    use super::Btf;

    fn sample() -> Vec<u8> {
        let strings = b"\0task\0mm\0flags\0int\0";
        let mut types: Vec<u32> = Vec::new();
        types.extend([15, 1 << 24, 4, 32]); // 1: int
        types.extend([0, (UNION << 24) | 1, 8, 6, 1, 0]); // 2: unnamed union { mm at 0 }
        types.extend([1, (4 << 24) | 2, 16, 9, 1, 0, 0, 2, 64]); // 3: task { flags, union at 8 }
        let types: Vec<u8> = types.iter().flat_map(|w| w.to_ne_bytes()).collect();
        let mut out = vec![0x9f, 0xeb, 1, 0];
        let sizes = [24, 0, types.len(), types.len(), strings.len()];
        out.extend(sizes.iter().flat_map(|n| u32::try_from(*n).unwrap().to_ne_bytes()));
        out.extend(types);
        out.extend(strings);
        out
    }
    const UNION: u32 = super::UNION;

    #[test]
    fn finds_named_and_nested_fields() {
        let data = sample();
        let btf = Btf::parse(&data).unwrap();
        assert_eq!(btf.offset("task", "flags"), Some(0));
        assert_eq!(btf.offset("task", "mm"), Some(8));
        assert_eq!(btf.offset("task", "nothing"), None);
        assert_eq!(btf.offset("nothing", "mm"), None);
    }

    #[test]
    fn cut_or_wrong_data_is_refused_without_a_crash() {
        let data = sample();
        for n in 0..data.len() {
            let _ = Btf::parse(&data[..n]).map(|b| b.offset("task", "mm"));
        }
        assert!(Btf::parse(b"").is_none());
        assert!(Btf::parse(&[0; 64]).is_none());
    }
}
