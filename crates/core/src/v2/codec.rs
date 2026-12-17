//! Canonical binary encoding, decoding, and rule E1 structural validation for `MemberBody`.

use crate::id::{DeviceId, Signature};

use super::crypto::{
    BACK_LINK_LEN, EpochId, FrameId, KemPublic, KemSecret, NetPublic, WRAP_LEN, derive_vault_id,
    verify_strict,
};
use super::frame::{
    FrameError, FrameHeader, JoinConsent, MAX_BACK_LINKS, MAX_BODY_LEN, MAX_DEPS, MAX_PARENTS,
    MAX_WRAPS, rotate_recovery_consent_message,
};
use super::wire::{PayloadError, Reader, ascending};

/// Encrypted epoch wrap distribution carried by `MemberOp::Rewrap` or `MemberOp::Add`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rewrap {
    pub epoch: EpochId,
    pub suite: u8,
    pub wraps: Vec<(DeviceId, [u8; WRAP_LEN])>,
}

/// Optional atomic epoch rotation attached to a `Member` frame.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rotate {
    pub suite: u8,
    pub parents: Vec<EpochId>,
    pub commit: [u8; 32],
    pub back: Vec<(EpochId, [u8; BACK_LINK_LEN])>,
    pub wraps: Vec<(DeviceId, [u8; WRAP_LEN])>,
}

/// Plaintext membership operations (keys and hashes only; zero human labels).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MemberOp {
    Create {
        nonce: [u8; 32],
        recovery_kem: KemPublic,
    },
    /// `consent` carries the device's transport key, signed by the device
    /// and by that key.
    Add {
        device: DeviceId,
        kem: KemPublic,
        consent: JoinConsent,
        rewrap: Option<Rewrap>,
    },
    Remove {
        device: DeviceId,
        last_seen_seq: Option<u64>,
        pinned_data: Option<FrameId>,
        pinned_member: Option<(u64, FrameId)>,
    },
    RotateRecovery {
        new: DeviceId,
        new_kem: KemPublic,
        consent: Signature,
        pinned_prev_member: Option<(u64, FrameId)>,
    },
    Rewrap(Rewrap),
}

/// Decoded plaintext body of a `Member` frame.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MemberBody {
    /// Causal membership dependencies, strictly sorted and unique.
    pub deps: Vec<FrameId>,
    /// Membership operation, or `None` for a standalone clean-tip/repair `Rotate`.
    pub op: Option<MemberOp>,
    /// Atomic epoch rotation (required on Create/Remove/RotateRecovery/None; forbidden on Add/Rewrap).
    pub rotate: Option<Rotate>,
}

/// Exact wire byte length of a `Rewrap` given its recipient count.
pub const fn rewrap_wire_len(wrap_count: usize) -> usize {
    32 + 1 + 4 + wrap_count * (32 + WRAP_LEN)
}

/// Exact wire byte length of a `Rotate` given its collection counts.
pub const fn rotate_wire_len(parents_len: usize, back_len: usize, wraps_len: usize) -> usize {
    1 + 4
        + parents_len * 32
        + 32
        + 4
        + back_len * (32 + BACK_LINK_LEN)
        + 4
        + wraps_len * (32 + WRAP_LEN)
}

/// Exact wire byte length of a `MemberBody` before sealing wraps/back-links.
pub fn member_body_wire_len(
    deps_len: usize,
    op_wire_len: Option<usize>,
    rotate_shape: Option<(usize, usize, usize)>,
) -> usize {
    let deps = 4 + deps_len * 32;
    let op = op_wire_len.map_or(1, |n| 1 + n);
    let rot = rotate_shape.map_or(1, |(p, b, w)| 1 + rotate_wire_len(p, b, w));
    deps + op + rot
}

/// Wire byte length of a `MemberOp` (including its 1-byte discriminant tag).
pub fn member_op_wire_len(op: &MemberOp) -> usize {
    match op {
        MemberOp::Create { .. } => 1 + 32 + 32,
        MemberOp::Add { rewrap, .. } => {
            1 + 32
                + 32
                + 32
                + 64
                + 64
                + 1
                + rewrap
                    .as_ref()
                    .map_or(0, |r| rewrap_wire_len(r.wraps.len()))
        }
        MemberOp::Remove {
            last_seen_seq,
            pinned_data,
            pinned_member,
            ..
        } => {
            1 + 32
                + 1
                + if last_seen_seq.is_some() { 8 } else { 0 }
                + 1
                + if pinned_data.is_some() { 32 } else { 0 }
                + 1
                + if pinned_member.is_some() { 40 } else { 0 }
        }
        MemberOp::RotateRecovery {
            pinned_prev_member, ..
        } => 1 + 32 + 32 + 64 + 1 + if pinned_prev_member.is_some() { 40 } else { 0 },
        MemberOp::Rewrap(r) => 1 + rewrap_wire_len(r.wraps.len()),
    }
}

impl MemberBody {
    /// Encodes a `MemberBody` canonically.
    pub fn encode(&self) -> Result<Vec<u8>, FrameError> {
        let mut out = Vec::new();
        encode_u32(&mut out, self.deps.len())?;
        for dep in &self.deps {
            out.extend_from_slice(dep.as_bytes());
        }
        match &self.op {
            None => out.push(0),
            Some(op) => {
                out.push(1);
                encode_member_op(&mut out, op)?;
            }
        }
        match &self.rotate {
            None => out.push(0),
            Some(rot) => {
                out.push(1);
                encode_rotate(&mut out, rot)?;
            }
        }
        Ok(out)
    }
}

fn encode_u32(out: &mut Vec<u8>, len: usize) -> Result<(), FrameError> {
    let n = u32::try_from(len).map_err(|_| FrameError::BodyTooLarge {
        len,
        max: MAX_BODY_LEN,
    })?;
    out.extend_from_slice(&n.to_be_bytes());
    Ok(())
}

fn encode_rewrap(out: &mut Vec<u8>, r: &Rewrap) -> Result<(), FrameError> {
    out.extend_from_slice(r.epoch.as_bytes());
    out.push(r.suite);
    encode_u32(out, r.wraps.len())?;
    for (recipient, wrap) in &r.wraps {
        out.extend_from_slice(recipient.as_bytes());
        out.extend_from_slice(wrap);
    }
    Ok(())
}

fn encode_rotate(out: &mut Vec<u8>, rot: &Rotate) -> Result<(), FrameError> {
    out.push(rot.suite);
    encode_u32(out, rot.parents.len())?;
    for parent in &rot.parents {
        out.extend_from_slice(parent.as_bytes());
    }
    out.extend_from_slice(&rot.commit);
    encode_u32(out, rot.back.len())?;
    for (parent, sealed) in &rot.back {
        out.extend_from_slice(parent.as_bytes());
        out.extend_from_slice(sealed);
    }
    encode_u32(out, rot.wraps.len())?;
    for (recipient, wrap) in &rot.wraps {
        out.extend_from_slice(recipient.as_bytes());
        out.extend_from_slice(wrap);
    }
    Ok(())
}

fn encode_member_pin(out: &mut Vec<u8>, pin: Option<(u64, FrameId)>) {
    match pin {
        None => out.push(0),
        Some((seq, id)) => {
            out.push(1);
            out.extend_from_slice(&seq.to_be_bytes());
            out.extend_from_slice(id.as_bytes());
        }
    }
}

fn decode_member_pin(r: &mut Reader<'_>) -> Result<Option<(u64, FrameId)>, FrameError> {
    match r.u8()? {
        0 => Ok(None),
        1 => Ok(Some((r.u64()?, r.frame_id()?))),
        other => Err(FrameError::InvalidOptionTag(other)),
    }
}

fn encode_member_op(out: &mut Vec<u8>, op: &MemberOp) -> Result<(), FrameError> {
    match op {
        MemberOp::Create {
            nonce,
            recovery_kem,
        } => {
            out.push(0);
            out.extend_from_slice(nonce);
            out.extend_from_slice(recovery_kem.as_bytes());
        }
        MemberOp::Add {
            device,
            kem,
            consent,
            rewrap,
        } => {
            out.push(1);
            out.extend_from_slice(device.as_bytes());
            out.extend_from_slice(kem.as_bytes());
            out.extend_from_slice(consent.net.as_bytes());
            out.extend_from_slice(consent.consent.as_bytes());
            out.extend_from_slice(consent.net_proof.as_bytes());
            match rewrap {
                None => out.push(0),
                Some(r) => {
                    out.push(1);
                    encode_rewrap(out, r)?;
                }
            }
        }
        MemberOp::Remove {
            device,
            last_seen_seq,
            pinned_data,
            pinned_member,
        } => {
            out.push(2);
            out.extend_from_slice(device.as_bytes());
            match last_seen_seq {
                None => out.push(0),
                Some(seq) => {
                    out.push(1);
                    out.extend_from_slice(&seq.to_be_bytes());
                }
            }
            match pinned_data {
                None => out.push(0),
                Some(id) => {
                    out.push(1);
                    out.extend_from_slice(id.as_bytes());
                }
            }
            encode_member_pin(out, *pinned_member);
        }
        MemberOp::RotateRecovery {
            new,
            new_kem,
            consent,
            pinned_prev_member,
        } => {
            out.push(3);
            out.extend_from_slice(new.as_bytes());
            out.extend_from_slice(new_kem.as_bytes());
            out.extend_from_slice(consent.as_bytes());
            encode_member_pin(out, *pinned_prev_member);
        }
        MemberOp::Rewrap(r) => {
            out.push(4);
            encode_rewrap(out, r)?;
        }
    }
    Ok(())
}

/// Decoding a `MemberBody` through the shared wire reader answers in the
/// frame errors its callers already handle.
impl From<PayloadError> for FrameError {
    fn from(err: PayloadError) -> Self {
        match err {
            PayloadError::UnexpectedEnd => Self::UnexpectedEnd,
            PayloadError::TrailingBytes => Self::TrailingBytes,
            PayloadError::TooLarge { len, max, .. } => Self::CollectionTooLarge { count: len, max },
            PayloadError::NotCanonical(what) => Self::NotCanonical(what),
            PayloadError::InvalidTag { tag, .. } => Self::InvalidOptionTag(tag),
            PayloadError::Frame(err) => err,
            PayloadError::Crypto(err) => Self::Crypto(err),
            PayloadError::InvalidUtf8(_) | PayloadError::Invalid(_) | PayloadError::WrongKind => {
                Self::InvalidStructure("invalid member body")
            }
        }
    }
}

fn decode_rewrap(r: &mut Reader<'_>) -> Result<Rewrap, FrameError> {
    let epoch = EpochId::from_bytes(r.array::<32>()?);
    let suite = r.u8()?;
    let wraps_len = r.count_bounded(MAX_WRAPS, 32 + WRAP_LEN, "rewrap wraps")?;
    let mut wraps = Vec::with_capacity(wraps_len);
    let mut prev: Option<DeviceId> = None;
    for _ in 0..wraps_len {
        let recipient = r.device()?;
        ascending(prev.as_ref(), &recipient, "rewrap wraps")?;
        prev = Some(recipient);
        wraps.push((recipient, r.array::<WRAP_LEN>()?));
    }
    Ok(Rewrap {
        epoch,
        suite,
        wraps,
    })
}

fn decode_rotate(r: &mut Reader<'_>) -> Result<Rotate, FrameError> {
    let suite = r.u8()?;
    let parents_len = r.count_bounded(MAX_PARENTS, 32, "rotate parents")?;
    let mut parents = Vec::with_capacity(parents_len);
    let mut prev: Option<EpochId> = None;
    for _ in 0..parents_len {
        let parent = EpochId::from_bytes(r.array::<32>()?);
        ascending(prev.as_ref(), &parent, "rotate parents")?;
        prev = Some(parent);
        parents.push(parent);
    }
    let commit = r.array::<32>()?;
    let back_len = r.count_bounded(MAX_BACK_LINKS, 32 + BACK_LINK_LEN, "rotate back")?;
    let mut back = Vec::with_capacity(back_len);
    let mut prev: Option<EpochId> = None;
    for _ in 0..back_len {
        let parent = EpochId::from_bytes(r.array::<32>()?);
        ascending(prev.as_ref(), &parent, "rotate back")?;
        prev = Some(parent);
        back.push((parent, r.array::<BACK_LINK_LEN>()?));
    }
    let wraps_len = r.count_bounded(MAX_WRAPS, 32 + WRAP_LEN, "rotate wraps")?;
    let mut wraps = Vec::with_capacity(wraps_len);
    let mut prev: Option<DeviceId> = None;
    for _ in 0..wraps_len {
        let recipient = r.device()?;
        ascending(prev.as_ref(), &recipient, "rotate wraps")?;
        prev = Some(recipient);
        wraps.push((recipient, r.array::<WRAP_LEN>()?));
    }
    Ok(Rotate {
        suite,
        parents,
        commit,
        back,
        wraps,
    })
}

fn decode_member_op(r: &mut Reader<'_>) -> Result<MemberOp, FrameError> {
    match r.u8()? {
        0 => Ok(MemberOp::Create {
            nonce: r.array::<32>()?,
            recovery_kem: KemPublic::from_bytes(r.array::<32>()?),
        }),
        1 => {
            let device = r.device()?;
            let kem = KemPublic::from_bytes(r.array::<32>()?);
            let consent = JoinConsent {
                net: NetPublic::from_bytes(r.array::<32>()?),
                consent: Signature::from_bytes(r.array::<64>()?),
                net_proof: Signature::from_bytes(r.array::<64>()?),
            };
            let rewrap = match r.u8()? {
                0 => None,
                1 => Some(decode_rewrap(r)?),
                other => return Err(FrameError::InvalidOptionTag(other)),
            };
            Ok(MemberOp::Add {
                device,
                kem,
                consent,
                rewrap,
            })
        }
        2 => {
            let device = r.device()?;
            let last_seen_seq = match r.u8()? {
                0 => None,
                1 => Some(r.u64()?),
                other => return Err(FrameError::InvalidOptionTag(other)),
            };
            let pinned_data = match r.u8()? {
                0 => None,
                1 => Some(r.frame_id()?),
                other => return Err(FrameError::InvalidOptionTag(other)),
            };
            let pinned_member = decode_member_pin(r)?;
            Ok(MemberOp::Remove {
                device,
                last_seen_seq,
                pinned_data,
                pinned_member,
            })
        }
        3 => Ok(MemberOp::RotateRecovery {
            new: DeviceId::from_bytes(r.array::<32>()?),
            new_kem: KemPublic::from_bytes(r.array::<32>()?),
            consent: Signature::from_bytes(r.array::<64>()?),
            pinned_prev_member: decode_member_pin(r)?,
        }),
        4 => Ok(MemberOp::Rewrap(decode_rewrap(r)?)),
        other => Err(FrameError::InvalidMemberOpTag(other)),
    }
}

pub(crate) fn decode_member_body(
    header: &FrameHeader,
    bytes: &[u8],
) -> Result<MemberBody, FrameError> {
    let mut r = Reader::new(bytes);
    let deps_len = r.count_bounded(MAX_DEPS, 32, "deps")?;
    let mut deps = Vec::with_capacity(deps_len);
    let mut prev: Option<FrameId> = None;
    for _ in 0..deps_len {
        let dep = r.frame_id()?;
        ascending(prev.as_ref(), &dep, "deps")?;
        prev = Some(dep);
        deps.push(dep);
    }
    let op = match r.u8()? {
        0 => None,
        1 => Some(decode_member_op(&mut r)?),
        other => return Err(FrameError::InvalidOptionTag(other)),
    };
    let rotate = match r.u8()? {
        0 => None,
        1 => Some(decode_rotate(&mut r)?),
        other => return Err(FrameError::InvalidOptionTag(other)),
    };
    r.finish()?;
    let body = MemberBody { deps, op, rotate };
    validate_member_body(header, &body)?;
    Ok(body)
}

fn validate_sorted_unique<T: Ord>(items: &[T], name: &'static str) -> Result<(), FrameError> {
    for pair in items.windows(2) {
        if pair[1] <= pair[0] {
            return Err(FrameError::NotCanonical(name));
        }
    }
    Ok(())
}

fn validate_rewrap(r: &Rewrap) -> Result<(), FrameError> {
    if r.epoch.is_zero() {
        return Err(FrameError::InvalidStructure(
            "rewrap epoch must be non-zero",
        ));
    }
    if r.suite == 0 {
        return Err(FrameError::InvalidStructure(
            "rewrap suite must be non-zero",
        ));
    }
    if r.wraps.is_empty() {
        return Err(FrameError::InvalidStructure(
            "rewrap must contain at least one wrap",
        ));
    }
    if r.wraps.len() > MAX_WRAPS {
        return Err(FrameError::CollectionTooLarge {
            count: r.wraps.len(),
            max: MAX_WRAPS,
        });
    }
    for pair in r.wraps.windows(2) {
        if pair[1].0 <= pair[0].0 {
            return Err(FrameError::NotCanonical("rewrap wraps"));
        }
    }
    Ok(())
}

fn validate_rotate(rot: &Rotate) -> Result<(), FrameError> {
    if rot.suite == 0 {
        return Err(FrameError::InvalidStructure(
            "rotate suite must be non-zero",
        ));
    }
    if rot.parents.len() > MAX_PARENTS {
        return Err(FrameError::CollectionTooLarge {
            count: rot.parents.len(),
            max: MAX_PARENTS,
        });
    }
    validate_sorted_unique(&rot.parents, "rotate parents")?;
    if rot.back.len() > MAX_BACK_LINKS {
        return Err(FrameError::CollectionTooLarge {
            count: rot.back.len(),
            max: MAX_BACK_LINKS,
        });
    }
    for pair in rot.back.windows(2) {
        if pair[1].0 <= pair[0].0 {
            return Err(FrameError::NotCanonical("rotate back"));
        }
    }
    for (parent, _) in &rot.back {
        if rot.parents.binary_search(parent).is_err() {
            return Err(FrameError::InvalidStructure(
                "back-link epoch must appear in rotate parents",
            ));
        }
    }
    if rot.wraps.is_empty() {
        return Err(FrameError::InvalidStructure(
            "rotate must contain at least one wrap",
        ));
    }
    if rot.wraps.len() > MAX_WRAPS {
        return Err(FrameError::CollectionTooLarge {
            count: rot.wraps.len(),
            max: MAX_WRAPS,
        });
    }
    for pair in rot.wraps.windows(2) {
        if pair[1].0 <= pair[0].0 {
            return Err(FrameError::NotCanonical("rotate wraps"));
        }
    }
    Ok(())
}

/// Validates canonicality, E1 atomicity, and consent signatures of a `MemberBody`.
pub fn validate_member_body(header: &FrameHeader, body: &MemberBody) -> Result<(), FrameError> {
    if body.deps.len() > MAX_DEPS {
        return Err(FrameError::CollectionTooLarge {
            count: body.deps.len(),
            max: MAX_DEPS,
        });
    }
    validate_sorted_unique(&body.deps, "deps")?;
    if header.seq > 0 && body.deps.binary_search(&header.prev).is_err() {
        return Err(FrameError::InvalidStructure(
            "member frame with seq > 0 must include prev in deps",
        ));
    }
    if let Some(rot) = &body.rotate {
        validate_rotate(rot)?;
    }
    let kem = match &body.op {
        Some(MemberOp::Create { recovery_kem, .. }) => Some(recovery_kem),
        Some(MemberOp::Add { kem, .. }) => Some(kem),
        Some(MemberOp::RotateRecovery { new_kem, .. }) => Some(new_kem),
        _ => None,
    };
    // Every clamped X25519 scalar rejects the same non-contributory public keys.
    if kem.is_some_and(|kem| KemSecret::from_bytes(&[0; 32]).diffie_hellman(kem).is_err()) {
        return Err(FrameError::InvalidStructure(
            "non-contributory membership KEM key",
        ));
    }
    match (&body.op, &body.rotate) {
        (Some(MemberOp::Create { nonce, .. }), Some(rot)) => {
            if header.seq != 0 || !body.deps.is_empty() {
                return Err(FrameError::InvalidStructure(
                    "create must have seq 0 and no deps",
                ));
            }
            if derive_vault_id(&header.author, nonce) != header.vault {
                return Err(FrameError::InvalidStructure(
                    "create vault id does not match author and nonce",
                ));
            }
            if !rot.parents.is_empty() || !rot.back.is_empty() {
                return Err(FrameError::InvalidStructure(
                    "create rotate must have no parents or back-links",
                ));
            }
        }
        (Some(MemberOp::Create { .. }), None) => {
            return Err(FrameError::InvalidStructure(
                "create requires atomic rotate",
            ));
        }
        (
            Some(MemberOp::Remove {
                last_seen_seq,
                pinned_data,
                pinned_member,
                ..
            }),
            Some(_),
        ) => {
            if pinned_data.is_some() && last_seen_seq.is_none() {
                return Err(FrameError::InvalidStructure(
                    "remove pinned_data requires last_seen_seq",
                ));
            }
            if pinned_data.as_ref().is_some_and(FrameId::is_zero)
                || pinned_member.is_some_and(|(_, id)| id.is_zero())
            {
                return Err(FrameError::InvalidStructure(
                    "remove pin frame id must be non-zero",
                ));
            }
        }
        (Some(MemberOp::Remove { .. }), None) => {
            return Err(FrameError::InvalidStructure(
                "remove requires atomic rotate",
            ));
        }
        (
            Some(MemberOp::RotateRecovery {
                new,
                new_kem,
                consent,
                pinned_prev_member,
            }),
            Some(_),
        ) => {
            if *new == header.author {
                return Err(FrameError::InvalidStructure(
                    "rotate recovery target must differ from old root",
                ));
            }
            if let Some((pseq, pid)) = pinned_prev_member
                && (header.seq == 0 || *pseq != header.seq - 1 || *pid != header.prev)
            {
                return Err(FrameError::InvalidStructure(
                    "rotate recovery pinned_prev_member must match prev frame",
                ));
            }
            let msg = rotate_recovery_consent_message(&header.vault, &header.author, new, new_kem);
            if !verify_strict(new, &msg, consent) {
                return Err(FrameError::InvalidConsent);
            }
        }
        (Some(MemberOp::RotateRecovery { .. }), None) => {
            return Err(FrameError::InvalidStructure(
                "rotate recovery requires atomic rotate",
            ));
        }
        (
            Some(MemberOp::Add {
                device,
                kem,
                consent,
                rewrap,
            }),
            None,
        ) => {
            if !consent.verify(&header.vault, &header.author, device, kem) {
                return Err(FrameError::InvalidConsent);
            }
            if let Some(r) = rewrap {
                validate_rewrap(r)?;
            }
        }
        (Some(MemberOp::Add { .. }), Some(_)) => {
            return Err(FrameError::InvalidStructure("add must never carry rotate"));
        }
        (Some(MemberOp::Rewrap(r)), None) => validate_rewrap(r)?,
        (Some(MemberOp::Rewrap(_)), Some(_)) => {
            return Err(FrameError::InvalidStructure("rewrap must not carry rotate"));
        }
        (None, Some(_)) => {}
        (None, None) => {
            return Err(FrameError::InvalidStructure(
                "member frame must carry an op or a rotate",
            ));
        }
    }
    Ok(())
}
