//! An optional wake address signed by its owner. One existing SetField register
//! per device, with no item kind: old readers fold and checkpoint it unchanged,
//! but never list it as a credential. The pack keeps its value in the Secret.
use url::Url;

use super::{Author, DeviceId, Error, ItemId, Vault, VaultId, VaultWrite, v2};

#[derive(Clone, PartialEq, Eq, Ord, PartialOrd)]
pub struct PushRegistration {
    relay: Url,
    routing_id: String,
}

impl PushRegistration {
    pub const FIELD: &'static str = "push-registration-v1";

    pub fn new(routing_id: &str, relay_url: &str) -> Option<Self> {
        if routing_id.len() != 64 || crate::unhex::<32>(routing_id).is_err() {
            return None;
        }
        Some(Self {
            relay: Self::relay_origin(relay_url)?,
            routing_id: routing_id.to_owned(),
        })
    }

    /// Only a bare HTTPS origin, or literal HTTP loopback for local development.
    pub fn relay_origin(raw: &str) -> Option<Url> {
        if raw.len() > 2048 || raw.chars().any(char::is_whitespace) {
            return None;
        }
        let url = Url::parse(raw).ok()?;
        let loopback = matches!(url.host(), Some(url::Host::Ipv4(ip)) if ip.is_loopback())
            || matches!(url.host(), Some(url::Host::Ipv6(ip)) if ip.is_loopback());
        (url.has_host()
            && (url.scheme() == "https" || (url.scheme() == "http" && loopback))
            && url.username().is_empty()
            && url.password().is_none()
            && url.path() == "/"
            && url.query().is_none()
            && url.fragment().is_none())
        .then_some(url)
    }

    pub fn relay(&self) -> &Url {
        &self.relay
    }

    pub fn routing_id(&self) -> &str {
        &self.routing_id
    }
}

pub(super) fn record_id(vault: VaultId, device: &DeviceId) -> ItemId {
    let mut hash = blake3::Hasher::new_derive_key("deadbolt/v2 device push registration v1");
    hash.update(vault.as_bytes());
    hash.update(device.as_bytes());
    let mut bytes = [0; 16];
    hash.finalize_xof().fill(&mut bytes);
    ItemId::from_bytes(bytes)
}

impl Vault {
    /// Reserved IDs of all admitted devices, including removed devices.
    pub fn push_record_ids(&self) -> &std::collections::BTreeSet<ItemId> {
        &self.push_records
    }

    fn own_registration_field(&self, device: &DeviceId) -> Option<&v2::FieldValue> {
        let state = self.state.items.get(&record_id(self.id(), device))?;
        state
            .fields
            .get(PushRegistration::FIELD)?
            .writes()
            .iter()
            .rev()
            .find(|write| write.dot.author == *device)?
            .value
            .as_ref()
    }

    pub fn push_registration(&self, device: &DeviceId) -> Option<PushRegistration> {
        if !self.is_member(&self.me) || !self.is_member(device) || !self.parked().is_empty() {
            return None;
        }
        let field = self.own_registration_field(device)?;
        if field.kind != "secret" || field.value.len() > 64 + 1 + 2048 {
            return None;
        }
        let (id, relay) = field.value.split_once('\n')?;
        PushRegistration::new(id, relay)
    }
}

impl VaultWrite<'_> {
    /// Set or clear only the author's own address. Reapplying it costs no frame.
    pub fn set_push_registration(
        &mut self,
        author: &Author,
        registration: Option<&PushRegistration>,
    ) -> Result<(), Error> {
        let device = author.id();
        let item = record_id(self.id(), &device);
        if self.own_registration_field(&device).is_none() && registration.is_none()
            || registration.is_some() && self.push_registration(&device).as_ref() == registration
        {
            return Ok(());
        }
        let field = PushRegistration::FIELD.to_owned();
        let op = match registration {
            Some(reg) => v2::DataOp::SetField {
                item,
                field,
                value: v2::FieldValue {
                    kind: "secret".into(),
                    value: format!("{}\n{}", reg.routing_id, reg.relay),
                },
            },
            None => v2::DataOp::ClearField { item, field },
        };
        self.seal(author, vec![op])?;
        Ok(())
    }
}
