//! The cell in a TPM: one 32-byte ordinary NV index.
//!
//! Reads and writes use an HMAC session keyed by the index's own secret, so the
//! secret is not sent and a forged answer is refused. Creating and removing the
//! index needs the TPM owner's authority, which this module does not protect.

use crate::device::Access;
use crate::{Cell, CellError, Digest};
use std::str::FromStr;
use tss_esapi::abstraction::ek::create_ek_object;
use tss_esapi::attributes::{NvIndexAttributesBuilder, SessionAttributesBuilder};
use tss_esapi::constants::SessionType;
use tss_esapi::handles::{NvIndexHandle, NvIndexTpmHandle, TpmHandle};
use tss_esapi::interface_types::algorithm::{AsymmetricAlgorithm, HashingAlgorithm};
use tss_esapi::interface_types::resource_handles::{NvAuth, Provision};
use tss_esapi::interface_types::session_handles::AuthSession;
use tss_esapi::structures::{Auth, MaxNvBuffer, NvPublic, NvPublicBuilder, SymmetricDefinition};
use tss_esapi::{Context, TctiNameConf};

const SIZE: usize = 32;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ConnectError {
    /// A TPM with hardware behind it, which nobody has named, or no TPM at all.
    NotASimulator,
    /// Not the TPM that was named.
    OtherTpm,
    Unavailable,
}

pub struct TpmCell {
    context: Context,
    index: NvIndexTpmHandle,
    auth: Auth,
}

fn unavailable<E>(_: E) -> CellError {
    CellError::Unavailable
}

/// The digest that names the TPM's endorsement key. The TPM makes the same key
/// again each time, from a seed that never leaves it, and keeps it only until it
/// is flushed.
pub(crate) fn built_in_key(address: &str) -> tss_esapi::Result<Vec<u8>> {
    let mut context = Context::new(TctiNameConf::from_str(address)?)?;
    let key = create_ek_object(&mut context, AsymmetricAlgorithm::Ecc, None)?;
    let name = context.read_public(key).map(|(_, name, _)| name);
    context.flush_context(key.into())?;
    Ok(name?.value().to_vec())
}

impl TpmCell {
    /// Only a simulated TPM is accepted.
    pub fn simulated(address: &str, index: u32, secret: &[u8; 32]) -> Result<Self, ConnectError> {
        Self::open(&Access::simulated(address)?, index, secret)
    }

    pub fn open(tpm: &Access, index: u32, secret: &[u8; 32]) -> Result<Self, ConnectError> {
        let connect = || -> tss_esapi::Result<Self> {
            Ok(Self {
                context: Context::new(TctiNameConf::from_str(tpm.address())?)?,
                index: NvIndexTpmHandle::new(index)?,
                auth: Auth::try_from(secret.to_vec())?,
            })
        };
        connect().map_err(|_| ConnectError::Unavailable)
    }

    /// What the index looks like, before or after its first write.
    fn described(&self, written: bool) -> Result<NvPublic, CellError> {
        let attributes = NvIndexAttributesBuilder::new()
            .with_auth_read(true)
            .with_auth_write(true)
            // A random 32-byte secret needs no lockout, and must not cause one.
            .with_no_da(true)
            .with_written(written)
            .build()
            .map_err(unavailable)?;
        NvPublicBuilder::new()
            .with_nv_index(self.index)
            .with_index_name_algorithm(HashingAlgorithm::Sha256)
            .with_index_attributes(attributes)
            .with_data_area_size(SIZE)
            .build()
            .map_err(unavailable)
    }

    /// Create the index. Fails if it exists; never replaces one.
    pub fn create(&mut self) -> Result<(), CellError> {
        let public = self.described(false)?;
        let auth = self.auth.clone();
        self.context
            .execute_with_session(Some(AuthSession::Password), |context| {
                context.nv_define_space(Provision::Owner, Some(auth), public)
            })
            .map(drop)
            .map_err(unavailable)
    }

    /// Remove the index, and with it the counter, for good. Refused unless the
    /// secret opens it, so that nobody else's is removed by mistake.
    pub fn remove(&mut self) -> Result<(), CellError> {
        match self.read() {
            // Defined but never written: nothing to open, and nothing to lose.
            Ok(_) | Err(CellError::Missing) => {}
            Err(error) => return Err(error),
        }
        self.undefine()
    }

    /// Whether the index exists, whoever made it.
    pub fn present(&mut self) -> Result<bool, CellError> {
        match self.handle() {
            Ok(_) => Ok(true),
            Err(CellError::Missing) => Ok(false),
            Err(error) => Err(error),
        }
    }

    /// Remove an index whose secret is lost. It must look exactly like one that
    /// this module makes. That does not prove who made it, so this must be a
    /// person's decision.
    pub fn discard(&mut self) -> Result<(), CellError> {
        let handle = self.handle()?;
        let (public, _) = self
            .context
            .execute_without_session(|context| context.nv_read_public(handle))
            .map_err(unavailable)?;
        if public != self.described(public.attributes().written())? {
            return Err(CellError::Unavailable);
        }
        self.undefine()
    }

    fn undefine(&mut self) -> Result<(), CellError> {
        let handle = self.handle()?;
        self.context
            .execute_with_session(Some(AuthSession::Password), |context| {
                context.nv_undefine_space(Provision::Owner, handle)
            })
            .map_err(unavailable)
    }

    fn handle(&mut self) -> Result<NvIndexHandle, CellError> {
        let present = self
            .context
            .execute_without_session(|context| {
                context.get_capability(
                    tss_esapi::constants::CapabilityType::Handles,
                    self.index.into(),
                    1,
                )
            })
            .map_err(unavailable)?;
        let tss_esapi::structures::CapabilityData::Handles(list) = present.0 else {
            return Err(CellError::Unavailable);
        };
        let wanted = TpmHandle::from(self.index);
        if !list.into_inner().contains(&wanted) {
            return Err(CellError::Missing);
        }
        let object = self
            .context
            .execute_without_session(|context| context.tr_from_tpm_public(wanted))
            .map_err(unavailable)?;
        self.context
            .tr_set_auth(object, self.auth.clone())
            .map_err(unavailable)?;
        Ok(object.into())
    }

    fn with_session<T>(
        &mut self,
        run: impl FnOnce(&mut Context) -> tss_esapi::Result<T>,
    ) -> Result<T, CellError> {
        let session = self
            .context
            .execute_without_session(|context| {
                context.start_auth_session(
                    None,
                    None,
                    None,
                    SessionType::Hmac,
                    SymmetricDefinition::AES_128_CFB,
                    HashingAlgorithm::Sha256,
                )
            })
            .map_err(unavailable)?
            .ok_or(CellError::Unavailable)?;
        // The session ends with the command, so none is left behind.
        let (attributes, mask) = SessionAttributesBuilder::new()
            .with_continue_session(false)
            .build();
        let result = self
            .context
            .tr_sess_set_attributes(session, attributes, mask)
            .and_then(|()| self.context.execute_with_session(Some(session), run));
        if result.is_err() {
            let handle = tss_esapi::handles::SessionHandle::from(session);
            let _ = self.context.flush_context(handle.into());
        }
        result.map_err(unavailable)
    }
}

impl Cell for TpmCell {
    fn read(&mut self) -> Result<Digest, CellError> {
        let handle = self.handle()?;
        let (public, _) = self
            .context
            .execute_without_session(|context| context.nv_read_public(handle))
            .map_err(unavailable)?;
        if !public.attributes().written() {
            return Err(CellError::Missing);
        }
        let value = self.with_session(|context| {
            context.nv_read(NvAuth::NvIndex(handle), handle, SIZE as u16, 0)
        })?;
        value.as_slice().try_into().map_err(unavailable)
    }

    fn write(&mut self, value: &Digest) -> Result<(), CellError> {
        let handle = self.handle()?;
        let data = MaxNvBuffer::try_from(value.to_vec()).map_err(unavailable)?;
        self.with_session(|context| context.nv_write(NvAuth::NvIndex(handle), handle, data, 0))
    }
}
