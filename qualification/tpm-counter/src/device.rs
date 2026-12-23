//! Which TPMs may be used: simulated ones on this machine, and one with hardware
//! behind it if a person has named exactly that one.

use crate::tpm::{built_in_key, ConnectError};
use rustix::fs::{major, minor};
use std::fs;
use std::os::unix::fs::{FileTypeExt, MetadataExt};
use std::path::Path;

const SIMULATOR: &str = "swtpm:host=127.0.0.1,port=";
const DEVICE: &str = "device:/dev/";

/// Whether the kernel says that no hardware is behind this device, as when swtpm
/// makes one. `None` if it is not a TPM device that may be used at all. `name`
/// must be the resource manager's device, `tpmrm` and a number: without a
/// resource manager, broken connections fill the TPM.
fn described(name: &str, node: &Path, sys: &Path) -> Option<bool> {
    let number = name.strip_prefix("tpmrm").unwrap_or_default();
    if number.is_empty() || !number.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    let sys = sys.canonicalize().ok()?;
    let known = sys.join("class/tpmrm").join(name).canonicalize().ok()?;
    let number = fs::read_to_string(known.join("dev")).ok()?;
    let node = fs::symlink_metadata(node).ok()?;
    // The file in /dev must be the device that the kernel describes.
    let same = number.trim_end() == format!("{}:{}", major(node.rdev()), minor(node.rdev()));
    let virtual_ = known.starts_with(sys.join("devices/virtual"));
    (node.file_type().is_char_device() && same).then_some(virtual_)
}

/// A checked address: which device it is, and whether hardware is behind it.
fn known(address: &str) -> Option<(String, bool)> {
    if let Some(name) = address.strip_prefix(DEVICE) {
        let node = Path::new("/dev").join(name);
        let is_virtual = described(name, &node, Path::new("/sys"))?;
        return Some((address.into(), is_virtual));
    }
    // The whole address must match, and only the checked port is passed on.
    address
        .strip_prefix(SIMULATOR)
        .filter(|port| port.bytes().all(|byte| byte.is_ascii_digit()))
        .and_then(|port| port.parse::<u16>().ok())
        .filter(|port| *port != 0)
        .map(|port| (format!("{SIMULATOR}{port}"), true))
}

/// A TPM that may be used. There is no other way to get one than these checks.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Access(String);

impl Access {
    /// Only a simulated TPM. Contacts nothing.
    pub fn simulated(address: &str) -> Result<Self, ConnectError> {
        Self::without_name(known(address))
    }

    fn without_name(found: Option<(String, bool)>) -> Result<Self, ConnectError> {
        match found {
            Some((address, true)) => Ok(Self(address)),
            _ => Err(ConnectError::NotASimulator),
        }
    }

    /// The one TPM that has this name, with hardware behind it or not.
    pub fn named(address: &str, name: &str) -> Result<Self, ConnectError> {
        if name_of(address)? != name {
            return Err(ConnectError::OtherTpm);
        }
        Ok(Self(address.into()))
    }

    pub(crate) fn address(&self) -> &str {
        &self.0
    }
}

/// What to call this TPM. The name comes from a key that is built into it, so no
/// other TPM has the same one, and it stays when the TPM is cleared. Asking
/// writes nothing to the TPM.
pub fn name_of(address: &str) -> Result<String, ConnectError> {
    let (address, _) = known(address).ok_or(ConnectError::NotASimulator)?;
    let key = built_in_key(&address).map_err(|_| ConnectError::Unavailable)?;
    // Two bytes say which hash it is. The start of the hash is enough to tell
    // TPMs apart, and short enough to compare by eye.
    let start = key.get(2..10).ok_or(ConnectError::Unavailable)?;
    let hex: String = start.iter().map(|byte| format!("{byte:02x}")).collect();
    Ok(format!("tpm-{hex}"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;

    fn is_virtual(name: &str, node: &Path, sys: &Path) -> bool {
        described(name, node, sys) == Some(true)
    }

    #[test]
    fn hardware_needs_a_name() {
        let refused = Err(ConnectError::NotASimulator);
        let found = |is_virtual| Some(("device:/dev/tpmrm0".to_string(), is_virtual));
        assert_eq!(Access::without_name(found(false)), refused);
        assert_eq!(Access::without_name(None), refused);
        assert!(Access::without_name(found(true)).is_ok());
    }

    /// `/dev/null` plays the device. It exists everywhere, with the number 1:3.
    #[test]
    fn only_a_device_without_hardware_is_accepted() {
        let root = std::env::temp_dir().join(format!("virtual-tpm-{}", std::process::id()));
        let sys = root.join("sys");
        fs::create_dir_all(sys.join("class/tpmrm")).unwrap();
        for (name, place, number) in [
            ("tpmrm0", "virtual/tpmrm", "1:3\n"),
            ("tpmrm1", "pnp0/00:05/tpmrm", "1:3\n"),
            ("tpmrm2", "virtual/tpmrm", "1:5\n"),
            ("tpmrm3", "virtual/tpmrm", "0:0\n"),
            ("tpm0", "virtual/tpm", "1:3\n"),
        ] {
            let real = sys.join("devices").join(place).join(name);
            fs::create_dir_all(&real).unwrap();
            fs::write(real.join("dev"), number).unwrap();
            symlink(&real, sys.join("class/tpmrm").join(name)).unwrap();
        }
        let null = Path::new("/dev/null");
        assert!(is_virtual("tpmrm0", null, &sys));
        assert!(!is_virtual("tpmrm1", null, &sys), "hardware");
        assert_eq!(described("tpmrm1", null, &sys), Some(false));
        assert_eq!(described("tpmrm2", null, &sys), None);
        assert!(!is_virtual("tpmrm2", null, &sys), "another device");
        for name in [
            "",
            "tpm0",
            "tpmrm",
            "tpmrm9",
            "tpmrm+0",
            "../tpmrm/tpmrm0",
            "tpmrm0,x",
        ] {
            assert!(!is_virtual(name, null, &sys), "{name}");
        }
        let (file, link) = (root.join("file"), root.join("link"));
        fs::write(&file, "").unwrap();
        symlink(null, &link).unwrap();
        // A plain file has the number 0:0.
        assert!(!is_virtual("tpmrm3", &file, &sys));
        for node in [&file, &link, &root.join("nothing")] {
            assert!(!is_virtual("tpmrm0", node, &sys), "{node:?}");
        }
        fs::remove_dir_all(root).unwrap();
    }
}
