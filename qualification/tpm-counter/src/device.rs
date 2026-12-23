//! Which TPMs may be used: only simulated ones on this machine. A real TPM needs
//! a review and its owner's approval first, and a build with the feature
//! `real-tpm`, which only the trial package asks for. Nothing here contacts a TPM.

use crate::tpm::ConnectError;
use rustix::fs::{major, minor};
use std::fs;
use std::os::unix::fs::{FileTypeExt, MetadataExt};
use std::path::Path;

const SIMULATOR: &str = "swtpm:host=127.0.0.1,port=";
const DEVICE: &str = "device:/dev/";

/// Whether the kernel says that no hardware is behind this device, as when swtpm
/// makes one. `name` must be the resource manager's device, `tpmrm` and a
/// number: without a resource manager, broken connections fill the TPM.
fn is_virtual(name: &str, node: &Path, sys: &Path) -> bool {
    described(name, node, sys) == Some(true)
}

/// The same, but `Some(false)` for a TPM with hardware behind it.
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

/// The address to connect to, or a refusal.
pub fn simulated_only(address: &str) -> Result<String, ConnectError> {
    if let Some(name) = address.strip_prefix(DEVICE) {
        let (node, sys) = (Path::new("/dev").join(name), Path::new("/sys"));
        let real = cfg!(feature = "real-tpm") && described(name, &node, sys).is_some();
        return (real || is_virtual(name, &node, sys))
            .then(|| address.to_string())
            .ok_or(ConnectError::NotASimulator);
    }
    // The whole address must match, and only the checked port is passed on.
    address
        .strip_prefix(SIMULATOR)
        .filter(|port| port.bytes().all(|byte| byte.is_ascii_digit()))
        .and_then(|port| port.parse::<u16>().ok())
        .filter(|port| *port != 0)
        .map(|port| format!("{SIMULATOR}{port}"))
        .ok_or(ConnectError::NotASimulator)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;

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
