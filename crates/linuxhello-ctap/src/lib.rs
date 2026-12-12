//! The key set of the uhid helper: one virtual FIDO security key per user, created and removed
//! through `/dev/uhid` (ADR-0025, ADR-0030; #531).
//!
//! C4 container: `ctapHelper`
//!
//! In plain words: browsers talk to security keys (the USB sticks used for passkeys) as HID
//! devices, the device class of keyboards and mice. Linux lets a program make up a HID device of
//! its own through the file `/dev/uhid` ("user-space HID"): the program opens the file and writes a
//! `UHID_CREATE2` event that describes the device, and the kernel then shows a new device to the
//! rest of the system, as if someone had plugged it in. Linux Hello uses this to present itself to
//! browsers as a security key.
//!
//! Each user gets their own key, and each key has its own open file of `/dev/uhid`. The kernel
//! removes a device as soon as the file that created it is closed, for any reason. So when the
//! helper crashes or is stopped, every key disappears with it, and no key outlives the helper that
//! answers for it (ADR-0025, decision 4).
//!
//! The device's `uniq` field, which normally holds a serial number, says whose key it is:
//! `linuxhello-uid-<uid>`. The udev rule `71-linuxhello-session-key.rules` reads it and gives the
//! device file to that one user, so no other account can use or watch that user's key (ADR-0025,
//! decision 1).
//!
//! This crate creates and removes keys, and serves the bus interface through which the Agent asks
//! for them ([`bus`]). Its confinement is in `security/` (#542). [`ctaphid`] joins the 64-byte
//! reports a browser writes to a key into whole messages and cuts the answers back into reports;
//! [`ctap2`] turns the CBOR of a CTAP2 request into a typed request for the Agent and its answer
//! back into CBOR. [`requests`] joins the two for one key: one call on the Agent per request,
//! keep-alives while it waits, and the answer written back. [`uhid`] reads the reports a browser
//! wrote to a key from the key's `/dev/uhid` file and writes the answers back, and [`runner`] runs
//! one key's [`requests`] against that file and the Agent, ticking it every 100 milliseconds.
//! [`Keys::with_runners`] starts that runner for each key it creates and stops it when the key is
//! removed (#578); [`Keys::new`] starts none. [`agent`] makes the runners' calls on the Agent over
//! the system bus (#576).

#![forbid(unsafe_code)]

pub mod agent;
pub mod bus;
pub mod ctap2;
pub mod ctaphid;
pub mod requests;
pub mod runner;
pub mod uhid;

use std::collections::BTreeMap;
use std::fmt;
use std::fs::{File, OpenOptions};
use std::io::{self, Read, Write};
use std::sync::mpsc::{self, Sender};
use std::sync::Arc;
use std::thread;

use crate::requests::RequestNumbers;
use crate::runner::{Agent, Input};

/// `UHID_CREATE2` in `enum uhid_event_type` of `include/uapi/linux/uhid.h`.
const UHID_CREATE2: u32 = 11;
/// `UHID_DESTROY` in `enum uhid_event_type` of `include/uapi/linux/uhid.h`.
const UHID_DESTROY: u32 = 1;
/// `BUS_USB` in `include/uapi/linux/input.h`: the key presents itself as a USB device.
const BUS_USB: u16 = 3;
/// USB vendor id used in spike 0094 (pid.codes); a real allocation is a later decision.
const VENDOR: u32 = 0x1209;
/// USB product id used in spike 0094.
const PRODUCT: u32 = 0xF1D0;
/// Device version reported to the kernel.
const VERSION: u32 = 1;
/// HID country code: not localised.
const COUNTRY: u32 = 0;
/// The device name that device listings and browsers show.
const NAME: &str = "Linux Hello security key";
/// What comes before the uid in the `uniq` field; the udev rule matches it.
pub const UNIQ_PREFIX: &str = "linuxhello-uid-";

/// The FIDO HID report descriptor from spike 0094: usage page 0xF1D0 (FIDO Alliance), usage 1
/// (CTAPHID), one 64-byte input report and one 64-byte output report.
pub const FIDO_REPORT_DESCRIPTOR: [u8; 34] = [
    0x06, 0xD0, 0xF1, // Usage Page (FIDO Alliance, 0xF1D0)
    0x09, 0x01, // Usage (CTAPHID)
    0xA1, 0x01, // Collection (Application)
    0x09, 0x20, //   Usage (Input Report Data)
    0x15, 0x00, //   Logical Minimum (0)
    0x26, 0xFF, 0x00, //   Logical Maximum (255)
    0x75, 0x08, //   Report Size (8)
    0x95, 0x40, //   Report Count (64)
    0x81, 0x02, //   Input (Data, Variable, Absolute)
    0x09, 0x21, //   Usage (Output Report Data)
    0x15, 0x00, //   Logical Minimum (0)
    0x26, 0xFF, 0x00, //   Logical Maximum (255)
    0x75, 0x08, //   Report Size (8)
    0x95, 0x40, //   Report Count (64)
    0x91, 0x02, //   Output (Data, Variable, Absolute)
    0xC0, // End Collection
];

/// Offset of `name` in a packed `struct uhid_event` carrying `struct uhid_create2_req`.
const NAME_AT: usize = 4;
/// Offset of `phys`; `name` is 128 bytes.
const PHYS_AT: usize = NAME_AT + 128;
/// Offset of `uniq`; `phys` is 64 bytes.
const UNIQ_AT: usize = PHYS_AT + 64;
/// Offset of `rd_size`; `uniq` is 64 bytes.
const RD_SIZE_AT: usize = UNIQ_AT + 64;
/// Offset of `bus`.
const BUS_AT: usize = RD_SIZE_AT + 2;
/// Offset of `vendor`.
const VENDOR_AT: usize = BUS_AT + 2;
/// Offset of `product`.
const PRODUCT_AT: usize = VENDOR_AT + 4;
/// Offset of `version`.
const VERSION_AT: usize = PRODUCT_AT + 4;
/// Offset of `country`.
const COUNTRY_AT: usize = VERSION_AT + 4;
/// Offset of `rd_data`.
const RD_DATA_AT: usize = COUNTRY_AT + 4;
/// `HID_MAX_DESCRIPTOR_SIZE` in `include/uapi/linux/hid.h`: the size of `rd_data`.
const RD_DATA_LEN: usize = 4096;
/// Length of a `UHID_CREATE2` event: 4376 bytes.
pub const CREATE2_LEN: usize = RD_DATA_AT + RD_DATA_LEN;

/// The bytes of the `UHID_CREATE2` event that creates the security key of `uid`.
#[must_use]
pub fn create2_event(uid: u32) -> Vec<u8> {
    let mut e = vec![0u8; CREATE2_LEN];
    e[..4].copy_from_slice(&UHID_CREATE2.to_le_bytes());
    e[NAME_AT..NAME_AT + NAME.len()].copy_from_slice(NAME.as_bytes());
    // At most 15 + 10 = 25 bytes, well within the 64 of `uniq`; the rest stays NUL.
    let uniq = format!("{UNIQ_PREFIX}{uid}");
    e[UNIQ_AT..UNIQ_AT + uniq.len()].copy_from_slice(uniq.as_bytes());
    // 34 always fits in a u16.
    let rd_size = FIDO_REPORT_DESCRIPTOR.len() as u16;
    e[RD_SIZE_AT..BUS_AT].copy_from_slice(&rd_size.to_le_bytes());
    e[BUS_AT..VENDOR_AT].copy_from_slice(&BUS_USB.to_le_bytes());
    e[VENDOR_AT..PRODUCT_AT].copy_from_slice(&VENDOR.to_le_bytes());
    e[PRODUCT_AT..VERSION_AT].copy_from_slice(&PRODUCT.to_le_bytes());
    e[VERSION_AT..COUNTRY_AT].copy_from_slice(&VERSION.to_le_bytes());
    e[COUNTRY_AT..RD_DATA_AT].copy_from_slice(&COUNTRY.to_le_bytes());
    e[RD_DATA_AT..RD_DATA_AT + FIDO_REPORT_DESCRIPTOR.len()]
        .copy_from_slice(&FIDO_REPORT_DESCRIPTOR);
    e
}

/// The bytes of the `UHID_DESTROY` event: the event type alone.
#[must_use]
pub fn destroy_event() -> Vec<u8> {
    UHID_DESTROY.to_le_bytes().to_vec()
}

/// Opens one new file of `/dev/uhid`. A trait so tests can use a fake.
pub trait Uhid {
    /// One open file; closing (dropping) it removes the device it created.
    type Device: Write;
    /// Opens a new file, which will hold one key.
    ///
    /// # Errors
    ///
    /// Any error from opening the file, such as a missing permission.
    fn open(&self) -> io::Result<Self::Device>;
}

/// A key's file that can be read on one thread and written on another.
pub trait Split {
    /// The half a key's reader blocks on.
    type Reader: Read + Send + 'static;
    /// The half a key's runner writes its answers to.
    type Writer: Write + Send + 'static;
    /// Two more handles on the same open file.
    ///
    /// # Errors
    ///
    /// Any error from making them, such as running out of file descriptors.
    fn split(&self) -> io::Result<(Self::Reader, Self::Writer)>;
}

impl Split for File {
    type Reader = File;
    type Writer = File;
    fn split(&self) -> io::Result<(File, File)> {
        Ok((self.try_clone()?, self.try_clone()?))
    }
}

/// The real `/dev/uhid`.
#[derive(Debug, Default, Clone, Copy)]
pub struct DevUhid;

impl Uhid for DevUhid {
    type Device = File;
    fn open(&self) -> io::Result<File> {
        OpenOptions::new().read(true).write(true).open("/dev/uhid")
    }
}

/// What [`Keys::create`] did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Created {
    /// A new key now exists for the uid.
    New,
    /// The uid already had a key; nothing was done.
    AlreadyThere,
}

/// What [`Keys::remove`] did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Removed {
    /// The uid's key was removed.
    Gone,
    /// The uid had no key; nothing was done.
    NotThere,
}

/// Why [`Keys::create`] failed. In both cases no key exists for the uid afterwards.
#[derive(Debug)]
pub enum Error {
    /// `/dev/uhid` could not be opened.
    Open(io::Error),
    /// The `UHID_CREATE2` event could not be written, or the key's runner could not be started;
    /// the key was removed and the file closed again.
    Write(io::Error),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Open(e) => write!(f, "cannot open /dev/uhid: {e}"),
            Self::Write(e) => write!(f, "cannot create the security key: {e}"),
        }
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Open(e) | Self::Write(e) => Some(e),
        }
    }
}

/// Starts the runner of a new key on its file and returns the sender of the runner's input.
type Start<D> = Box<dyn Fn(u32, &D) -> io::Result<Sender<Input>> + Send>;

/// One key: its open file and, with runners, the sender of its runner's input.
struct Key<D> {
    /// The file that created the key.
    device: D,
    /// The runner's input; `None` for a set made with [`Keys::new`].
    runner: Option<Sender<Input>>,
}

/// The security keys that exist now: at most one per uid, each with its own open file.
/// Dropping the set removes every key, as [`Keys::remove`] does.
pub struct Keys<U: Uhid> {
    /// Opens a new file for each key.
    uhid: U,
    /// Each uid that has a key.
    open: BTreeMap<u32, Key<U::Device>>,
    /// Starts a key's runner; `None` for a set made with [`Keys::new`].
    start: Option<Start<U::Device>>,
}

impl<U: Uhid> Keys<U> {
    /// An empty set that opens files through `uhid`.
    #[must_use]
    pub fn new(uhid: U) -> Self {
        Self {
            uhid,
            open: BTreeMap::new(),
            start: None,
        }
    }

    /// Creates the key of `uid`, unless it already has one (ADR-0025, decision 3).
    ///
    /// # Errors
    ///
    /// [`Error::Open`] or [`Error::Write`]; the uid then has no key.
    pub fn create(&mut self, uid: u32) -> Result<Created, Error> {
        if self.open.contains_key(&uid) {
            return Ok(Created::AlreadyThere);
        }
        let mut device = self.uhid.open().map_err(Error::Open)?;
        // On failure `device` is dropped here, which closes the file.
        device
            .write_all(&create2_event(uid))
            .map_err(Error::Write)?;
        let runner = match &self.start {
            None => None,
            Some(start) => match start(uid, &device) {
                Ok(to) => Some(to),
                Err(e) => {
                    // Fail closed: no key stays without a runner to answer for it.
                    destroy(device);
                    return Err(Error::Write(e));
                }
            },
        };
        self.open.insert(uid, Key { device, runner });
        Ok(Created::New)
    }

    /// Removes the key of `uid`, if it has one. Its runner, if any, is told to stop first; its
    /// reader ends on the `UHID_STOP` that the removal makes the kernel send.
    pub fn remove(&mut self, uid: u32) -> Removed {
        let Some(Key { device, runner }) = self.open.remove(&uid) else {
            return Removed::NotThere;
        };
        if let Some(to) = runner {
            // The runner may have ended already, after a failed write.
            let _ = to.send(Input::Stop);
        }
        destroy(device);
        Removed::Gone
    }

    /// Passes the Agent's `CtapStatus(request, status)` to every runner. Request numbers are
    /// unique across keys (#577), and a runner ignores a number it has not in flight, so only the
    /// key that owns the request acts on it.
    pub fn status(&self, request: u32, status: u8) {
        for to in self.open.values().filter_map(|key| key.runner.as_ref()) {
            let _ = to.send(Input::Status { request, status });
        }
    }

    /// The sender of the runner of `uid`, for tests.
    #[cfg(test)]
    fn runner(&self, uid: u32) -> Option<Sender<Input>> {
        self.open.get(&uid).and_then(|key| key.runner.clone())
    }

    /// The uids that have a key, in ascending order.
    #[must_use]
    pub fn uids(&self) -> Vec<u32> {
        self.open.keys().copied().collect()
    }
}

impl<U: Uhid> Keys<U>
where
    U::Device: Split + 'static,
{
    /// An empty set that opens files through `uhid` and starts a runner for each key it creates
    /// (#578): a reader thread ([`runner::read_events`]) and a runner thread
    /// ([`runner::run_key`]) on the key's file, which call `agent` and take their request numbers
    /// from `numbers`.
    #[must_use]
    pub fn with_runners<A: Agent>(uhid: U, agent: Arc<A>, numbers: Arc<RequestNumbers>) -> Self {
        let start = move |uid: u32, device: &U::Device| -> io::Result<Sender<Input>> {
            let (reader, writer) = device.split()?;
            let (to, inputs) = mpsc::channel();
            let from_file = to.clone();
            // The reader first: if the runner cannot start, the caller removes the key, and the
            // reader ends on the kernel's UHID_STOP.
            thread::Builder::new()
                .name(format!("ctap-read-{uid}"))
                .spawn(move || runner::read_events(reader, from_file))?;
            let me = to.clone();
            let agent = Arc::clone(&agent);
            let numbers = Arc::clone(&numbers);
            thread::Builder::new()
                .name(format!("ctap-key-{uid}"))
                .spawn(move || runner::run_key(uid, writer, agent, numbers, inputs, me))?;
            Ok(to)
        };
        Self {
            uhid,
            open: BTreeMap::new(),
            start: Some(Box::new(start)),
        }
    }
}

impl<U: Uhid> Drop for Keys<U> {
    fn drop(&mut self) {
        for uid in self.uids() {
            self.remove(uid);
        }
    }
}

/// Writes `UHID_DESTROY` to `device` and closes it. Best effort: closing the last handle on the
/// file removes the key even if the write fails. With a runner, the reader and the runner hold
/// handles of their own, so the write is what removes the key at once.
fn destroy<D: Write>(mut device: D) {
    let _ = device.write_all(&destroy_event());
    drop(device);
}

#[cfg(test)]
mod tests;
