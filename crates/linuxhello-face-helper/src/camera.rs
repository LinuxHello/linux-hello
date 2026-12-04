//! Asks a camera which picture formats it can deliver: the one `ioctl` call the face helper makes,
//! and the only `unsafe` code in it (AGENTS.md invariant 4; ADR-0023, amendment of 2026-12-04;
//! #141).
//!
//! In plain words: Linux cameras are driven through Video4Linux2 (V4L2), the kernel's interface for
//! video devices such as `/dev/video2`. A program asks such a device what it can do with `ioctl`, a
//! system call that passes a structure to the driver and gets it back filled in. The request
//! `VIDIOC_ENUM_FMT` returns the formats one by one, by index, until the driver answers `EINVAL`
//! ("no format with that index"). Each format is named by four letters, such as `YUYV` for an
//! ordinary colour camera and `GREY` for an 8-bit greyscale one. An infrared camera, the kind a
//! printed photograph does not fool as easily, delivers greyscale pictures; the decision of what
//! counts as infrared is made in safe code (`crate::is_infrared`), not here.
//!
//! Why `unsafe`: Rust cannot check that a structure handed to the kernel has the layout the kernel
//! expects, so every `ioctl` is `unsafe`. This module keeps that to one call, with a structure that
//! copies `struct v4l2_fmtdesc` from `<linux/videodev2.h>` field by field, and a test at compile
//! time that its size is the kernel's 64 bytes. It uses `rustix`, which the helper already depends
//! on, and adds no dependency.
//!
//! C4 component: `faceCamera` ([workspace.dsl](https://github.com/LinuxHello/linux-hello-architecture/blob/main/workspace.dsl))

#![allow(unsafe_code)]

use std::fs::File;

use rustix::io::Errno;
use rustix::ioctl::{ioctl, opcode, Opcode, Updater};

/// The most formats that are asked for; a camera offers a handful, so more means a driver that
/// never says "no more".
const MAX_FORMATS: u32 = 64;

/// `V4L2_BUF_TYPE_VIDEO_CAPTURE`: the formats of a device that captures single-plane video, which
/// is what a webcam and an infrared camera are.
const VIDEO_CAPTURE: u32 = 1;

/// `struct v4l2_fmtdesc`, field by field as `<linux/videodev2.h>` declares it.
#[repr(C)]
struct FormatDescription {
    /// Which format to describe, from 0; set by the caller.
    index: u32,
    /// The kind of device the formats are for (`enum v4l2_buf_type`); set by the caller.
    kind: u32,
    /// Flags of the format, such as "compressed"; set by the driver.
    flags: u32,
    /// A name for people, such as "8-bit Greyscale"; set by the driver.
    description: [u8; 32],
    /// The four letters of the format, as a little-endian number; set by the driver.
    pixel_format: u32,
    /// The media bus code; set by some drivers.
    mbus_code: u32,
    /// Kept zero for the kernel.
    reserved: [u32; 3],
}

const _: () = assert!(std::mem::size_of::<FormatDescription>() == 64);

/// `VIDIOC_ENUM_FMT`, `_IOWR('V', 2, struct v4l2_fmtdesc)`.
const ENUM_FMT: Opcode = opcode::read_write::<FormatDescription>(b'V', 2);

/// The picture formats `device`, an open V4L2 video device, can capture, as four-letter codes in
/// the kernel's number form; at most [`MAX_FORMATS`].
///
/// # Errors
///
/// When the driver refuses the request for another reason than "no more formats": for example
/// `ENOTTY` for a file that is not a video device, which `a_file_that_is_not_a_camera_has_no_formats`
/// checks.
pub fn formats(device: &File) -> std::io::Result<Vec<u32>> {
    let mut found = Vec::new();
    for index in 0..MAX_FORMATS {
        let mut description = FormatDescription {
            index,
            kind: VIDEO_CAPTURE,
            flags: 0,
            description: [0; 32],
            pixel_format: 0,
            mbus_code: 0,
            reserved: [0; 3],
        };
        // SAFETY: `ENUM_FMT` is `VIDIOC_ENUM_FMT`, and the kernel reads and writes exactly one
        // `struct v4l2_fmtdesc` for it, whose layout `FormatDescription` copies (`repr(C)`, the
        // same fields in the same order, 64 bytes as the assertion above checks). The structure
        // lives on this stack frame and is borrowed mutably for the whole call, so the kernel
        // writes into memory that nothing else uses. The driver fills in only that structure.
        let asked = unsafe {
            ioctl(
                device,
                Updater::<ENUM_FMT, FormatDescription>::new(&mut description),
            )
        };
        match asked {
            Ok(()) => found.push(description.pixel_format),
            Err(Errno::INVAL) => break,
            Err(error) => return Err(error.into()),
        }
    }
    Ok(found)
}

#[cfg(test)]
mod tests {
    use super::formats;

    #[test]
    fn a_file_that_is_not_a_camera_has_no_formats() {
        let file = tempfile::tempfile().expect("a temporary file");
        assert!(formats(&file).is_err());
    }
}
