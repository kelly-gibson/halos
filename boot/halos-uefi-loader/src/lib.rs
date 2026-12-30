//! Pure `#![forbid(unsafe_code)]` host-testable validation modules of
//! `boot/halos-uefi-loader` (`ARCH-QA-LOG QA-036`).

#![no_std]
#![forbid(unsafe_code)]

pub mod elf;
pub mod memmap;
