//! Minimal safe entry & `.note.halos` shim (`QA-029 §1–§2`); all logic is in `#![forbid(unsafe_code)]` [`driver`].
#![no_std]
#![no_main]

mod driver;

use core::panic::PanicInfo;
use driver::{SLOT_DEVICE_IO, SLOT_IO_QUEUE, SLOT_IRQ_NOTIFY, SLOT_RNG_REPLY, SLOT_RNG_REQ};
use halos_abi::{IoClass, SLOT_FLAG_OPTIONAL};
use halos_rt::TYPED_SLOT_HEAP;

halos_rt::halos_note_stackful!(64);
halos_rt::halos_note_cspace_schema!([
    TYPED_SLOT_HEAP.default_spec(),
    SLOT_RNG_REQ.default_spec(),
    SLOT_RNG_REPLY.default_spec(),
    SLOT_DEVICE_IO.spec(IoClass::MMIO.0 | IoClass::DMA.0 | IoClass::IRQ.0, SLOT_FLAG_OPTIONAL),
    SLOT_IO_QUEUE.spec(0, SLOT_FLAG_OPTIONAL),
    SLOT_IRQ_NOTIFY.default_spec(),
]);
halos_rt::halos_entry_stackful_safe!(driver::run);

#[panic_handler]
fn panic(_info: &PanicInfo) -> ! {
    halos_rt::trap_invalid_poll()
}
