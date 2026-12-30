//! Minimal safe entry & `.note.halos` shim (`QA-029 §1–§2`); all logic is in `#![forbid(unsafe_code)]` [`driver`].
#![no_std]
#![no_main]

mod driver;

use core::panic::PanicInfo;
use driver::{SLOT_ALT_REPLY, SLOT_ALT_REQ, SLOT_BLK_REPLY, SLOT_BLK_REQ, SLOT_DEVICE_IO, SLOT_IO_QUEUE, SLOT_IRQ_NOTIFY};
use halos_abi::{IoClass, SLOT_FLAG_OPTIONAL};
use halos_rt::TYPED_SLOT_HEAP;

halos_rt::halos_note_stackful!(64);
halos_rt::halos_note_cspace_schema!([
    TYPED_SLOT_HEAP.default_spec(),
    SLOT_BLK_REQ.default_spec(),
    SLOT_BLK_REPLY.default_spec(),
    SLOT_DEVICE_IO.spec(IoClass::MMIO.0 | IoClass::DMA.0 | IoClass::IRQ.0, SLOT_FLAG_OPTIONAL),
    SLOT_IO_QUEUE.spec(0, SLOT_FLAG_OPTIONAL),
    SLOT_IRQ_NOTIFY.default_spec(),
    SLOT_ALT_REQ.spec(0, SLOT_FLAG_OPTIONAL),
    SLOT_ALT_REPLY.spec(0, SLOT_FLAG_OPTIONAL),
]);
halos_rt::halos_entry_stackful_safe!(driver::run);

#[panic_handler]
fn panic(_info: &PanicInfo) -> ! {
    halos_rt::trap_invalid_poll()
}
