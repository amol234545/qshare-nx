#![no_std]
#![no_main]
extern crate alloc;
extern crate nx;
mod connection;
mod console;
mod d2d;
mod discovery;
mod mdns;
mod notifications;
mod protos;
mod receive;
mod server;
mod transport;
mod util;
use console::ScreenConsole;
use core::{fmt::Write, panic};
use nx::diag::{abort, log};
use nx::{svc, util as nx_util};
nx::rrt0_define_module_name!("qshare-nx");
#[no_mangle]
pub fn initialize_heap(hbl_heap: nx_util::PointerAndSize) -> nx_util::PointerAndSize {
    if hbl_heap.is_valid() {
        return hbl_heap;
    }

    let heap_size: usize = 0x10000000;

    let heap_address = match svc::set_heap_size(heap_size) {
        Ok(address) => address,
        Err(rc) => abort::abort(abort::AbortLevel::SvcBreak(), rc),
    };

    nx_util::PointerAndSize::new(heap_address, heap_size)
}

#[no_mangle]
pub fn main() {
    server::run();
}

#[cfg(not(test))]
#[panic_handler]
fn panic_handler(info: &panic::PanicInfo) -> ! {
    if let Ok(mut console) = ScreenConsole::new() {
        let _ = writeln!(console, "PANIC:\n{}", info);
        console.present();
        let _ = svc::sleep_thread(15_000_000_000);
    }

    nx_util::simple_panic_handler::<log::lm::LmLogger>(info, abort::AbortLevel::SvcBreak())
}
