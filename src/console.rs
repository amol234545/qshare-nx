use alloc::boxed::Box;
use alloc::sync::Arc;
use core::fmt::{self, Write};
use core::sync::atomic::{AtomicBool, Ordering};

use embedded_graphics::framebuffer::{buffer_size, Framebuffer};
use embedded_graphics::mono_font::{ascii::FONT_6X10, MonoTextStyle};
use embedded_graphics::pixelcolor::raw::LittleEndian;
use embedded_graphics::pixelcolor::Rgb888;
use embedded_graphics::prelude::*;
use embedded_graphics::primitives::{PrimitiveStyle, Rectangle};
use embedded_graphics::text::Text;
use embedded_term::TextOnGraphic;

use nx::console::vty::PersistentBufferedCanvas;
use nx::gpu;
use nx::result::Result;
use nx::sync::RwLock;

pub const WIDTH: usize = 1280;
pub const HEIGHT: usize = 720;
const FB_BYTES: usize = buffer_size::<Rgb888>(WIDTH, HEIGHT);

type ScreenBuffer =
    Framebuffer<Rgb888, <Rgb888 as PixelColor>::Raw, LittleEndian, WIDTH, HEIGHT, FB_BYTES>;

// Raw pointer DrawTarget wrapper so ScreenConsole can own both the heap Framebuffer
// and the embedded-term Console without self-referential lifetime issues.
struct RawFramebufferTarget(*mut ScreenBuffer);

impl OriginDimensions for RawFramebufferTarget {
    fn size(&self) -> Size {
        Size::new(WIDTH as u32, HEIGHT as u32)
    }
}

impl DrawTarget for RawFramebufferTarget {
    type Color = Rgb888;
    type Error = core::convert::Infallible;

    fn draw_iter<I>(&mut self, pixels: I) -> core::result::Result<(), Self::Error>
    where
        I: IntoIterator<Item = Pixel<Self::Color>>,
    {
        unsafe { (*self.0).draw_iter(pixels) }
    }

    fn fill_contiguous<I>(
        &mut self,
        area: &Rectangle,
        colors: I,
    ) -> core::result::Result<(), Self::Error>
    where
        I: IntoIterator<Item = Self::Color>,
    {
        unsafe { (*self.0).fill_contiguous(area, colors) }
    }

    fn fill_solid(
        &mut self,
        area: &Rectangle,
        color: Self::Color,
    ) -> core::result::Result<(), Self::Error> {
        unsafe { (*self.0).fill_solid(area, color) }
    }

    fn clear(&mut self, color: Self::Color) -> core::result::Result<(), Self::Error> {
        unsafe { (*self.0).clear(color) }
    }
}

pub struct ScreenConsole {
    canvas: PersistentBufferedCanvas,
    offscreen: Box<ScreenBuffer>,
    term:
        embedded_term::Console<embedded_term::TextBufferCache<TextOnGraphic<RawFramebufferTarget>>>,
    verbose: Option<Arc<AtomicBool>>,
}

impl ScreenConsole {
    pub fn new() -> Result<Self> {
        let gpu_ctx = Arc::new(RwLock::new(gpu::Context::new(
            gpu::NvDrvServiceKind::Applet,
            gpu::ViServiceKind::System,
            0x40000,
        )?));

        let surface = gpu::canvas::CanvasManager::new_stray(
            gpu_ctx,
            Default::default(),
            2,
            gpu::BlockLinearHeights::FourGobs,
        )?;

        let canvas = PersistentBufferedCanvas::new(surface);

        // Zero-initialize directly in heap RAM so we never touch the stack
        let mut offscreen: Box<ScreenBuffer> = unsafe {
            let mut uninit = Box::<ScreenBuffer>::new_uninit();
            uninit.as_mut_ptr().write_bytes(0, 1);
            uninit.assume_init()
        };

        let target = RawFramebufferTarget(&mut *offscreen as *mut ScreenBuffer);
        let text_buffer = TextOnGraphic::new(target, WIDTH as u32, HEIGHT as u32);
        let term = embedded_term::Console::on_cached_text_buffer(text_buffer);

        Ok(Self {
            canvas,
            offscreen,
            term,
            verbose: None,
        })
    }

    pub fn set_verbose_flag(&mut self, verbose: Arc<AtomicBool>) {
        self.verbose = Some(verbose);
    }

    pub fn write_always(&mut self, text: &str) {
        let _ = self.term.write_str(text);
    }

    pub fn draw_progress(&mut self, filename: &str, received: u64, total: u64) {
        let percent = if total == 0 {
            0
        } else {
            ((received.saturating_mul(100) / total).min(100)) as u32
        };

        let label = alloc::format!("{:.100}  {}%", filename, percent);
        let label_background = Rectangle::new(Point::new(72, 628), Size::new(1136, 28))
            .into_styled(PrimitiveStyle::with_fill(Rgb888::new(18, 26, 24)));
        let _ = label_background.draw(&mut *self.offscreen);
        let text_style = MonoTextStyle::new(&FONT_6X10, Rgb888::new(235, 242, 238));
        let _ = Text::new(&label, Point::new(80, 646), text_style).draw(&mut *self.offscreen);

        let track = Rectangle::new(Point::new(80, 660), Size::new(1120, 22))
            .into_styled(PrimitiveStyle::with_fill(Rgb888::new(30, 42, 39)));
        let _ = track.draw(&mut *self.offscreen);

        let fill_width = (1120u32 * percent) / 100;
        if fill_width > 0 {
            let fill = Rectangle::new(Point::new(80, 660), Size::new(fill_width, 22))
                .into_styled(PrimitiveStyle::with_fill(Rgb888::new(133, 205, 151)));
            let _ = fill.draw(&mut *self.offscreen);
        }
    }

    /// Blits the entire offscreen terminal buffer to the Switch display in one flush.
    pub fn present(&mut self) {
        let screen_area = Rectangle::new(Point::zero(), Size::new(WIDTH as u32, HEIGHT as u32));
        let _ = self.canvas.fill_contiguous(
            &screen_area,
            self.offscreen
                .data()
                .chunks_exact(3)
                .map(|px| Rgb888::new(px[0], px[1], px[2])),
        );
    }
}

impl Write for ScreenConsole {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        if self
            .verbose
            .as_ref()
            .is_some_and(|flag| flag.load(Ordering::Relaxed))
        {
            self.term.write_str(s)
        } else if self.verbose.is_none() {
            self.term.write_str(s)
        } else {
            Ok(())
        }
    }
}
