//! egui lays text out itself: one glyph per `char`, left to right, with no
//! script shaping and no bidirectional-algorithm support. That's fine for
//! Latin, but it's why Persian text showed up as disconnected letters (or,
//! before a Persian-capable font was bundled, as empty boxes): Arabic-script
//! letters need to be joined into their initial/medial/final/isolated forms,
//! and right-to-left runs need to be reordered before anything simply walks
//! the string left to right.
//!
//! `unicode-shaper` (a small, pure-Rust port of the relevant subset of ICU)
//! does both of those in one pass and hands back a string in "visual order"
//! -- i.e. already safe to feed through a dumb left-to-right-only layouter
//! like egui's. So every piece of UI text in this app is run through [`t`]
//! before it reaches egui, and nowhere else: calling it twice on the same
//! text (e.g. by wrapping both a `RichText::new(..)` and the widget it's
//! passed to) would reorder an already-reordered run right back to front.
//!
//! Pure Latin/number text passes through unchanged, so it's always safe to
//! wrap -- there's no need to check whether a given string actually contains
//! Persian/Arabic before calling this.

use unicode_shaper::{
    shape_unicode, U_SHAPE_DIRECTION_OUTPUT_BIDI, U_SHAPE_LETTERS_MASK, U_SHAPE_LETTERS_SHAPE,
    U_SHAPE_TEXT_DIRECTION_LOGICAL, U_SHAPE_TEXT_DIRECTION_MASK,
};

const OPTIONS: u32 = (U_SHAPE_LETTERS_SHAPE & U_SHAPE_LETTERS_MASK)
    | (U_SHAPE_TEXT_DIRECTION_LOGICAL & U_SHAPE_TEXT_DIRECTION_MASK)
    | U_SHAPE_DIRECTION_OUTPUT_BIDI;

/// Shape + bidi-reorder a piece of UI text for display. Call this exactly
/// once per piece of text, at the point where the raw string is produced
/// (either right before `RichText::new(..)`, or right before handing a plain
/// `&str`/`String` to an egui widget) -- never both, and never on a value
/// that has already been through `t()`.
pub fn t(s: impl AsRef<str>) -> String {
    let utf16: Vec<u16> = s.as_ref().encode_utf16().collect();
    let shaped = shape_unicode(&utf16, &OPTIONS);
    String::from_utf16_lossy(&shaped)
}
