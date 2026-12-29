//! UI text helper. The interface is English only, so no script shaping or
//! bidirectional reordering is needed and text passes through unchanged.

/// Return a piece of UI text ready to hand to egui.
pub fn t(s: impl AsRef<str>) -> String {
    s.as_ref().to_owned()
}
