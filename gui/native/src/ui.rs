//! Parts the app and the approval helper share.

use nsh_base::{Theme, button, theme};
use nsh_core::prelude::*;

/// A component mounted with sloosh's theme.
pub fn root<C: Component>() -> nsh_core::element::Root
where
    C::Props: Default,
{
    let theme = Theme::from_json(include_str!("theme.json")).expect("theme.json is a theme");
    nsh_core::element::Root::of::<C>().tokens(theme.into_tokens())
}

#[derive(Clone, Copy, PartialEq)]
pub enum Emphasis {
    Solid,
    Outline,
    Ghost,
}

pub fn action(
    label: impl Fn() -> &'static str + 'static,
    emphasis: Emphasis,
    disabled: impl Fn() -> bool + 'static,
    on_press: impl Fn() + 'static,
) -> impl IntoElement {
    button()
        .disabled(disabled)
        .on_press(on_press)
        .flex_row()
        .items_center()
        .justify_center()
        .h(px(32.0))
        // A ghost label lines up with the content edge above it.
        .px(px(if emphasis == Emphasis::Ghost {
            0.0
        } else {
            12.0
        }))
        .rounded(move || Length::from(theme().radius))
        .when(emphasis == Emphasis::Outline, |s| {
            s.border_1().border_color(move || theme().border)
        })
        .when(emphasis == Emphasis::Solid, |s| {
            s.bg(move || theme().primary)
        })
        .hover(|s| s.opacity(0.85))
        .active(|s| s.opacity(0.7))
        .disabled_style(|s| s.opacity(0.4))
        .child(
            text(label)
                .text_size(px(13.0))
                .font_weight(FontWeight::MEDIUM)
                .text_color(move || match emphasis {
                    Emphasis::Solid => theme().primary_foreground,
                    Emphasis::Outline => theme().foreground,
                    Emphasis::Ghost => theme().muted_foreground,
                }),
        )
}
