//! Which window gets Enter and Escape.
//!
//! The windows of egui do not keep the user from working elsewhere, and a text field that gets Enter
//! gives up the focus without taking the key away. So it is decided before egui sees the input of a
//! frame who has the keyboard: a dialog takes a key only if it is meant for it.

use egui::{
    vec2, Context, Event, Id, Key, LayerId, Order, PointerButton, Rangef, RawInput, Vec2, WidgetRect,
};
use std::collections::{HashMap, HashSet};

/// Seconds until a question that comes up by itself can have been seen. A key that comes earlier was
/// pressed for something else.
const TIME_TO_SEE_IT: f64 = 0.25;
/// Who has not typed for so many seconds wants to answer the message that covers the text.
const TYPING_PAUSE: f64 = 1.0;
/// The second click of a double click belongs to what the first one has opened, and a key that is
/// pressed twice to what the first press has closed.
const TWICE: f64 = 0.5;

/// What Enter and Escape mean for a dialog.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct DialogKeys {
    /// Press the default button.
    pub enter: bool,
    /// The same, but in a text field of the dialog. In one with several lines the key belongs to
    /// the text.
    pub enter_in_text: bool,
    /// Cancel or close.
    pub escape: bool,
}

impl DialogKeys {
    /// Enter, also in any text field with a single line. Those have to be drawn already.
    pub fn confirms(self, ctx: &Context) -> bool {
        self.enter || (self.enter_in_text && !ctx.text_edit_focused())
    }
}

/// The window that has the keyboard in this frame, and its key.
#[derive(Debug, Clone, Copy, Default)]
struct Routed {
    window: Option<Id>,
    keys: DialogKeys,
}

fn routed_id() -> Id {
    Id::new("dialog_keys")
}

/// What is known about the windows that have been shown.
#[derive(Clone, Default)]
struct Known {
    windows: HashSet<Id>,
    /// Those that come up by themselves.
    asked: HashMap<Id, Asked>,
    /// Text fields where Tab is a part of the text.
    tab_texts: HashSet<Id>,
}

#[derive(Clone, Copy)]
struct Asked {
    /// To notice the next question in the same window.
    question: Id,
    since: f64,
    is_message: bool,
}

impl Asked {
    fn is_seen(&self, now: f64) -> bool {
        now - self.since >= TIME_TO_SEE_IT
    }
}

/// Follows where the user works.
#[derive(Default)]
pub(crate) struct KeyboardRouter {
    /// The windows of the last frame, the one on top last.
    windows: Vec<LayerId>,
    /// When the one on top has come up.
    top_since: f64,
    /// When it was uncovered, if it was open before.
    uncovered_at: Option<f64>,
    /// Those that were open when the user clicked beside them, and that were not clicked since.
    left: HashSet<LayerId>,
    owner: Option<LayerId>,
    /// Those of Enter, Escape and Space that are held down.
    down: HashSet<Key>,
    /// Those of them that nobody has got. What follows until the release is not a new press.
    swallowed: HashSet<Key>,
    last_typed: f64,
    /// When a key was taken from the text that has the focus, for a message that covered it.
    answered_at: Option<f64>,
    /// Tab and what came after it.
    held: Vec<Event>,
    /// Frames until egui is done with a Tab.
    tab_frames: u8,
    is_tab_down: bool,
    /// The widget of the owner that had the focus in the last frame.
    last_focus: Option<Id>,
    /// The widgets that had the focus when something else covered their windows.
    remembered: HashMap<LayerId, Id>,
}

/// A Tab is held back in the first frame, given to egui in the second one, and has moved the focus
/// at the end of the third one. What came after it has to wait for that.
const TAB_FRAMES: u8 = 3;

impl KeyboardRouter {
    /// To be called with the input of every frame, before egui gets it. `is_unsure` is set for a
    /// moment after the program has become the active one: a key can still be held down for the
    /// other program then, and a click may only have been meant to get here.
    pub fn route(&mut self, ctx: &Context, raw: &mut RawInput, is_unsure: bool) {
        let now = raw.time.unwrap_or_else(|| {
            ctx.input(|input| input.time + f64::from(input.predicted_dt))
        });
        let known: Known = ctx.data(|data| data.get_temp(known_id())).unwrap_or_default();
        self.undo_focus_move(ctx);
        let mut focused = ctx.memory(|memory| memory.focused());
        let is_text = ctx.text_edit_focused();
        let layer_of_focus = focused.and_then(|id| layer_of(ctx, id));
        let keeps_tab = focused.is_some_and(|id| known.tab_texts.contains(&id));

        self.tab_frames = self.tab_frames.saturating_sub(1);
        let mut events = self.next_events(raw, keeps_tab);

        self.follow_windows(open_windows(ctx, &known), now);
        let top = self.windows.last().copied();
        let in_panels = top.is_some_and(|top| self.left.contains(&top));
        let is_popup_open = egui::Popup::is_any_open(ctx);
        // Whoever types a text has the keyboard, whatever has come up meanwhile. Only a message that
        // was there for a while is answered first, as that does no harm.
        let has_paused = now - self.top_since.max(self.last_typed) >= TYPING_PAUSE;
        let answered_at = self.answered_at.filter(|at| *at > self.last_typed);
        let is_covered = is_text
            && !in_panels
            && layer_of_focus != top
            && top.and_then(|top| known.asked.get(&top.id)).is_some_and(|asked| asked.is_message)
            && (has_paused || answered_at.is_some());
        let is_typing = is_text && !is_covered;
        let owner = if is_typing {
            layer_of_focus.filter(|layer| layer.order != Order::Background)
        } else {
            top
        };
        if owner != self.owner {
            // Something that has come up can take the focus at once.
            if let (Some(before), Some(last)) = (self.owner, self.last_focus.take()) {
                if self.windows.contains(&before) && layer_of(ctx, last) == Some(before) {
                    self.remembered.insert(before, last);
                }
            }
            self.owner = owner;
        }
        if focused.is_none() {
            focused = self.owner.and_then(|owner| self.remembered.remove(&owner));
            focused = focused.filter(|id| layer_of(ctx, *id) == self.owner);
            if let Some(focused) = focused {
                ctx.memory_mut(|memory| memory.request_focus(focused));
            }
        }
        // What the key would do cannot have been seen.
        let is_early = match self.owner {
            Some(owner) => {
                let is_uncovered = |at| now - at < TIME_TO_SEE_IT && self.last_typed < at;
                known.asked.get(&owner.id).is_some_and(|asked| !asked.is_seen(now))
                    || (top == Some(owner) && self.uncovered_at.is_some_and(is_uncovered))
            }
            None => false,
        };
        // It was meant for the message that the first press has closed, and not for the text.
        let is_second = is_typing && answered_at.is_some_and(|at| now - at < TWICE);

        if self.owner.is_some() && self.tab_frames == 0 && !keeps_tab {
            if let Some(tab) = events.iter().position(is_tab) {
                self.held = events.split_off(tab);
                self.tab_frames = TAB_FRAMES;
            }
        }

        let mut keys = DialogKeys::default();
        let mut is_decided = false;
        let mut has_clicked = false;
        for event in events {
            let mut is_dropped = false;
            match &event {
                Event::WindowFocused(false) => {
                    self.down.clear();
                    self.swallowed.clear();
                }
                Event::PointerButton {
                    pos,
                    pressed: true,
                    button,
                    ..
                } => {
                    self.follow_click(ctx, *pos, *button, is_unsure, now);
                    // What it does is not known yet.
                    has_clicked = true;
                }
                Event::Text(_) | Event::Paste(_) | Event::Ime(_) if is_text => {
                    self.last_typed = now;
                }
                Event::Key {
                    key, pressed: false, ..
                } => {
                    self.down.remove(key);
                    self.swallowed.remove(key);
                }
                Event::Key {
                    key: key @ (Key::Enter | Key::Escape | Key::Space),
                    modifiers,
                    ..
                } => {
                    let is_held = !self.down.insert(*key);
                    // Menus get their keys from egui.
                    let is_plain = modifiers.is_none() && !is_popup_open;
                    let is_meant = is_plain && self.owner.is_some();
                    if is_held && self.swallowed.contains(key) {
                        is_dropped = true;
                    } else if is_plain && is_second && *key != Key::Space {
                        is_dropped = true;
                    } else if is_meant
                        && (is_early || (!is_typing && (is_held || is_unsure || has_clicked)))
                    {
                        // It was pressed for something else. A button with the focus would take it.
                        is_dropped = *key != Key::Space || !is_typing;
                    } else if !is_meant || is_held || is_unsure || is_decided || has_clicked {
                        // Only the first key counts.
                    } else if *key != Key::Space {
                        is_decided = true;
                        if *key == Key::Escape {
                            keys.escape = true;
                        } else if is_typing {
                            keys.enter_in_text = true;
                        } else {
                            // Another widget with the focus is pressed by Enter itself.
                            keys.enter = (focused.is_none() || is_covered) && !in_panels;
                        }
                        if is_covered {
                            is_dropped = true;
                            self.answered_at = Some(now);
                        }
                    }
                    if is_dropped {
                        self.swallowed.insert(*key);
                    } else if is_typing {
                        // In a text of several lines, it is a new line.
                        self.last_typed = now;
                    }
                }
                Event::Key { .. } if is_text => self.last_typed = now,
                Event::Key {
                    key: key @ (Key::ArrowUp | Key::ArrowDown | Key::ArrowLeft | Key::ArrowRight),
                    modifiers,
                    ..
                } if modifiers.is_none() && self.owner.is_some() => {
                    // egui would look for the next widget in all windows, and after the other keys
                    // of this frame. Only the way from a button into its menu is left to it.
                    if let Some(from) = focused {
                        is_dropped = !is_popup_open || layer_of(ctx, from) != self.owner;
                        let next = neighbour(ctx, from, *key).filter(|_| is_dropped && !is_decided);
                        if let Some(next) = next {
                            // A number that was typed there and given up would come back.
                            ctx.data_mut(|data| data.remove::<String>(next));
                            ctx.memory_mut(|memory| memory.request_focus(next));
                            focused = Some(next);
                        }
                    }
                }
                _ => {}
            }
            if !is_dropped {
                raw.events.push(event);
            }
        }

        let routed = Routed {
            window: self.owner.map(|layer| layer.id),
            keys,
        };
        ctx.data_mut(|data| data.insert_temp(routed_id(), routed));
    }

    /// The events of this frame. Nothing else comes with a Tab, or before it has moved the focus, as
    /// it is not known yet who gets that.
    fn next_events(&mut self, raw: &mut RawInput, keeps_tab: bool) -> Vec<Event> {
        let mut events = std::mem::take(&mut self.held);
        for event in raw.events.drain(..) {
            match &event {
                Event::WindowFocused(false) => self.is_tab_down = false,
                Event::Key {
                    key: Key::Tab,
                    pressed,
                    ..
                } => {
                    let is_repeated = self.is_tab_down && *pressed;
                    self.is_tab_down = *pressed;
                    // The key can be repeated faster than it is dealt with.
                    let is_waiting = self.tab_frames > 0 || events.iter().any(is_tab);
                    if is_repeated && is_waiting && !keeps_tab {
                        continue;
                    }
                }
                _ => {}
            }
            events.push(event);
        }
        match TAB_FRAMES - self.tab_frames {
            1 => self.held = events.split_off(1),
            2 => self.held = std::mem::take(&mut events),
            _ => {}
        }
        events
    }

    /// egui moves the focus with the arrow keys after everything is drawn, and to any window.
    fn undo_focus_move(&self, ctx: &Context) {
        let focused = ctx.memory(|memory| memory.focused());
        if let (Some(last), Some(focused)) = (self.last_focus, focused) {
            if focused != last && layer_of(ctx, focused).is_some_and(|layer| self.is_behind(layer)) {
                ctx.memory_mut(|memory| memory.request_focus(last));
            }
        }
    }

    /// Whether something else than the window that has the keyboard.
    fn is_behind(&self, layer: LayerId) -> bool {
        layer.order == Order::Background
            || (Some(layer) != self.owner && self.windows.contains(&layer))
    }

    fn follow_windows(&mut self, windows: Vec<LayerId>, now: f64) {
        let top = windows.last();
        if top != self.windows.last() {
            self.top_since = now;
            let was_open = top.is_some_and(|top| self.windows.contains(top));
            self.uncovered_at = was_open.then_some(now);
            // What is still held down was pressed for something else.
            self.swallowed.extend(&self.down);
        }
        self.left.retain(|window| windows.contains(window));
        self.remembered.retain(|window, _| windows.contains(window));
        self.windows = windows;
    }

    fn follow_click(
        &mut self,
        ctx: &Context,
        pos: egui::Pos2,
        button: PointerButton,
        is_unsure: bool,
        now: f64,
    ) {
        self.remembered.clear();
        if let Some(layer) = ctx.layer_id_at(pos) {
            self.left.remove(&layer);
            // A menu can belong to a dialog or to the panels.
            if layer.order != Order::Background {
                return;
            }
        }
        // The edges of a window can be dragged from outside, too.
        let edge = ctx.global_style().interaction.resize_grab_radius_corner;
        let is_edge = self.windows.iter().any(|window| {
            let area = ctx.memory(|memory| memory.area_rect(window.id));
            area.is_some_and(|area| area.expand(edge).contains(pos))
        });
        let is_double_click =
            button == PointerButton::Primary && now - self.top_since < TWICE;
        if !is_edge && !is_unsure && !is_double_click {
            self.left.extend(&self.windows);
        }
    }

    /// To be called when everything is drawn. What is behind a dialog does not keep the focus, unless
    /// it is a text that is typed, and the keys that move it do not get there.
    pub fn end_frame(&mut self, ctx: &Context) {
        let is_tab = self.tab_frames > 0;
        // The window becomes the modal one in the next frame. Not for longer, because the mouse
        // would not reach anything else, either.
        if self.tab_frames > 1 {
            if let Some(owner) = self.owner {
                ctx.memory_mut(|memory| memory.set_modal_layer(owner));
            }
            ctx.request_repaint();
        }
        if !self.held.is_empty() {
            ctx.request_repaint();
        }

        let Some(owner) = self.owner else {
            self.last_focus = None;
            return;
        };
        let Some(focused) = ctx.memory(|memory| memory.focused()) else {
            self.last_focus = None;
            return;
        };
        let layer = layer_of(ctx, focused);
        if layer == Some(owner) {
            self.last_focus = Some(focused);
            return;
        }
        // From a menu it goes back to its dialog.
        let Some(layer) = layer.filter(|layer| self.is_behind(*layer)) else {
            return;
        };
        let last = self.last_focus.take().filter(|id| layer_of(ctx, *id) == Some(owner));
        if ctx.text_edit_focused() && !is_tab {
            // It was clicked.
            return;
        }
        if let Some(last) = last {
            ctx.memory_mut(|memory| memory.request_focus(last));
        } else {
            self.remembered.insert(layer, focused);
            ctx.memory_mut(|memory| memory.surrender_focus(focused));
        }
    }
}

/// The next widget of the same window in the direction of an arrow key, as egui finds it.
fn neighbour(ctx: &Context, from: Id, key: Key) -> Option<Id> {
    let direction = match key {
        Key::ArrowUp => Vec2::UP,
        Key::ArrowDown => Vec2::DOWN,
        Key::ArrowLeft => Vec2::LEFT,
        _ => Vec2::RIGHT,
    };
    let gap = |a: Rangef, b: Rangef| {
        let is_beside = a.intersection(b).span() >= 0.5 * a.span().min(b.span());
        if is_beside { 0.0 } else { a.center() - b.center() }
    };
    ctx.viewport(|viewport| {
        let passes = [&viewport.this_pass.widgets, &viewport.prev_pass.widgets];
        let (widgets, start) =
            passes.iter().find_map(|widgets| Some((widgets, *widgets.get(from)?)))?;
        let distance = |to: &WidgetRect| {
            let way = vec2(
                gap(to.rect.x_range(), start.rect.x_range()),
                gap(to.rect.y_range(), start.rect.y_range()),
            );
            let cos = way.normalized().dot(direction);
            // Not more than 45 degrees to the side.
            (cos >= 0.5_f32.sqrt()).then(|| way.length() / (cos * cos))
        };
        let others = widgets.get_layer(start.layer_id);
        let others = others.filter(|to| to.id != from && to.enabled && to.sense.is_focusable());
        others
            .filter_map(|to| Some((distance(to)?, to.id)))
            .min_by(|a, b| a.0.total_cmp(&b.0))
            .map(|(_, id)| id)
    })
}

fn is_tab(event: &Event) -> bool {
    matches!(event, Event::Key { key: Key::Tab, pressed: true, modifiers, .. }
        if modifiers.is_none() || modifiers.shift_only())
}

fn layer_of(ctx: &Context, widget: Id) -> Option<LayerId> {
    ctx.viewport(|viewport| {
        let passes = [&viewport.this_pass, &viewport.prev_pass];
        passes.iter().find_map(|pass| pass.widgets.get(widget)).map(|found| found.layer_id)
    })
}

fn known_id() -> Id {
    Id::new("dialog_windows")
}

/// Every window has to be known while it is open, also one that does not want the keys: it can cover
/// others. Menus and other popups are not, as they get their keys from egui.
pub(crate) fn register_window(ctx: &Context, window: &str) {
    let id = Id::new(window);
    ctx.data_mut(|data| {
        data.get_temp_mut_or_default::<Known>(known_id()).windows.insert(id);
    });
}

/// Tells that Tab is a part of the text in this field, and does not leave it.
pub(crate) fn keep_tab(field: &egui::Response) {
    field.ctx.data_mut(|data| {
        data.get_temp_mut_or_default::<Known>(known_id()).tab_texts.insert(field.id);
    });
}

/// The windows that are shown, the one on top last. The order that egui keeps has the closed ones,
/// too.
fn open_windows(ctx: &Context, known: &Known) -> Vec<LayerId> {
    ctx.memory(|memory| {
        let is_open = |layer: &LayerId| {
            known.windows.contains(&layer.id) && memory.areas().visible_last_frame(layer)
        };
        memory.layer_ids().filter(is_open).collect()
    })
}

/// Whether nothing covers this window, not even a popup.
pub(crate) fn is_on_top(ctx: &Context, window: &str) -> bool {
    register_window(ctx, window);
    let known: Known = ctx.data(|data| data.get_temp(known_id())).unwrap_or_default();
    !egui::Popup::is_any_open(ctx)
        && open_windows(ctx, &known).last().is_some_and(|layer| layer.id == Id::new(window))
}

/// The keys for a dialog. One that has just come up gets none, as it was not there before.
pub(crate) fn dialog_keys(ctx: &Context, window: &str) -> DialogKeys {
    register_window(ctx, window);
    let routed: Routed = ctx.data(|data| data.get_temp(routed_id())).unwrap_or_default();
    if routed.window == Some(Id::new(window)) {
        routed.keys
    } else {
        DialogKeys::default()
    }
}

/// [`dialog_keys`] for a window that comes up by itself, or that asks something else after a while.
/// `question` tells one from the next.
pub(crate) fn question_keys(ctx: &Context, window: &str, question: impl egui::AsId) -> DialogKeys {
    asked_keys(ctx, window, Id::new(question), false)
}

/// [`question_keys`] for one that has nothing to decide. It also gets the keys if the cursor is in a
/// text behind it, once nobody types there any more.
pub(crate) fn message_keys(ctx: &Context, window: &str, message: impl egui::AsId) -> DialogKeys {
    asked_keys(ctx, window, Id::new(message), true)
}

fn asked_keys(ctx: &Context, window: &str, question: Id, is_message: bool) -> DialogKeys {
    let keys = dialog_keys(ctx, window);
    let id = Id::new(window);
    let now = ctx.input(|input| input.time);
    let known: Known = ctx.data(|data| data.get_temp(known_id())).unwrap_or_default();
    let was_shown = open_windows(ctx, &known).iter().any(|layer| layer.id == id);
    let asked = known.asked.get(&id).filter(|asked| was_shown && asked.question == question);
    if let Some(asked) = asked {
        return if asked.is_seen(now) { keys } else { DialogKeys::default() };
    }
    let asked = Asked {
        question,
        since: now,
        is_message,
    };
    ctx.data_mut(|data| {
        data.get_temp_mut_or_default::<Known>(known_id()).asked.insert(id, asked);
    });
    DialogKeys::default()
}

/// Whether the key was pressed alone in this frame, and is not just held down.
pub(crate) fn first_press(ctx: &Context, wanted: Key) -> bool {
    let is_press = |event: &Event| {
        matches!(event, Event::Key { key, pressed: true, repeat: false, modifiers, .. }
            if *key == wanted && modifiers.is_none())
    };
    ctx.input(|input| input.events.iter().any(is_press))
}

/// Puts the cursor into a field that is shown for the first time. What is there is selected, so that
/// typing replaces it.
pub(crate) fn start_typing_in(ui: &egui::Ui, field: &egui::Response, text: &str) {
    use egui::text::{CCursor, CCursorRange};
    let mut state = egui::text_edit::TextEditState::load(ui.ctx(), field.id).unwrap_or_default();
    let all = CCursorRange::two(CCursor::new(0), CCursor::new(text.chars().count()));
    state.cursor.set_char_range(Some(all));
    state.store(ui.ctx(), field.id);
    field.request_focus();
}
