#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

pub mod cms;
pub mod crypto;
pub mod pdf;
pub mod settings;
pub mod stamp;

use chrono::Local;
use crypto::{generate_keypair, load_private_key_from_path, KeyGenKind};
use image::RgbaImage;
use pdf::{
    compute_stamp_xy, get_first_page_dimensions, render_pdf_page_preview, sign_pdf_file,
    verify_pdf_file, StampPlacement, StampPreset,
};
use settings::AppSettings;
use slint::{ComponentHandle, Image, ModelRc, Rgba8Pixel, SharedPixelBuffer, VecModel};
use stamp::{
    composite_over_checkerboard, load_handwritten_png, render_signature_stamp_styled, StampData,
    StampStyle,
};
use std::cell::RefCell;
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{LazyLock, Mutex};

#[derive(Clone)]
struct CachedPagePreview {
    image: RgbaImage,
    width_pt: f32,
    height_pt: f32,
    page_count: usize,
}

static PDF_PAGE_CACHE: LazyLock<Mutex<HashMap<(String, usize), CachedPagePreview>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));
static PREVIEW_REQUEST_ID: AtomicU64 = AtomicU64::new(0);

#[derive(Clone, Copy)]
enum ActiveDragAction {
    None,
    Move {
        idx: usize,
        start_x_pt: f32,
        start_y_pt: f32,
    },
    Resize {
        idx: usize,
        start_x_pt: f32,
        start_y_pt: f32,
        start_w_pt: f32,
        start_h_pt: f32,
    },
}

thread_local! {
    static LAST_RENDERED_PDF_PAGE: RefCell<Option<(String, usize)>> = const { RefCell::new(None) };
    static PAGE_1_STAMPS: RefCell<Vec<StampPlacement>> = RefCell::new(Vec::new());
    static PAGE_STAMP_OVERRIDES: RefCell<HashMap<usize, Vec<StampPlacement>>> =
        RefCell::new(HashMap::new());
    static SIGNATURE_PNG_PATHS: RefCell<Vec<String>> = const { RefCell::new(Vec::new()) };
    static STYLE_ON_PAGE_SLINT_IMAGES: RefCell<Vec<[Image; 4]>> = const { RefCell::new(Vec::new()) };
    static STYLE_CHECKERBOARD_SLINT_IMAGES: RefCell<Vec<[Image; 4]>> = const { RefCell::new(Vec::new()) };
    static ACTIVE_DRAG_ACTION: RefCell<ActiveDragAction> = const { RefCell::new(ActiveDragAction::None) };
}

pub fn get_saved_signature_png_paths() -> Vec<String> {
    SIGNATURE_PNG_PATHS.with(|c| c.borrow().clone())
}

slint::slint! {
    import { AppWindow, VisualStampItem } from "ui/app.slint";
    export { AppWindow, VisualStampItem }
}

fn main() -> anyhow::Result<()> {
    let app = AppWindow::new()?;

    // Load saved settings from previous run
    let saved_settings = AppSettings::load();
    saved_settings.apply_to_ui(&app);
    SIGNATURE_PNG_PATHS.with(|c| {
        let mut list = saved_settings.signature_png_paths.clone();
        let single = saved_settings.signature_png_path.trim().to_string();
        if !single.is_empty() && !list.contains(&single) {
            list.insert(0, single);
        }
        *c.borrow_mut() = list;
    });
    sync_png_labels_to_ui(&app);
    PAGE_1_STAMPS.with(|c| c.borrow_mut().clear());
    PAGE_STAMP_OVERRIDES.with(|c| c.borrow_mut().clear());

    // Reload key metadata if a private key path was restored, then render preview & sync placement
    if !app.get_private_key_path().trim().is_empty() {
        reload_key_metadata(&app);
    }
    update_stamp_preview(&app);
    sync_visual_placement(&app);
    update_input_pdf_crypto_info(&app);
    update_output_pdf_crypto_info(&app);

    // Browse Input PDF
    {
        let app_weak = app.as_weak();
        app.on_browse_input_pdf(move || {
            let app_weak = app_weak.clone();
            let _ = slint::spawn_local(async move {
                let Some(app_parent) = app_weak.upgrade() else {
                    return;
                };
                let win_handle = app_parent.window().window_handle();
                if let Some(handle) = rfd::AsyncFileDialog::new()
                    .set_parent(&win_handle)
                    .set_title("Open File")
                    .add_filter("PDF Documents", &["pdf"])
                    .pick_file()
                    .await
                {
                    let file = handle.path().to_path_buf();
                    if let Some(app) = app_weak.upgrade() {
                        app.set_input_pdf_path(file.to_string_lossy().as_ref().into());
                        app.set_preview_page_index(0);
                        app.set_selected_stamp_index(0);
                        PAGE_1_STAMPS.with(|c| c.borrow_mut().clear());
                        PAGE_STAMP_OVERRIDES.with(|c| c.borrow_mut().clear());
                        apply_effective_page_placement_to_ui(&app, 0);
                        let out = default_signed_output_path(&file);
                        app.set_output_pdf_path(out.to_string_lossy().as_ref().into());
                        update_output_pdf_crypto_info(&app);
                        sync_visual_placement(&app);
                        update_input_pdf_crypto_info(&app);
                    }
                }
            });
        });
    }

    // Browse Output PDF
    {
        let app_weak = app.as_weak();
        app.on_browse_output_pdf(move || {
            let app_weak = app_weak.clone();
            let _ = slint::spawn_local(async move {
                let Some(app_parent) = app_weak.upgrade() else {
                    return;
                };
                let win_handle = app_parent.window().window_handle();
                if let Some(handle) = rfd::AsyncFileDialog::new()
                    .set_parent(&win_handle)
                    .set_title("Save File")
                    .add_filter("PDF Documents", &["pdf"])
                    .set_file_name("signed.pdf")
                    .save_file()
                    .await
                {
                    let file = handle.path().to_path_buf();
                    if let Some(app) = app_weak.upgrade() {
                        app.set_output_pdf_path(file.to_string_lossy().as_ref().into());
                        update_output_pdf_crypto_info(&app);
                    }
                }
            });
        });
    }

    // Browse Private Key
    {
        let app_weak = app.as_weak();
        app.on_browse_private_key(move || {
            let app_weak = app_weak.clone();
            let _ = slint::spawn_local(async move {
                let Some(app_parent) = app_weak.upgrade() else {
                    return;
                };
                let win_handle = app_parent.window().window_handle();
                if let Some(handle) = rfd::AsyncFileDialog::new()
                    .set_parent(&win_handle)
                    .set_title("Open File")
                    .pick_file()
                    .await
                {
                    let file = handle.path().to_path_buf();
                    if let Some(app) = app_weak.upgrade() {
                        app.set_private_key_path(file.to_string_lossy().as_ref().into());
                        reload_key_metadata(&app);
                        update_stamp_preview(&app);
                    }
                }
            });
        });
    }

    // Browse Handwritten Signature PNG(s) (supports selecting multiple PNG files at once)
    {
        let app_weak = app.as_weak();
        app.on_browse_signature_png(move || {
            let app_weak = app_weak.clone();
            let _ = slint::spawn_local(async move {
                let Some(app_parent) = app_weak.upgrade() else {
                    return;
                };
                let win_handle = app_parent.window().window_handle();
                if let Some(handles) = rfd::AsyncFileDialog::new()
                    .set_parent(&win_handle)
                    .set_title("Open File")
                    .add_filter("PNG Images", &["png", "PNG"])
                    .pick_files()
                    .await
                {
                    if let Some(app) = app_weak.upgrade() {
                        let mut last_added_idx = 0usize;
                        SIGNATURE_PNG_PATHS.with(|c| {
                            let mut list = c.borrow_mut();
                            for h in handles {
                                let p_str = h.path().to_string_lossy().to_string();
                                if let Some(pos) = list.iter().position(|x| x == &p_str) {
                                    last_added_idx = pos;
                                } else {
                                    list.push(p_str);
                                    last_added_idx = list.len() - 1;
                                }
                            }
                        });
                        let ui_idx = last_added_idx + 1;
                        app.set_selected_png_index(ui_idx as i32);
                        sync_png_labels_to_ui(&app);
                        update_stamp_preview(&app);
                    }
                }
            });
        });
    }

    // Select active PNG from ComboBox -> update palette previews
    {
        let app_weak = app.as_weak();
        app.on_select_png_index(move |_png_idx| {
            if let Some(app) = app_weak.upgrade() {
                sync_png_labels_to_ui(&app);
                update_stamp_preview(&app);
            }
        });
    }

    // Remove currently selected PNG from the list
    {
        let app_weak = app.as_weak();
        app.on_remove_current_png(move || {
            if let Some(app) = app_weak.upgrade() {
                let cur_idx = app.get_selected_png_index().max(0) as usize;
                if cur_idx > 0 {
                    SIGNATURE_PNG_PATHS.with(|c| {
                        let mut list = c.borrow_mut();
                        let remove_idx = cur_idx - 1;
                        if remove_idx < list.len() {
                            list.remove(remove_idx);
                        }
                    });
                    app.set_selected_png_index((cur_idx - 1) as i32);
                    sync_png_labels_to_ui(&app);
                    update_stamp_preview(&app);
                }
            }
        });
    }

    // Reload key & preview
    {
        let app_weak = app.as_weak();
        app.on_reload_key_and_preview(move || {
            if let Some(app) = app_weak.upgrade() {
                reload_key_metadata(&app);
                update_stamp_preview(&app);
            }
        });
    }

    // Refresh preview only
    {
        let app_weak = app.as_weak();
        app.on_refresh_preview(move || {
            if let Some(app) = app_weak.upgrade() {
                update_stamp_preview(&app);
            }
        });
    }

    // Input PDF path manually edited
    {
        let app_weak = app.as_weak();
        app.on_input_pdf_edited(move || {
            if let Some(app) = app_weak.upgrade() {
                let trimmed = app.get_input_pdf_path().trim().to_string();
                if !trimmed.is_empty() {
                    let out = default_signed_output_path(Path::new(&trimmed));
                    app.set_output_pdf_path(out.to_string_lossy().as_ref().into());
                    update_output_pdf_crypto_info(&app);
                }
                app.set_preview_page_index(0);
                app.set_selected_stamp_index(0);
                PAGE_1_STAMPS.with(|c| c.borrow_mut().clear());
                PAGE_STAMP_OVERRIDES.with(|c| c.borrow_mut().clear());
                apply_effective_page_placement_to_ui(&app, 0);
                sync_visual_placement(&app);
                update_input_pdf_crypto_info(&app);
            }
        });
    }

    // Output PDF path manually edited
    {
        let app_weak = app.as_weak();
        app.on_output_pdf_edited(move || {
            if let Some(app) = app_weak.upgrade() {
                update_output_pdf_crypto_info(&app);
            }
        });
    }

    // Placement preset or numeric field edited on the currently selected stamp
    {
        let app_weak = app.as_weak();
        app.on_placement_edited(move || {
            if let Some(app) = app_weak.upgrade() {
                let placement = read_placement_from_ui(&app);
                update_selected_stamp_on_current_page(&app, |sp| *sp = placement);
                sync_visual_placement(&app);
            }
        });
    }

    // Click a stamp style card in the palette -> switch selected stamp's style (or add one if empty)
    {
        let app_weak = app.as_weak();
        app.on_select_stamp_style(move |style_idx| {
            if let Some(app) = app_weak.upgrade() {
                let style = StampStyle::from_index(style_idx);
                app.set_selected_stamp_style(style.index());
                refresh_closeup_preview_for_style(&app, style);

                let cur_page = app.get_preview_page_index().max(0) as usize;
                let (mut stamps, _) = effective_stamps_for_page(cur_page);
                if stamps.is_empty() {
                    let (def_w, def_h) = style.default_dimensions_pt();
                    let png_idx = app.get_selected_png_index().max(0) as usize;
                    stamps.push(StampPlacement {
                        style,
                        png_index: png_idx,
                        preset: StampPreset::BottomRight,
                        width_pt: def_w,
                        height_pt: def_h,
                        margin_pt: 24.0,
                        custom_x_pt: 360.0,
                        custom_y_pt: 24.0,
                    });
                    app.set_selected_stamp_index(0);
                    record_stamps_for_current_page(&app, stamps);
                } else {
                    update_selected_stamp_on_current_page(&app, |sp| {
                        sp.style = style;
                    });
                }
                sync_visual_placement(&app);
            }
        });
    }

    // Drag-and-drop a stamp style card from the palette onto the PDF page at (center_x_pt, center_y_pt)
    {
        let app_weak = app.as_weak();
        app.on_drop_new_stamp(move |style_idx, center_x_pt, center_y_pt| {
            if let Some(app) = app_weak.upgrade() {
                let style = StampStyle::from_index(style_idx);
                let png_idx = app.get_selected_png_index().max(0) as usize;
                let (def_w, def_h) = style.default_dimensions_pt();
                let page_w = app.get_page_width_pt().max(100.0);
                let page_h = app.get_page_height_pt().max(100.0);

                let x_pt = (center_x_pt - def_w / 2.0).clamp(0.0, (page_w - def_w).max(0.0));
                let y_pt = (center_y_pt - def_h / 2.0).clamp(0.0, (page_h - def_h).max(0.0));

                let new_stamp = StampPlacement {
                    style,
                    png_index: png_idx,
                    preset: StampPreset::Custom,
                    width_pt: def_w,
                    height_pt: def_h,
                    margin_pt: 24.0,
                    custom_x_pt: x_pt,
                    custom_y_pt: y_pt,
                };

                let cur_page = app.get_preview_page_index().max(0) as usize;
                let (mut stamps, _) = effective_stamps_for_page(cur_page);
                stamps.push(new_stamp);
                let new_sel = stamps.len() - 1;
                app.set_selected_stamp_index(new_sel as i32);
                app.set_selected_stamp_style(style.index());
                write_single_placement_to_ui(&app, &new_stamp);
                refresh_closeup_preview_for_style(&app, style);
                record_stamps_for_current_page(&app, stamps);
                sync_visual_placement(&app);
            }
        });
    }

    // "+ Add" button clicked -> add a new stamp of the currently selected style with slight offset
    {
        let app_weak = app.as_weak();
        app.on_add_stamp_clicked(move || {
            if let Some(app) = app_weak.upgrade() {
                let style = StampStyle::from_index(app.get_selected_stamp_style());
                let png_idx = app.get_selected_png_index().max(0) as usize;
                let (def_w, def_h) = style.default_dimensions_pt();
                let page_w = app.get_page_width_pt().max(100.0);
                let page_h = app.get_page_height_pt().max(100.0);

                let cur_page = app.get_preview_page_index().max(0) as usize;
                let (mut stamps, _) = effective_stamps_for_page(cur_page);
                let offset = (stamps.len() as f32) * 24.0;
                let x_pt = (page_w - def_w - 24.0 - offset).clamp(12.0, (page_w - def_w).max(0.0));
                let y_pt = (24.0 + offset).clamp(12.0, (page_h - def_h).max(0.0));

                let new_stamp = StampPlacement {
                    style,
                    png_index: png_idx,
                    preset: StampPreset::Custom,
                    width_pt: def_w,
                    height_pt: def_h,
                    margin_pt: 24.0,
                    custom_x_pt: x_pt,
                    custom_y_pt: y_pt,
                };
                stamps.push(new_stamp);
                let new_sel = stamps.len() - 1;
                app.set_selected_stamp_index(new_sel as i32);
                write_single_placement_to_ui(&app, &new_stamp);
                record_stamps_for_current_page(&app, stamps);
                sync_visual_placement(&app);
            }
        });
    }

    // Remove stamp at `idx` on current page
    {
        let app_weak = app.as_weak();
        app.on_remove_stamp_at(move |idx| {
            if let Some(app) = app_weak.upgrade() {
                let cur_page = app.get_preview_page_index().max(0) as usize;
                let (mut stamps, _) = effective_stamps_for_page(cur_page);
                let rm_idx = idx.max(0) as usize;
                if rm_idx < stamps.len() {
                    stamps.remove(rm_idx);
                    let new_sel = rm_idx.min(stamps.len().saturating_sub(1));
                    app.set_selected_stamp_index(new_sel as i32);
                    if let Some(sp) = stamps.get(new_sel) {
                        write_single_placement_to_ui(&app, sp);
                        refresh_closeup_preview_for_style(&app, sp.style);
                    }
                    record_stamps_for_current_page(&app, stamps);
                    sync_visual_placement(&app);
                }
            }
        });
    }

    // Pointer down on stationary page TouchArea: hit-test all stamps on the page (top-most first)
    {
        let app_weak = app.as_weak();
        app.on_page_pointer_down(move |mouse_x_px, mouse_y_px, scale_factor, _is_shift| {
            if let Some(app) = app_weak.upgrade() {
                let sf = scale_factor.max(0.01);
                let page_w = app.get_page_width_pt().max(100.0);
                let page_h = app.get_page_height_pt().max(100.0);
                let cur_page = app.get_preview_page_index().max(0) as usize;
                let (mut stamps, _) = effective_stamps_for_page(cur_page);

                if stamps.is_empty() {
                    ACTIVE_DRAG_ACTION.with(|c| *c.borrow_mut() = ActiveDragAction::None);
                    return;
                }

                // Hit-test from top-most stamp (last in Vec) down to 0
                let mut hit_idx_opt = None;
                for idx in (0..stamps.len()).rev() {
                    let sp = &stamps[idx];
                    let (x_pt, y_pt) = compute_stamp_xy(page_w, page_h, sp);
                    let box_x_px = x_pt * sf;
                    let box_y_px = (page_h - y_pt - sp.height_pt) * sf;
                    let box_w_px = (sp.width_pt * sf).max(16.0);
                    let box_h_px = (sp.height_pt * sf).max(12.0);

                    if mouse_x_px >= box_x_px
                        && mouse_x_px <= box_x_px + box_w_px + 4.0
                        && mouse_y_px >= box_y_px
                        && mouse_y_px <= box_y_px + box_h_px + 4.0
                    {
                        hit_idx_opt = Some((idx, x_pt, y_pt, box_x_px, box_y_px, box_w_px, box_h_px));
                        break;
                    }
                }

                if let Some((idx, x_pt, y_pt, box_x_px, box_y_px, box_w_px, box_h_px)) = hit_idx_opt
                {
                    // Check if clicked top-right '×' delete button (within 16x16px of top-right corner)
                    if mouse_x_px >= box_x_px + box_w_px - 16.0
                        && mouse_x_px <= box_x_px + box_w_px + 4.0
                        && mouse_y_px >= box_y_px
                        && mouse_y_px <= box_y_px + 16.0
                    {
                        app.set_is_resizing_stamp(false);
                        ACTIVE_DRAG_ACTION.with(|c| *c.borrow_mut() = ActiveDragAction::None);
                        stamps.remove(idx);
                        let new_sel = idx.min(stamps.len().saturating_sub(1));
                        app.set_selected_stamp_index(new_sel as i32);
                        if let Some(sp) = stamps.get(new_sel) {
                            write_single_placement_to_ui(&app, sp);
                            refresh_closeup_preview_for_style(&app, sp.style);
                        }
                        record_stamps_for_current_page(&app, stamps);
                        update_stamp_coords_for_page(&app, page_w, page_h);
                        return;
                    }

                    app.set_selected_stamp_index(idx as i32);
                    let sp = stamps[idx];
                    write_single_placement_to_ui(&app, &sp);
                    refresh_closeup_preview_for_style(&app, sp.style);

                    // Check if clicked bottom-right resize handle (within 14x14px of bottom-right corner)
                    if mouse_x_px >= box_x_px + box_w_px - 14.0
                        && mouse_y_px >= box_y_px + box_h_px - 14.0
                    {
                        app.set_is_resizing_stamp(true);
                        ACTIVE_DRAG_ACTION.with(|c| {
                            *c.borrow_mut() = ActiveDragAction::Resize {
                                idx,
                                start_x_pt: x_pt,
                                start_y_pt: y_pt,
                                start_w_pt: sp.width_pt,
                                start_h_pt: sp.height_pt,
                            };
                        });
                    } else {
                        app.set_is_resizing_stamp(false);
                        ACTIVE_DRAG_ACTION.with(|c| {
                            *c.borrow_mut() = ActiveDragAction::Move {
                                idx,
                                start_x_pt: x_pt,
                                start_y_pt: y_pt,
                            };
                        });
                    }
                    update_stamp_coords_for_page(&app, page_w, page_h);
                } else {
                    // Clicked on empty page area: center currently selected stamp at click point and start dragging it
                    let sel = (app.get_selected_stamp_index().max(0) as usize)
                        .min(stamps.len().saturating_sub(1));
                    app.set_is_resizing_stamp(false);
                    let sp = &mut stamps[sel];
                    let w = sp.width_pt.max(20.0);
                    let h = sp.height_pt.max(15.0);
                    let new_x = ((mouse_x_px / sf) - w / 2.0).clamp(0.0, (page_w - w).max(0.0));
                    let new_y =
                        (page_h - (mouse_y_px / sf) - h / 2.0).clamp(0.0, (page_h - h).max(0.0));
                    sp.preset = StampPreset::Custom;
                    sp.custom_x_pt = new_x;
                    sp.custom_y_pt = new_y;
                    let updated_sp = *sp;
                    ACTIVE_DRAG_ACTION.with(|c| {
                        *c.borrow_mut() = ActiveDragAction::Move {
                            idx: sel,
                            start_x_pt: new_x,
                            start_y_pt: new_y,
                        };
                    });
                    record_stamps_for_current_page(&app, stamps);
                    write_single_placement_to_ui(&app, &updated_sp);
                    update_stamp_coords_for_page(&app, page_w, page_h);
                }
            }
        });
    }

    // Pointer moved on stationary page TouchArea: smoothly move or resize active stamp
    {
        let app_weak = app.as_weak();
        app.on_page_pointer_moved(move |dx_pt, dy_pt, is_shift| {
            if let Some(app) = app_weak.upgrade() {
                let action = ACTIVE_DRAG_ACTION.with(|c| *c.borrow());
                let page_w = app.get_page_width_pt().max(100.0);
                let page_h = app.get_page_height_pt().max(100.0);

                match action {
                    ActiveDragAction::None => {}
                    ActiveDragAction::Move {
                        idx,
                        start_x_pt,
                        start_y_pt,
                    } => {
                        app.set_selected_stamp_index(idx as i32);
                        update_selected_stamp_on_current_page(&app, |sp| {
                            let w = sp.width_pt.max(20.0);
                            let h = sp.height_pt.max(15.0);
                            let clamped_x =
                                (start_x_pt + dx_pt).clamp(0.0, (page_w - w).max(0.0));
                            let clamped_y =
                                (start_y_pt - dy_pt).clamp(0.0, (page_h - h).max(0.0));
                            sp.preset = StampPreset::Custom;
                            sp.custom_x_pt = clamped_x;
                            sp.custom_y_pt = clamped_y;
                        });
                        let cur_page = app.get_preview_page_index().max(0) as usize;
                        let (stamps, _) = effective_stamps_for_page(cur_page);
                        if let Some(sp) = stamps.get(idx) {
                            write_single_placement_to_ui(&app, sp);
                        }
                        update_stamp_coords_for_page(&app, page_w, page_h);
                    }
                    ActiveDragAction::Resize {
                        idx,
                        start_x_pt,
                        start_y_pt,
                        start_w_pt,
                        start_h_pt,
                    } => {
                        app.set_selected_stamp_index(idx as i32);
                        update_selected_stamp_on_current_page(&app, |sp| {
                            let (mut w, mut h) = if is_shift {
                                let aspect = (start_w_pt / start_h_pt.max(1.0)).max(0.01);
                                if dx_pt.abs() >= (dy_pt * aspect).abs() {
                                    let cand_w = start_w_pt + dx_pt;
                                    (cand_w, cand_w / aspect)
                                } else {
                                    let cand_h = start_h_pt + dy_pt;
                                    (cand_h * aspect, cand_h)
                                }
                            } else {
                                (start_w_pt + dx_pt, start_h_pt + dy_pt)
                            };
                            let max_w = (page_w - start_x_pt).max(45.0);
                            let max_h = (start_y_pt + start_h_pt).min(page_h).max(24.0);
                            if is_shift {
                                let aspect = (start_w_pt / start_h_pt.max(1.0)).max(0.01);
                                if w > max_w {
                                    w = max_w;
                                    h = w / aspect;
                                }
                                if h > max_h {
                                    h = max_h;
                                    w = h * aspect;
                                }
                            }
                            let clamped_w = w.clamp(45.0, max_w);
                            let clamped_h = h.clamp(24.0, max_h);
                            let new_bottom_y = (start_y_pt + start_h_pt - clamped_h)
                                .clamp(0.0, (page_h - clamped_h).max(0.0));
                            sp.preset = StampPreset::Custom;
                            sp.custom_x_pt = start_x_pt;
                            sp.custom_y_pt = new_bottom_y;
                            sp.width_pt = clamped_w;
                            sp.height_pt = clamped_h;
                        });
                        let cur_page = app.get_preview_page_index().max(0) as usize;
                        let (stamps, _) = effective_stamps_for_page(cur_page);
                        if let Some(sp) = stamps.get(idx) {
                            write_single_placement_to_ui(&app, sp);
                        }
                        update_stamp_coords_for_page(&app, page_w, page_h);
                    }
                }
            }
        });
    }

    // Previous / Next PDF page preview buttons
    {
        let app_weak = app.as_weak();
        app.on_prev_preview_page(move || {
            if let Some(app) = app_weak.upgrade() {
                let cur = app.get_preview_page_index();
                if cur > 0 {
                    let target = (cur - 1) as usize;
                    app.set_preview_page_index(target as i32);
                    app.set_selected_stamp_index(0);
                    apply_effective_page_placement_to_ui(&app, target);
                    sync_visual_placement(&app);
                }
            }
        });
    }
    {
        let app_weak = app.as_weak();
        app.on_next_preview_page(move || {
            if let Some(app) = app_weak.upgrade() {
                let cur = app.get_preview_page_index();
                let count = app.get_preview_page_count();
                if cur + 1 < count {
                    let target = (cur + 1) as usize;
                    app.set_preview_page_index(target as i32);
                    app.set_selected_stamp_index(0);
                    apply_effective_page_placement_to_ui(&app, target);
                    sync_visual_placement(&app);
                }
            }
        });
    }
    {
        let app_weak = app.as_weak();
        app.on_toggle_sync_page_to_first(move |sync_enabled| {
            if let Some(app) = app_weak.upgrade() {
                let cur = app.get_preview_page_index().max(0) as usize;
                if cur > 0 {
                    if sync_enabled {
                        PAGE_STAMP_OVERRIDES.with(|c| {
                            c.borrow_mut().remove(&cur);
                        });
                    } else {
                        let base_stamps = PAGE_1_STAMPS.with(|c| c.borrow().clone());
                        PAGE_STAMP_OVERRIDES.with(|c| {
                            c.borrow_mut().insert(cur, base_stamps);
                        });
                    }
                    app.set_selected_stamp_index(0);
                    apply_effective_page_placement_to_ui(&app, cur);
                    sync_visual_placement(&app);
                }
            }
        });
    }

    // Sign & Stamp PDF Action
    {
        let app_weak = app.as_weak();
        app.on_sign_pdf_clicked(move || {
            if let Some(app) = app_weak.upgrade() {
                match execute_sign_pdf(&app) {
                    Ok(msg) => {
                        app.set_sign_status_error(false);
                        app.set_sign_status_text(msg.into());
                        update_output_pdf_crypto_info(&app);
                    }
                    Err(err) => {
                        app.set_sign_status_error(true);
                        app.set_sign_status_text(format!("Error: {:#}", err).into());
                        update_output_pdf_crypto_info(&app);
                    }
                }
            }
        });
    }

    // Browse KeyGen Output
    {
        let app_weak = app.as_weak();
        app.on_browse_keygen_priv_out(move || {
            let app_weak = app_weak.clone();
            let _ = slint::spawn_local(async move {
                let Some(app_parent) = app_weak.upgrade() else {
                    return;
                };
                let win_handle = app_parent.window().window_handle();
                if let Some(handle) = rfd::AsyncFileDialog::new()
                    .set_parent(&win_handle)
                    .set_title("Save File")
                    .set_file_name("signing_key")
                    .save_file()
                    .await
                {
                    let file = handle.path().to_path_buf();
                    let pub_path = PathBuf::from(format!("{}.pub", file.display()));
                    if let Some(app) = app_weak.upgrade() {
                        app.set_keygen_priv_out_path(file.to_string_lossy().as_ref().into());
                        app.set_keygen_pub_out_path(pub_path.to_string_lossy().as_ref().into());
                    }
                }
            });
        });
    }

    // Generate Keypair button
    {
        let app_weak = app.as_weak();
        app.on_generate_keypair_clicked(move || {
            if let Some(app) = app_weak.upgrade() {
                let kind = match app.get_keygen_type_index() {
                    1 => KeyGenKind::PemEd25519,
                    2 => KeyGenKind::PemRsa2048,
                    3 => KeyGenKind::OpenPgpEd25519,
                    _ => KeyGenKind::OpenSshEd25519,
                };
                let comment = app.get_keygen_signer_comment().to_string();
                let passphrase = app.get_keygen_passphrase().to_string();
                let priv_path = PathBuf::from(app.get_keygen_priv_out_path().as_str().trim());
                let pub_path = PathBuf::from(app.get_keygen_pub_out_path().as_str().trim());

                if priv_path.as_os_str().is_empty() || pub_path.as_os_str().is_empty() {
                    app.set_keygen_status_error(true);
                    app.set_keygen_status_text(
                        "Please specify output paths for the private and public keys.".into(),
                    );
                    return;
                }

                match generate_keypair(kind, &comment, &passphrase, &priv_path, &pub_path) {
                    Ok(meta) => {
                        app.set_keygen_status_error(false);
                        app.set_keygen_status_text(
                            format!(
                                "Generated {} ({}) keypair and loaded into Sign tab!",
                                meta.format, meta.algorithm
                            )
                            .into(),
                        );
                        app.set_private_key_path(priv_path.to_string_lossy().as_ref().into());
                        app.set_key_passphrase(passphrase.into());
                        if !comment.trim().is_empty() {
                            app.set_signer_name(comment.trim().into());
                        }
                        reload_key_metadata(&app);
                        update_stamp_preview(&app);
                        app.set_show_keygen_popup(false);
                        app.set_sign_status_error(false);
                        app.set_sign_status_text(
                            format!(
                                "Generated and loaded {} ({}) keypair: {}",
                                meta.format,
                                meta.algorithm,
                                priv_path.display()
                            )
                            .into(),
                        );
                    }
                    Err(err) => {
                        app.set_keygen_status_error(true);
                        app.set_keygen_status_text(format!("Key generation failed: {:#}", err).into());
                    }
                }
            }
        });
    }

    app.run()?;
    AppSettings::capture_from_ui(&app).save();
    Ok(())
}

fn reload_key_metadata(app: &AppWindow) {
    let key_path_str = app.get_private_key_path().to_string();
    let passphrase = app.get_key_passphrase().to_string();
    if key_path_str.trim().is_empty() {
        app.set_detected_key_format("Not loaded".into());
        app.set_detected_key_algo("-".into());
        app.set_detected_key_fp("-".into());
        return;
    }

    let path = Path::new(key_path_str.trim());
    if !path.exists() {
        app.set_detected_key_format("File not found".into());
        app.set_detected_key_algo("-".into());
        app.set_detected_key_fp("-".into());
        return;
    }

    match load_private_key_from_path(path, &passphrase) {
        Ok(bundle) => {
            app.set_detected_key_format(bundle.metadata.format.into());
            app.set_detected_key_algo(bundle.metadata.algorithm.into());
            app.set_detected_key_fp(bundle.metadata.fingerprint.into());
            app.set_signer_name(bundle.metadata.signer_identity.into());
            app.set_sign_status_error(false);
            app.set_sign_status_text("Private key loaded successfully.".into());
        }
        Err(err) => {
            app.set_detected_key_format("Load Error".into());
            app.set_detected_key_algo("-".into());
            app.set_detected_key_fp("-".into());
            app.set_sign_status_error(true);
            app.set_sign_status_text(format!("{:#}", err).into());
        }
    }
}

fn sync_png_labels_to_ui(app: &AppWindow) {
    SIGNATURE_PNG_PATHS.with(|c| {
        let list = c.borrow();
        let mut labels: Vec<slint::SharedString> = vec!["<none> (Metadata only)".into()];
        for (i, p) in list.iter().enumerate() {
            let name = Path::new(p)
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or(p.as_str());
            labels.push(format!("{}. {}", i + 1, name).into());
        }
        let max_idx = labels.len().saturating_sub(1);
        let sel = (app.get_selected_png_index().max(0) as usize).min(max_idx);
        app.set_signature_png_labels(ModelRc::new(VecModel::from(labels)));
        app.set_selected_png_index(sel as i32);
        if sel > 0 {
            if let Some(active_path) = list.get(sel - 1) {
                app.set_signature_png_path(active_path.as_str().into());
            } else {
                app.set_signature_png_path("".into());
            }
        } else {
            app.set_signature_png_path("".into());
        }
    });
}

fn update_stamp_preview(app: &AppWindow) {
    let png_paths: Vec<String> = SIGNATURE_PNG_PATHS.with(|c| {
        let list = c.borrow().clone();
        if list.is_empty() {
            let single = app.get_signature_png_path().trim().to_string();
            if !single.is_empty() {
                vec![single]
            } else {
                Vec::new()
            }
        } else {
            list
        }
    });

    let signer_name = {
        let s = app.get_signer_name().to_string();
        if s.trim().is_empty() {
            "Signer Name (Preview)".to_string()
        } else {
            s
        }
    };

    let timestamp = Local::now().format("%Y-%m-%d %H:%M:%S %:z").to_string();
    let algorithm = {
        let a = app.get_detected_key_algo().to_string();
        if a == "-" || a.trim().is_empty() {
            "Ed25519".to_string()
        } else {
            a
        }
    };
    let fingerprint = {
        let f = app.get_detected_key_fp().to_string();
        if f == "-" || f.trim().is_empty() {
            "SHA256:PreviewKeyFingerprint".to_string()
        } else {
            f
        }
    };

    let bg_opacity_percent = app.get_stamp_bg_opacity().round().clamp(0.0, 100.0) as u8;

    let stamp_data = StampData {
        signer_name,
        timestamp,
        algorithm,
        fingerprint,
        bg_opacity_percent,
    };

    let styles = [
        StampStyle::Full,
        StampStyle::LightMetadata,
        StampStyle::SignatureOnly,
        StampStyle::MetadataOnly,
    ];

    let mut all_on_page: Vec<[Image; 4]> = Vec::new();
    let mut all_checker: Vec<[Image; 4]> = Vec::new();

    // Index 0 is always <none> (no handwritten signature image, metadata only)
    {
        let mut on_p_none = Vec::with_capacity(4);
        let mut chk_p_none = Vec::with_capacity(4);
        for st in styles {
            let rgba_img = render_signature_stamp_styled(None, &stamp_data, st, 660, 220);
            on_p_none.push(rgba_to_slint_image(&rgba_img));
            let checker_img = composite_over_checkerboard(&rgba_img);
            chk_p_none.push(rgba_to_slint_image(&checker_img));
        }
        all_on_page.push(on_p_none.try_into().unwrap());
        all_checker.push(chk_p_none.try_into().unwrap());
    }

    // Followed by any loaded PNG files at indices 1..=N
    for p_str in &png_paths {
        let hw_opt = load_handwritten_png(Path::new(p_str.trim())).ok();
        let mut on_p = Vec::with_capacity(4);
        let mut chk_p = Vec::with_capacity(4);
        for st in styles {
            let rgba_img =
                render_signature_stamp_styled(hw_opt.as_ref(), &stamp_data, st, 660, 220);
            on_p.push(rgba_to_slint_image(&rgba_img));
            let checker_img = composite_over_checkerboard(&rgba_img);
            chk_p.push(rgba_to_slint_image(&checker_img));
        }
        all_on_page.push(on_p.try_into().unwrap());
        all_checker.push(chk_p.try_into().unwrap());
    }

    let sel_png_idx = (app.get_selected_png_index().max(0) as usize).min(all_on_page.len() - 1);
    let sel_style_idx = (app.get_selected_stamp_style() as usize).min(3);

    app.set_stamp_on_page_image(all_on_page[sel_png_idx][sel_style_idx].clone());
    app.set_stamp_preview_image(all_checker[sel_png_idx][sel_style_idx].clone());

    app.set_style_on_page_images(ModelRc::new(VecModel::from(
        all_on_page[sel_png_idx].to_vec(),
    )));
    app.set_style_card_previews(ModelRc::new(VecModel::from(
        all_checker[sel_png_idx].to_vec(),
    )));

    STYLE_ON_PAGE_SLINT_IMAGES.with(|c| *c.borrow_mut() = all_on_page);
    STYLE_CHECKERBOARD_SLINT_IMAGES.with(|c| *c.borrow_mut() = all_checker);

    update_stamp_coords_for_page(app, app.get_page_width_pt(), app.get_page_height_pt());
    AppSettings::capture_from_ui(app).save();
}

fn refresh_closeup_preview_for_style(app: &AppWindow, style: StampStyle) {
    let p_idx = app.get_selected_png_index().max(0) as usize;
    let s_idx = (style.index() as usize).min(3);
    STYLE_CHECKERBOARD_SLINT_IMAGES.with(|c| {
        let borrow = c.borrow();
        if let Some(styles_arr) = borrow.get(p_idx).or_else(|| borrow.first()) {
            app.set_stamp_preview_image(styles_arr[s_idx].clone());
            app.set_style_card_previews(ModelRc::new(VecModel::from(styles_arr.to_vec())));
        }
    });
    STYLE_ON_PAGE_SLINT_IMAGES.with(|c| {
        let borrow = c.borrow();
        if let Some(styles_arr) = borrow.get(p_idx).or_else(|| borrow.first()) {
            app.set_stamp_on_page_image(styles_arr[s_idx].clone());
            app.set_style_on_page_images(ModelRc::new(VecModel::from(styles_arr.to_vec())));
        }
    });
}

fn execute_sign_pdf(app: &AppWindow) -> anyhow::Result<String> {
    AppSettings::capture_from_ui(app).save();
    let input_pdf_str = app.get_input_pdf_path().to_string();
    let output_pdf_str = app.get_output_pdf_path().to_string();
    let key_path_str = app.get_private_key_path().to_string();
    let passphrase = app.get_key_passphrase().to_string();
    let png_path_str = app.get_signature_png_path().to_string();

    if input_pdf_str.trim().is_empty() {
        anyhow::bail!("Please select an input PDF file.");
    }
    if key_path_str.trim().is_empty() {
        anyhow::bail!("Please select a private key file.");
    }
    let mut png_paths: Vec<String> = SIGNATURE_PNG_PATHS.with(|c| c.borrow().clone());
    if png_paths.is_empty() && !png_path_str.trim().is_empty() {
        png_paths.push(png_path_str.trim().to_string());
    }
    if output_pdf_str.trim().is_empty() {
        anyhow::bail!("Please specify an output PDF path.");
    }

    let input_pdf = Path::new(input_pdf_str.trim());
    let output_pdf = Path::new(output_pdf_str.trim());
    let key_path = Path::new(key_path_str.trim());

    let key_bundle = load_private_key_from_path(key_path, &passphrase)?;

    let signer_name = {
        let ui_signer = app.get_signer_name().to_string();
        if ui_signer.trim().is_empty() {
            key_bundle.metadata.signer_identity.clone()
        } else {
            ui_signer.trim().to_string()
        }
    };

    let timestamp = Local::now().format("%Y-%m-%d %H:%M:%S %:z").to_string();
    let bg_opacity_percent = app.get_stamp_bg_opacity().round().clamp(0.0, 100.0) as u8;

    let stamp_data = StampData {
        signer_name: signer_name.clone(),
        timestamp: timestamp.clone(),
        algorithm: key_bundle.metadata.algorithm.clone(),
        fingerprint: key_bundle.metadata.fingerprint.clone(),
        bg_opacity_percent,
    };

    // High-resolution stamp images: index 0 is <none> (metadata only), followed by loaded PNGs
    let mut stamp_images_by_png_and_style: Vec<[RgbaImage; 4]> =
        Vec::with_capacity(png_paths.len() + 1);

    // Index 0: <none>
    stamp_images_by_png_and_style.push([
        render_signature_stamp_styled(None, &stamp_data, StampStyle::Full, 660, 220),
        render_signature_stamp_styled(None, &stamp_data, StampStyle::LightMetadata, 660, 220),
        render_signature_stamp_styled(None, &stamp_data, StampStyle::SignatureOnly, 660, 220),
        render_signature_stamp_styled(None, &stamp_data, StampStyle::MetadataOnly, 660, 220),
    ]);

    // Indices 1..=N: loaded PNGs
    for p_str in &png_paths {
        let handwritten = load_handwritten_png(Path::new(p_str.trim()))?;
        stamp_images_by_png_and_style.push([
            render_signature_stamp_styled(
                Some(&handwritten),
                &stamp_data,
                StampStyle::Full,
                660,
                220,
            ),
            render_signature_stamp_styled(
                Some(&handwritten),
                &stamp_data,
                StampStyle::LightMetadata,
                660,
                220,
            ),
            render_signature_stamp_styled(
                Some(&handwritten),
                &stamp_data,
                StampStyle::SignatureOnly,
                660,
                220,
            ),
            render_signature_stamp_styled(
                Some(&handwritten),
                &stamp_data,
                StampStyle::MetadataOnly,
                660,
                220,
            ),
        ]);
    }

    let base_stamps = PAGE_1_STAMPS.with(|c| c.borrow().clone());
    let overrides = PAGE_STAMP_OVERRIDES.with(|c| c.borrow().clone());

    let report = sign_pdf_file(
        input_pdf,
        output_pdf,
        &stamp_images_by_png_and_style,
        &base_stamps,
        &overrides,
        &key_bundle,
        &signer_name,
        &timestamp,
    )?;

    // Update condensed crypto details below Output PDF
    update_output_pdf_crypto_info(app);

    Ok(format!(
        "✓ {} -> Saved to {}",
        report.status_summary,
        output_pdf.display()
    ))
}

fn read_placement_from_ui(app: &AppWindow) -> StampPlacement {
    let preset = match app.get_placement_preset_index() {
        1 => StampPreset::BottomLeft,
        2 => StampPreset::TopRight,
        3 => StampPreset::TopLeft,
        4 => StampPreset::Custom,
        _ => StampPreset::BottomRight,
    };

    let width_pt = app
        .get_stamp_width_pt()
        .as_str()
        .trim()
        .parse::<f32>()
        .unwrap_or(210.0)
        .max(20.0);
    let height_pt = app
        .get_stamp_height_pt()
        .as_str()
        .trim()
        .parse::<f32>()
        .unwrap_or(72.0)
        .max(15.0);
    let margin_pt = app
        .get_stamp_margin_pt()
        .as_str()
        .trim()
        .parse::<f32>()
        .unwrap_or(24.0)
        .max(0.0);
    let custom_x_pt = app
        .get_stamp_custom_x_pt()
        .as_str()
        .trim()
        .parse::<f32>()
        .unwrap_or(360.0);
    let custom_y_pt = app
        .get_stamp_custom_y_pt()
        .as_str()
        .trim()
        .parse::<f32>()
        .unwrap_or(24.0);

    StampPlacement {
        style: StampStyle::from_index(app.get_selected_stamp_style()),
        png_index: app.get_selected_png_index().max(0) as usize,
        preset,
        width_pt,
        height_pt,
        margin_pt,
        custom_x_pt,
        custom_y_pt,
    }
}

fn sync_visual_placement(app: &AppWindow) {
    let input_str = app.get_input_pdf_path().to_string();
    let trimmed = input_str.trim();

    let (page_w, page_h) = if !trimmed.is_empty() {
        let req_page = app.get_preview_page_index().max(0) as usize;
        let already_displayed = LAST_RENDERED_PDF_PAGE.with(|cell| {
            cell.borrow()
                .as_ref()
                .map(|(p, idx)| p == trimmed && *idx == req_page)
                .unwrap_or(false)
        });

        if already_displayed {
            (app.get_page_width_pt(), app.get_page_height_pt())
        } else {
            // Check in-memory multi-page cache first
            let cached_opt = PDF_PAGE_CACHE
                .lock()
                .ok()
                .and_then(|cache| cache.get(&(trimmed.to_string(), req_page)).cloned());

            if let Some(cached) = cached_opt {
                let actual_idx = req_page.min(cached.page_count.saturating_sub(1));
                LAST_RENDERED_PDF_PAGE.with(|cell| {
                    *cell.borrow_mut() = Some((trimmed.to_string(), actual_idx));
                });
                app.set_is_loading_pdf_preview(false);
                app.set_preview_page_count(cached.page_count as i32);
                app.set_preview_page_index(actual_idx as i32);
                app.set_pdf_page_preview_image(rgba_to_slint_image(&cached.image));
                app.set_has_pdf_page_preview(true);
                (cached.width_pt, cached.height_pt)
            } else {
                // Cache miss: show loading animation immediately and render in background thread
                app.set_is_loading_pdf_preview(true);
                let req_id = PREVIEW_REQUEST_ID.fetch_add(1, Ordering::SeqCst) + 1;
                let path_owned = trimmed.to_string();
                let app_weak = app.as_weak();

                std::thread::spawn(move || {
                    let render_res = render_pdf_page_preview(Path::new(&path_owned), req_page);
                    if let Some((image, width_pt, height_pt, page_count)) = render_res {
                        let actual_idx = req_page.min(page_count.saturating_sub(1));
                        let entry = CachedPagePreview {
                            image: image.clone(),
                            width_pt,
                            height_pt,
                            page_count,
                        };
                        if let Ok(mut cache) = PDF_PAGE_CACHE.lock() {
                            cache.insert((path_owned.clone(), req_page), entry.clone());
                            cache.insert((path_owned.clone(), actual_idx), entry);
                        }

                        let path_for_ui = path_owned.clone();
                        let _ = slint::invoke_from_event_loop(move || {
                            if PREVIEW_REQUEST_ID.load(Ordering::SeqCst) != req_id {
                                return;
                            }
                            if let Some(app) = app_weak.upgrade() {
                                LAST_RENDERED_PDF_PAGE.with(|cell| {
                                    *cell.borrow_mut() = Some((path_for_ui, actual_idx));
                                });
                                app.set_is_loading_pdf_preview(false);
                                app.set_preview_page_count(page_count as i32);
                                app.set_preview_page_index(actual_idx as i32);
                                app.set_pdf_page_preview_image(rgba_to_slint_image(&image));
                                app.set_has_pdf_page_preview(true);
                                app.set_page_width_pt(width_pt);
                                app.set_page_height_pt(height_pt);
                                update_stamp_coords_for_page(&app, width_pt, height_pt);
                            }
                        });

                        // Prefetch next page in the background if not already cached
                        let next_idx = actual_idx + 1;
                        if next_idx < page_count {
                            let already_cached = PDF_PAGE_CACHE
                                .lock()
                                .ok()
                                .map(|c| c.contains_key(&(path_owned.clone(), next_idx)))
                                .unwrap_or(false);
                            if !already_cached {
                                if let Some((n_img, n_w, n_h, n_cnt)) =
                                    render_pdf_page_preview(Path::new(&path_owned), next_idx)
                                {
                                    if let Ok(mut cache) = PDF_PAGE_CACHE.lock() {
                                        cache.insert(
                                            (path_owned, next_idx),
                                            CachedPagePreview {
                                                image: n_img,
                                                width_pt: n_w,
                                                height_pt: n_h,
                                                page_count: n_cnt,
                                            },
                                        );
                                    }
                                }
                            }
                        }
                    } else {
                        let _ = slint::invoke_from_event_loop(move || {
                            if PREVIEW_REQUEST_ID.load(Ordering::SeqCst) != req_id {
                                return;
                            }
                            if let Some(app) = app_weak.upgrade() {
                                LAST_RENDERED_PDF_PAGE.with(|cell| {
                                    *cell.borrow_mut() = None;
                                });
                                app.set_is_loading_pdf_preview(false);
                                app.set_has_pdf_page_preview(false);
                                app.set_preview_page_count(1);
                                app.set_preview_page_index(0);
                            }
                        });
                    }
                });

                get_first_page_dimensions(Path::new(trimmed))
                    .unwrap_or((app.get_page_width_pt(), app.get_page_height_pt()))
            }
        }
    } else {
        LAST_RENDERED_PDF_PAGE.with(|cell| {
            *cell.borrow_mut() = None;
        });
        app.set_is_loading_pdf_preview(false);
        app.set_has_pdf_page_preview(false);
        app.set_preview_page_count(1);
        app.set_preview_page_index(0);
        (595.28, 841.89)
    };

    app.set_page_width_pt(page_w);
    app.set_page_height_pt(page_h);
    update_stamp_coords_for_page(app, page_w, page_h);
    AppSettings::capture_from_ui(app).save();
}

fn update_stamp_coords_for_page(app: &AppWindow, page_w: f32, page_h: f32) {
    let cur_page = app.get_preview_page_index().max(0) as usize;
    let (stamps, is_custom) = effective_stamps_for_page(cur_page);
    app.set_current_page_has_custom_pos(is_custom);

    let sel = (app.get_selected_stamp_index().max(0) as usize).min(stamps.len().saturating_sub(1));
    app.set_selected_stamp_index(sel as i32);

    let mut visual_items = Vec::with_capacity(stamps.len());
    STYLE_ON_PAGE_SLINT_IMAGES.with(|img_cell| {
        let imgs = img_cell.borrow();
        let max_p = imgs.len().saturating_sub(1);
        for (idx, sp) in stamps.iter().enumerate() {
            let (x, y) = compute_stamp_xy(page_w, page_h, sp);
            let p_idx = sp.png_index.min(max_p);
            let s_idx = (sp.style.index() as usize).min(3);
            let img = imgs
                .get(p_idx)
                .map(|arr| arr[s_idx].clone())
                .unwrap_or_default();
            visual_items.push(VisualStampItem {
                style_index: sp.style.index(),
                x_pt: x,
                y_pt: y,
                w_pt: sp.width_pt,
                h_pt: sp.height_pt,
                img,
            });
            if idx == sel {
                app.set_visual_stamp_w_pt(sp.width_pt);
                app.set_visual_stamp_h_pt(sp.height_pt);
                app.set_visual_stamp_x_pt(x);
                app.set_visual_stamp_y_pt(y);
                app.set_selected_stamp_style(sp.style.index());
                if sp.preset != StampPreset::Custom {
                    app.set_stamp_custom_x_pt(format!("{:.0}", x).into());
                    app.set_stamp_custom_y_pt(format!("{:.0}", y).into());
                }
            }
        }
    });

    app.set_page_stamps(ModelRc::new(VecModel::from(visual_items)));
}

fn effective_stamps_for_page(page_idx: usize) -> (Vec<StampPlacement>, bool) {
    if page_idx == 0 {
        (PAGE_1_STAMPS.with(|c| c.borrow().clone()), false)
    } else if let Some(ov) = PAGE_STAMP_OVERRIDES.with(|c| c.borrow().get(&page_idx).cloned()) {
        (ov, true)
    } else {
        (PAGE_1_STAMPS.with(|c| c.borrow().clone()), false)
    }
}

fn write_single_placement_to_ui(app: &AppWindow, placement: &StampPlacement) {
    let preset_idx = match placement.preset {
        StampPreset::BottomRight => 0,
        StampPreset::BottomLeft => 1,
        StampPreset::TopRight => 2,
        StampPreset::TopLeft => 3,
        StampPreset::Custom => 4,
    };
    app.set_selected_stamp_style(placement.style.index());
    app.set_selected_png_index(placement.png_index as i32);
    sync_png_labels_to_ui(app);
    app.set_placement_preset_index(preset_idx);
    app.set_stamp_width_pt(format!("{:.0}", placement.width_pt).into());
    app.set_stamp_height_pt(format!("{:.0}", placement.height_pt).into());
    app.set_stamp_margin_pt(format!("{:.0}", placement.margin_pt).into());
    app.set_stamp_custom_x_pt(format!("{:.0}", placement.custom_x_pt).into());
    app.set_stamp_custom_y_pt(format!("{:.0}", placement.custom_y_pt).into());
}

fn apply_effective_page_placement_to_ui(app: &AppWindow, page_idx: usize) {
    let (stamps, is_custom) = effective_stamps_for_page(page_idx);
    app.set_current_page_has_custom_pos(is_custom);
    let sel = (app.get_selected_stamp_index().max(0) as usize).min(stamps.len().saturating_sub(1));
    app.set_selected_stamp_index(sel as i32);
    if let Some(sp) = stamps.get(sel) {
        write_single_placement_to_ui(app, sp);
        refresh_closeup_preview_for_style(app, sp.style);
    }
}

fn update_selected_stamp_on_current_page(
    app: &AppWindow,
    mutate: impl FnOnce(&mut StampPlacement),
) {
    let cur_page = app.get_preview_page_index().max(0) as usize;
    let (mut stamps, _) = effective_stamps_for_page(cur_page);
    if stamps.is_empty() {
        stamps.push(read_placement_from_ui(app));
    }
    let sel = (app.get_selected_stamp_index().max(0) as usize).min(stamps.len() - 1);
    mutate(&mut stamps[sel]);
    record_stamps_for_current_page(app, stamps);
}

fn record_stamps_for_current_page(app: &AppWindow, stamps: Vec<StampPlacement>) {
    let cur_page = app.get_preview_page_index().max(0) as usize;
    if cur_page == 0 {
        PAGE_1_STAMPS.with(|c| *c.borrow_mut() = stamps);
        app.set_current_page_has_custom_pos(false);
        AppSettings::capture_from_ui(app).save();
    } else {
        PAGE_STAMP_OVERRIDES.with(|c| {
            c.borrow_mut().insert(cur_page, stamps);
        });
        app.set_current_page_has_custom_pos(true);
    }
}

fn update_input_pdf_crypto_info(app: &AppWindow) {
    let path_str = app.get_input_pdf_path().to_string();
    let trimmed = path_str.trim();
    if trimmed.is_empty() {
        app.set_input_pdf_is_signed(false);
        app.set_input_pdf_is_valid(false);
        app.set_input_pdf_has_error(false);
        app.set_input_pdf_crypto_summary("No input PDF loaded.".into());
        app.set_input_pdf_crypto_details("".into());
        return;
    }

    let path = Path::new(trimmed);
    if !path.is_file() {
        app.set_input_pdf_is_signed(false);
        app.set_input_pdf_is_valid(false);
        app.set_input_pdf_has_error(true);
        app.set_input_pdf_crypto_summary("Input PDF file not found.".into());
        app.set_input_pdf_crypto_details("".into());
        return;
    }

    if let Ok(raw) = std::fs::read(path) {
        if let Ok(doc) = lopdf::Document::load_mem(&raw) {
            if doc.is_encrypted() || doc.trailer.has(b"Encrypt") {
                app.set_input_pdf_is_signed(false);
                app.set_input_pdf_is_valid(false);
                app.set_input_pdf_has_error(true);
                app.set_input_pdf_crypto_summary(
                    "⚠️ Protected PDF: Document is encrypted and prevents editing.".into(),
                );
                app.set_input_pdf_crypto_details(
                    "Remove security/permissions before adding stamps or signing.".into(),
                );
                return;
            }
        }
    }

    match verify_pdf_file(path) {
        Ok(report) => {
            app.set_input_pdf_is_signed(report.is_signed);
            app.set_input_pdf_is_valid(report.is_signed && report.signature_valid);
            app.set_input_pdf_has_error(report.is_signed && !report.signature_valid);
            if report.is_signed {
                let badge = if report.signature_valid { "✓" } else { "✗" };
                app.set_input_pdf_crypto_summary(
                    format!(
                        "{} {} | Signer: {} | Date: {} ({} p.)",
                        badge,
                        report.status_summary,
                        report.signer,
                        report.timestamp,
                        report.page_count
                    )
                    .into(),
                );
                app.set_input_pdf_crypto_details(
                    format!(
                        "Key: {} ({}) | FP: {} | SHA-256: {}",
                        report.key_format,
                        report.algorithm,
                        report.fingerprint,
                        report.content_digest_hex
                    )
                    .into(),
                );
            } else {
                app.set_input_pdf_crypto_summary(
                    format!("Unsigned PDF ({} page(s) — no /Type /Sig)", report.page_count).into(),
                );
                app.set_input_pdf_crypto_details("".into());
            }
        }
        Err(err) => {
            app.set_input_pdf_is_signed(true);
            app.set_input_pdf_is_valid(false);
            app.set_input_pdf_has_error(true);
            app.set_input_pdf_crypto_summary(format!("✗ Verification error: {:#}", err).into());
            app.set_input_pdf_crypto_details("".into());
        }
    }
}

fn update_output_pdf_crypto_info(app: &AppWindow) {
    let path_str = app.get_output_pdf_path().to_string();
    let trimmed = path_str.trim();
    if trimmed.is_empty() {
        app.set_output_pdf_file_exists(false);
        app.set_output_pdf_is_signed(false);
        app.set_output_pdf_key_valid(false);
        app.set_output_pdf_status_summary("No output PDF specified.".into());
        app.set_output_pdf_crypto_details("".into());
        return;
    }

    let path = Path::new(trimmed);
    if !path.is_file() {
        app.set_output_pdf_file_exists(false);
        app.set_output_pdf_is_signed(false);
        app.set_output_pdf_key_valid(false);
        app.set_output_pdf_status_summary(
            "Output file does not exist yet (click 'Sign & Stamp PDF' to generate and verify).".into(),
        );
        app.set_output_pdf_crypto_details("".into());
        return;
    }

    app.set_output_pdf_file_exists(true);
    match verify_pdf_file(path) {
        Ok(report) => {
            app.set_output_pdf_is_signed(report.is_signed);
            app.set_output_pdf_key_valid(report.is_signed && report.signature_valid);

            if report.is_signed {
                if report.signature_valid {
                    app.set_output_pdf_status_summary(
                        format!(
                            "✓ Cryptographic Key & Signature VALID | Signer: {} | Date: {} ({} p.)",
                            report.signer, report.timestamp, report.page_count
                        )
                        .into(),
                    );
                    app.set_output_pdf_crypto_details(
                        format!(
                            "Key: {} ({}) | FP: {} | SHA-256: {}",
                            report.key_format,
                            report.algorithm,
                            report.fingerprint,
                            report.content_digest_hex
                        )
                        .into(),
                    );
                } else {
                    app.set_output_pdf_status_summary(
                        format!("✗ Signature / Key INVALID: {}", report.status_summary).into(),
                    );
                    app.set_output_pdf_crypto_details(
                        format!(
                            "Key: {} ({}) | FP: {} | Digest: {}",
                            report.key_format,
                            report.algorithm,
                            report.fingerprint,
                            report.content_digest_hex
                        )
                        .into(),
                    );
                }
            } else {
                app.set_output_pdf_key_valid(false);
                app.set_output_pdf_status_summary(
                    format!("Output file exists but is unsigned ({} page(s) — no /Type /Sig)", report.page_count).into(),
                );
                app.set_output_pdf_crypto_details("".into());
            }
        }
        Err(err) => {
            app.set_output_pdf_is_signed(false);
            app.set_output_pdf_key_valid(false);
            app.set_output_pdf_status_summary(format!("✗ Output file verification error: {:#}", err).into());
            app.set_output_pdf_crypto_details("".into());
        }
    }
}

fn rgba_to_slint_image(img: &RgbaImage) -> Image {
    let buffer = SharedPixelBuffer::<Rgba8Pixel>::clone_from_slice(
        img.as_raw(),
        img.width(),
        img.height(),
    );
    Image::from_rgba8(buffer)
}

fn default_signed_output_path(input: &Path) -> PathBuf {
    let stem = input
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("document");
    let parent = input.parent().unwrap_or_else(|| Path::new("."));
    parent.join(format!("{}_signed.pdf", stem))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pdf::create_sample_pdf;
    use image::Rgba;

    #[test]
    fn test_end_to_end_sign_and_verify_all_key_types() -> anyhow::Result<()> {
        let temp_dir = std::env::temp_dir().join("pdf_sign_unit_tests");
        let _ = std::fs::remove_dir_all(&temp_dir);
        std::fs::create_dir_all(&temp_dir)?;

        // 1. Create a 3-page sample PDF
        let input_pdf = temp_dir.join("sample_3pages.pdf");
        create_sample_pdf(&input_pdf, 3)?;

        // 2. Create a handmade signature PNG
        let sig_png_path = temp_dir.join("handwritten.png");
        let mut sig_img = RgbaImage::new(240, 90);
        for x in 20..220 {
            let y = 45 + (((x as f32) * 0.1).sin() * 20.0) as u32;
            sig_img.put_pixel(x, y, Rgba([10, 30, 140, 255]));
            sig_img.put_pixel(x, y + 1, Rgba([10, 30, 140, 255]));
        }
        sig_img.save(&sig_png_path)?;
        let loaded_png = load_handwritten_png(&sig_png_path)?;

        let test_cases = [
            (KeyGenKind::OpenSshEd25519, "ssh_ed25519", "secret123"),
            (KeyGenKind::PemEd25519, "pem_ed25519", ""),
            (KeyGenKind::PemRsa2048, "pem_rsa", ""),
            (KeyGenKind::OpenPgpEd25519, "pgp_ed25519", "pgpsecret"),
        ];

        for (kind, prefix, pass) in test_cases {
            let priv_path = temp_dir.join(format!("{}_priv", prefix));
            let pub_path = temp_dir.join(format!("{}_pub", prefix));
            let signed_pdf = temp_dir.join(format!("{}_signed.pdf", prefix));

            let meta = generate_keypair(
                kind,
                "Test Signer <signer@example.org>",
                pass,
                &priv_path,
                &pub_path,
            )?;
            assert!(!meta.fingerprint.is_empty());

            let bundle = load_private_key_from_path(&priv_path, pass)?;
            let timestamp = "2026-10-20 17:15:00 +01:00";
            let stamp_data = StampData {
                signer_name: bundle.metadata.signer_identity.clone(),
                timestamp: timestamp.to_string(),
                algorithm: bundle.metadata.algorithm.clone(),
                fingerprint: bundle.metadata.fingerprint.clone(),
                bg_opacity_percent: 30,
            };
            let stamp_imgs = [
                render_signature_stamp_styled(
                    Some(&loaded_png),
                    &stamp_data,
                    StampStyle::Full,
                    640,
                    210,
                ),
                render_signature_stamp_styled(
                    Some(&loaded_png),
                    &stamp_data,
                    StampStyle::LightMetadata,
                    640,
                    210,
                ),
                render_signature_stamp_styled(
                    Some(&loaded_png),
                    &stamp_data,
                    StampStyle::SignatureOnly,
                    640,
                    210,
                ),
                render_signature_stamp_styled(
                    Some(&loaded_png),
                    &stamp_data,
                    StampStyle::MetadataOnly,
                    640,
                    210,
                ),
            ];

            let sign_report = sign_pdf_file(
                &input_pdf,
                &signed_pdf,
                &[stamp_imgs],
                &[StampPlacement::default()],
                &HashMap::new(),
                &bundle,
                &bundle.metadata.signer_identity,
                timestamp,
            )?;
            assert!(sign_report.signature_valid);
            assert_eq!(sign_report.page_count, 3);

            // Verify signed PDF
            let verify_report = verify_pdf_file(&signed_pdf)?;
            assert!(
                verify_report.is_signed && verify_report.signature_valid,
                "Verification failed for {:?}: {}",
                kind,
                verify_report.status_summary
            );
            assert_eq!(verify_report.page_count, 3);

            // Also verify with external Poppler `pdfsig` tool if available
            if Path::new("/usr/bin/pdfsig").exists() {
                let output = std::process::Command::new("/usr/bin/pdfsig")
                    .arg("-nocert")
                    .arg(&signed_pdf)
                    .output()?;
                let stdout = String::from_utf8_lossy(&output.stdout);
                let stderr = String::from_utf8_lossy(&output.stderr);
                println!("pdfsig output for {:?}:\n{}{}", kind, stdout, stderr);
                assert!(
                    stdout.contains("Signature is Valid."),
                    "pdfsig did not report valid signature for {:?}:\nSTDOUT:\n{}\nSTDERR:\n{}",
                    kind,
                    stdout,
                    stderr
                );
            }
        }

        let _ = std::fs::remove_dir_all(&temp_dir);
        Ok(())
    }
}
