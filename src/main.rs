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
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Condvar, LazyLock, Mutex, OnceLock};
use std::time::UNIX_EPOCH;

const MAX_CACHED_PDF_PAGES: usize = 24;
const MAX_CACHED_PNGS: usize = 16;

type PageCacheKey = (String, u64, u128, usize);
type PngCacheKey = (String, u64, u128);

#[derive(Clone)]
struct CachedPagePreview {
    image: RgbaImage,
    width_pt: f32,
    height_pt: f32,
    page_count: usize,
    last_used: u64,
}

static PDF_PAGE_CACHE: LazyLock<Mutex<HashMap<PageCacheKey, CachedPagePreview>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));
static HANDWRITTEN_PNG_CACHE: LazyLock<Mutex<HashMap<PngCacheKey, RgbaImage>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));
static CACHE_USE_TICK: AtomicU64 = AtomicU64::new(0);
static PREVIEW_REQUEST_ID: AtomicU64 = AtomicU64::new(0);

struct StampPreviewJob {
    gen_id: u64,
    png_paths: Vec<String>,
    stamp_data: StampData,
    app_weak: slint::Weak<AppWindow>,
}

static STAMP_PREVIEW_GEN: AtomicU64 = AtomicU64::new(0);
static STAMP_PREVIEW_QUEUE: LazyLock<(Mutex<Option<StampPreviewJob>>, Condvar)> =
    LazyLock::new(|| (Mutex::new(None), Condvar::new()));
static STAMP_PREVIEW_WORKER_STARTED: OnceLock<()> = OnceLock::new();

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

#[derive(PartialEq, Eq)]
struct PreviewKey {
    png_paths: Vec<String>,
    signer_name: String,
    algorithm: String,
    fingerprint: String,
    bg_opacity_percent: u8,
}

thread_local! {
    static LAST_RENDERED_PDF_PAGE: RefCell<Option<PageCacheKey>> = const { RefCell::new(None) };
    static PAGE_1_STAMPS: RefCell<Vec<StampPlacement>> = const { RefCell::new(Vec::new()) };
    static PAGE_STAMP_OVERRIDES: RefCell<HashMap<usize, Vec<StampPlacement>>> =
        RefCell::new(HashMap::new());
    static SIGNATURE_PNG_PATHS: RefCell<Vec<String>> = const { RefCell::new(Vec::new()) };
    static STYLE_ON_PAGE_SLINT_IMAGES: RefCell<Vec<[Image; 4]>> = const { RefCell::new(Vec::new()) };
    static ACTIVE_DRAG_ACTION: RefCell<ActiveDragAction> = const { RefCell::new(ActiveDragAction::None) };
    static LAST_PREVIEW_KEY: RefCell<Option<PreviewKey>> = const { RefCell::new(None) };
}

pub fn get_saved_signature_png_paths() -> Vec<String> {
    SIGNATURE_PNG_PATHS.with(|c| c.borrow().clone())
}

slint::slint! {
    import { AppWindow, StampSectionItem, VisualStampItem } from "ui/app.slint";
    export { AppWindow, StampSectionItem, VisualStampItem }
}

fn file_cache_stamp(path: &Path) -> (u64, u128) {
    match std::fs::metadata(path) {
        Ok(meta) => {
            let len = meta.len();
            let mtime = meta
                .modified()
                .ok()
                .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                .map(|d| d.as_nanos())
                .unwrap_or(0);
            (len, mtime)
        }
        Err(_) => (0, 0),
    }
}

fn insert_cached_page(key: PageCacheKey, mut entry: CachedPagePreview) {
    if let Ok(mut cache) = PDF_PAGE_CACHE.lock() {
        entry.last_used = CACHE_USE_TICK.fetch_add(1, Ordering::Relaxed) + 1;
        if cache.len() >= MAX_CACHED_PDF_PAGES && !cache.contains_key(&key) {
            if let Some(oldest_key) = cache
                .iter()
                .min_by_key(|(_, v)| v.last_used)
                .map(|(k, _)| k.clone())
            {
                cache.remove(&oldest_key);
            }
        }
        cache.insert(key, entry);
    }
}

fn main() -> anyhow::Result<()> {
    let app = AppWindow::new()?;

    // Load saved settings from previous run
    let saved_settings = AppSettings::load();
    SIGNATURE_PNG_PATHS.with(|c| {
        *c.borrow_mut() = saved_settings.signature_png_paths.clone();
    });
    saved_settings.apply_to_ui(&app);
    PAGE_1_STAMPS.with(|c| c.borrow_mut().clear());
    PAGE_STAMP_OVERRIDES.with(|c| c.borrow_mut().clear());

    // Reload key metadata if a private key path was restored, then render preview & sync placement
    if !app.get_private_key_path().trim().is_empty() {
        reload_key_metadata(&app);
    }
    update_stamp_preview_sync(&app);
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
                        app.set_sign_status_error(false);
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
                        AppSettings::capture_from_ui(&app).save();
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
                        app.set_sign_status_error(false);
                        app.set_output_pdf_path(file.to_string_lossy().as_ref().into());
                        update_output_pdf_crypto_info(&app);
                        AppSettings::capture_from_ui(&app).save();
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
                        AppSettings::capture_from_ui(&app).save();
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
                        update_stamp_preview(&app);
                        AppSettings::capture_from_ui(&app).save();
                    }
                }
            });
        });
    }

    // Remove a specific signature PNG section by its 1-based png_index and remap placed stamps safely
    {
        let app_weak = app.as_weak();
        app.on_remove_png_at(move |png_idx_i32| {
            if let Some(app) = app_weak.upgrade() {
                let target_idx = png_idx_i32.max(0) as usize;
                if target_idx > 0 {
                    let removed = SIGNATURE_PNG_PATHS.with(|c| {
                        let mut list = c.borrow_mut();
                        let remove_pos = target_idx - 1;
                        if remove_pos < list.len() {
                            list.remove(remove_pos);
                            true
                        } else {
                            false
                        }
                    });
                    if !removed {
                        return;
                    }
                    let remap = |stamps: &mut [StampPlacement]| {
                        for sp in stamps.iter_mut() {
                            if sp.png_index == target_idx {
                                sp.png_index = 0;
                            } else if sp.png_index > target_idx {
                                sp.png_index -= 1;
                            }
                        }
                    };
                    PAGE_1_STAMPS.with(|c| remap(&mut c.borrow_mut()));
                    PAGE_STAMP_OVERRIDES.with(|c| {
                        for stamps in c.borrow_mut().values_mut() {
                            remap(stamps);
                        }
                    });
                    let cur_sel = app.get_selected_png_index().max(0) as usize;
                    let new_sel = if cur_sel == target_idx {
                        0
                    } else if cur_sel > target_idx {
                        cur_sel - 1
                    } else {
                        cur_sel
                    };
                    app.set_selected_png_index(new_sel as i32);
                    update_stamp_preview(&app);
                    AppSettings::capture_from_ui(&app).save();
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

    // Refresh preview only (e.g. opacity slider drag) — coalesced on background worker so slider stays smooth
    {
        let app_weak = app.as_weak();
        app.on_refresh_preview(move || {
            if let Some(app) = app_weak.upgrade() {
                update_stamp_preview(&app);
            }
        });
    }

    // Opacity slider released -> persist setting and ensure final preview is rendered
    {
        let app_weak = app.as_weak();
        app.on_opacity_released(move || {
            if let Some(app) = app_weak.upgrade() {
                update_stamp_preview(&app);
                AppSettings::capture_from_ui(&app).save();
            }
        });
    }

    // Input PDF path manually edited
    {
        let app_weak = app.as_weak();
        app.on_input_pdf_edited(move || {
            if let Some(app) = app_weak.upgrade() {
                app.set_sign_status_error(false);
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
                app.set_sign_status_error(false);
                update_output_pdf_crypto_info(&app);
            }
        });
    }

    // Click a stamp style card in any section -> select (png_index, style) and update selected stamp if one exists
    {
        let app_weak = app.as_weak();
        app.on_select_stamp_style(move |png_idx_i32, style_idx| {
            if let Some(app) = app_weak.upgrade() {
                let style = StampStyle::from_index(style_idx);
                let png_idx = png_idx_i32.max(0) as usize;
                app.set_selected_png_index(png_idx as i32);
                app.set_selected_stamp_style(style.index());

                let cur_page = app.get_preview_page_index().max(0) as usize;
                let (stamps, _) = effective_stamps_for_page(cur_page);
                if !stamps.is_empty() {
                    update_selected_stamp_on_current_page(&app, |sp| {
                        sp.style = style;
                        sp.png_index = png_idx;
                    });
                    sync_visual_placement(&app);
                }
            }
        });
    }

    // Drag-and-drop a stamp style card from any section onto the PDF page at (center_x_pt, center_y_pt)
    {
        let app_weak = app.as_weak();
        app.on_drop_new_stamp(move |png_idx_i32, style_idx, center_x_pt, center_y_pt| {
            if let Some(app) = app_weak.upgrade() {
                let style = StampStyle::from_index(style_idx);
                let png_idx = png_idx_i32.max(0) as usize;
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
                app.set_selected_png_index(png_idx as i32);
                app.set_selected_stamp_style(style.index());
                record_stamps_for_current_page(&app, stamps);
                sync_visual_placement(&app);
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
                let prev_selected = app.get_selected_stamp_index().max(0) as usize;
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
                    let was_selected = idx == prev_selected;

                    // Only hit-test visible '×' delete handle when clicking an already-selected stamp
                    if was_selected
                        && mouse_x_px >= box_x_px + box_w_px - 16.0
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
                            sync_ui_selection_from_stamp(&app, sp);
                        }
                        record_stamps_for_current_page(&app, stamps);
                        update_stamp_coords_for_page(&app, page_w, page_h);
                        return;
                    }

                    app.set_selected_stamp_index(idx as i32);
                    let sp = stamps[idx];
                    sync_ui_selection_from_stamp(&app, &sp);

                    // Only hit-test visible bottom-right resize handle when clicking an already-selected stamp
                    if was_selected
                        && mouse_x_px >= box_x_px + box_w_px - 14.0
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
                    let sel = prev_selected.min(stamps.len().saturating_sub(1));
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
                    ACTIVE_DRAG_ACTION.with(|c| {
                        *c.borrow_mut() = ActiveDragAction::Move {
                            idx: sel,
                            start_x_pt: new_x,
                            start_y_pt: new_y,
                        };
                    });
                    record_stamps_for_current_page(&app, stamps);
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
                            let clamped_x = (start_x_pt + dx_pt).clamp(0.0, (page_w - w).max(0.0));
                            let clamped_y = (start_y_pt - dy_pt).clamp(0.0, (page_h - h).max(0.0));
                            sp.preset = StampPreset::Custom;
                            sp.custom_x_pt = clamped_x;
                            sp.custom_y_pt = clamped_y;
                        });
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
                            let max_w = (page_w - start_x_pt).max(45.0);
                            let max_h = (start_y_pt + start_h_pt).min(page_h).max(24.0);
                            let (clamped_w, clamped_h) = if is_shift {
                                let aspect = (start_w_pt / start_h_pt.max(1.0)).max(0.01);
                                let mut w = if dx_pt.abs() >= (dy_pt * aspect).abs() {
                                    start_w_pt + dx_pt
                                } else {
                                    (start_h_pt + dy_pt) * aspect
                                };
                                let min_w = (45.0_f32).max(24.0 * aspect);
                                let cap_w = max_w.min(max_h * aspect);
                                w = w.clamp(min_w.min(cap_w), cap_w);
                                let h = (w / aspect).clamp(24.0, max_h);
                                (w, h)
                            } else {
                                (
                                    (start_w_pt + dx_pt).clamp(45.0, max_w),
                                    (start_h_pt + dy_pt).clamp(24.0, max_h),
                                )
                            };
                            let new_bottom_y = (start_y_pt + start_h_pt - clamped_h)
                                .clamp(0.0, (page_h - clamped_h).max(0.0));
                            sp.preset = StampPreset::Custom;
                            sp.custom_x_pt = start_x_pt;
                            sp.custom_y_pt = new_bottom_y;
                            sp.width_pt = clamped_w;
                            sp.height_pt = clamped_h;
                        });
                        update_stamp_coords_for_page(&app, page_w, page_h);
                    }
                }
            }
        });
    }

    // Pointer up on page TouchArea: clear active drag state cleanly
    {
        app.on_page_pointer_up(move || {
            ACTIVE_DRAG_ACTION.with(|c| *c.borrow_mut() = ActiveDragAction::None);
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
                        AppSettings::capture_from_ui(&app).save();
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

fn load_handwritten_png_cached(path_str: &str) -> Option<RgbaImage> {
    let trimmed = path_str.trim();
    if trimmed.is_empty() {
        return None;
    }
    let path = Path::new(trimmed);
    let (len, mtime) = file_cache_stamp(path);
    let key: PngCacheKey = (trimmed.to_string(), len, mtime);
    if let Ok(cache) = HANDWRITTEN_PNG_CACHE.lock() {
        if let Some(img) = cache.get(&key) {
            return Some(img.clone());
        }
    }
    let img = load_handwritten_png(path).ok()?;
    if let Ok(mut cache) = HANDWRITTEN_PNG_CACHE.lock() {
        if cache.len() >= MAX_CACHED_PNGS {
            cache.clear();
        }
        cache.insert(key, img.clone());
    }
    Some(img)
}

fn build_preview_inputs(app: &AppWindow) -> (Vec<String>, StampData) {
    let png_paths: Vec<String> = SIGNATURE_PNG_PATHS.with(|c| c.borrow().clone());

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

    (png_paths, stamp_data)
}

fn render_preview_buffers(
    png_paths: &[String],
    stamp_data: &StampData,
) -> (Vec<[RgbaImage; 4]>, Vec<[RgbaImage; 4]>) {
    let styles = [
        StampStyle::Full,
        StampStyle::LightMetadata,
        StampStyle::SignatureOnly,
        StampStyle::MetadataOnly,
    ];

    let mut all_on_page: Vec<[RgbaImage; 4]> = Vec::with_capacity(png_paths.len() + 1);
    let mut all_checker: Vec<[RgbaImage; 4]> = Vec::with_capacity(png_paths.len() + 1);

    // Index 0 is always <none> (no handwritten signature image)
    {
        let on_p_none = styles.map(|st| {
            let (w_px, h_px) = st.render_dimensions_px();
            render_signature_stamp_styled(None, stamp_data, st, w_px, h_px)
        });
        let chk_p_none = on_p_none.each_ref().map(composite_over_checkerboard);
        all_on_page.push(on_p_none);
        all_checker.push(chk_p_none);
    }

    // Followed by any loaded PNG files at indices 1..=N
    for p_str in png_paths {
        let hw_opt = load_handwritten_png_cached(p_str);
        let on_p = styles.map(|st| {
            let (w_px, h_px) = st.render_dimensions_px();
            render_signature_stamp_styled(hw_opt.as_ref(), stamp_data, st, w_px, h_px)
        });
        let chk_p = on_p.each_ref().map(composite_over_checkerboard);
        all_on_page.push(on_p);
        all_checker.push(chk_p);
    }

    (all_on_page, all_checker)
}

fn apply_rendered_previews_to_ui(
    app: &AppWindow,
    png_paths: &[String],
    on_page_rgba: Vec<[RgbaImage; 4]>,
    checker_rgba: Vec<[RgbaImage; 4]>,
) {
    let all_on_page: Vec<[Image; 4]> = on_page_rgba
        .iter()
        .map(|arr| arr.each_ref().map(rgba_to_slint_image))
        .collect();
    let all_checker: Vec<[Image; 4]> = checker_rgba
        .iter()
        .map(|arr| arr.each_ref().map(rgba_to_slint_image))
        .collect();

    if all_on_page.is_empty() {
        return;
    }

    // Build sections: loaded signature PNGs first (with Remove button), followed by Metadata only (No PNG)
    let mut sections = Vec::with_capacity(all_on_page.len());
    for (i, p_str) in png_paths.iter().enumerate() {
        let png_idx = i + 1;
        if let (Some(cards), Some(on_p)) = (all_checker.get(png_idx), all_on_page.get(png_idx)) {
            let name = Path::new(p_str)
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or(p_str.as_str());
            sections.push(StampSectionItem {
                png_index: png_idx as i32,
                title: name.into(),
                can_remove: true,
                card_previews: ModelRc::new(VecModel::from(cards.to_vec())),
                on_page_images: ModelRc::new(VecModel::from(on_p.to_vec())),
            });
        }
    }
    sections.push(StampSectionItem {
        png_index: 0,
        title: "Metadata only (No PNG)".into(),
        can_remove: false,
        card_previews: ModelRc::new(VecModel::from(all_checker[0].to_vec())),
        on_page_images: ModelRc::new(VecModel::from(all_on_page[0].to_vec())),
    });

    let max_idx = all_on_page.len().saturating_sub(1);
    let sel_png_idx = (app.get_selected_png_index().max(0) as usize).min(max_idx);
    app.set_selected_png_index(sel_png_idx as i32);
    app.set_stamp_sections(ModelRc::new(VecModel::from(sections)));

    STYLE_ON_PAGE_SLINT_IMAGES.with(|c| *c.borrow_mut() = all_on_page);

    update_stamp_coords_for_page(app, app.get_page_width_pt(), app.get_page_height_pt());
}

fn ensure_stamp_preview_worker() {
    STAMP_PREVIEW_WORKER_STARTED.get_or_init(|| {
        std::thread::spawn(|| {
            let (lock, cvar) = &*STAMP_PREVIEW_QUEUE;
            loop {
                let job = {
                    let mut guard = match lock.lock() {
                        Ok(g) => g,
                        Err(_) => return,
                    };
                    while guard.is_none() {
                        guard = match cvar.wait(guard) {
                            Ok(g) => g,
                            Err(_) => return,
                        };
                    }
                    guard.take().unwrap()
                };

                // Skip immediately if a newer job was already queued
                if STAMP_PREVIEW_GEN.load(Ordering::SeqCst) != job.gen_id {
                    continue;
                }

                let (on_page_rgba, checker_rgba) =
                    render_preview_buffers(&job.png_paths, &job.stamp_data);

                if STAMP_PREVIEW_GEN.load(Ordering::SeqCst) != job.gen_id {
                    continue;
                }

                let gen_id = job.gen_id;
                let png_paths = job.png_paths;
                let app_weak = job.app_weak;
                let _ = slint::invoke_from_event_loop(move || {
                    if STAMP_PREVIEW_GEN.load(Ordering::SeqCst) != gen_id {
                        return;
                    }
                    if let Some(app) = app_weak.upgrade() {
                        apply_rendered_previews_to_ui(&app, &png_paths, on_page_rgba, checker_rgba);
                    }
                });
            }
        });
    });
}

fn update_stamp_preview_sync(app: &AppWindow) {
    let (png_paths, stamp_data) = build_preview_inputs(app);
    LAST_PREVIEW_KEY.with(|c| {
        *c.borrow_mut() = Some(PreviewKey {
            png_paths: png_paths.clone(),
            signer_name: stamp_data.signer_name.clone(),
            algorithm: stamp_data.algorithm.clone(),
            fingerprint: stamp_data.fingerprint.clone(),
            bg_opacity_percent: stamp_data.bg_opacity_percent,
        });
    });
    let (on_page_rgba, checker_rgba) = render_preview_buffers(&png_paths, &stamp_data);
    apply_rendered_previews_to_ui(app, &png_paths, on_page_rgba, checker_rgba);
}

fn update_stamp_preview(app: &AppWindow) {
    let (png_paths, stamp_data) = build_preview_inputs(app);
    let key = PreviewKey {
        png_paths: png_paths.clone(),
        signer_name: stamp_data.signer_name.clone(),
        algorithm: stamp_data.algorithm.clone(),
        fingerprint: stamp_data.fingerprint.clone(),
        bg_opacity_percent: stamp_data.bg_opacity_percent,
    };
    let unchanged = LAST_PREVIEW_KEY.with(|c| c.borrow().as_ref() == Some(&key));
    if unchanged {
        return;
    }
    LAST_PREVIEW_KEY.with(|c| *c.borrow_mut() = Some(key));

    ensure_stamp_preview_worker();
    let gen_id = STAMP_PREVIEW_GEN.fetch_add(1, Ordering::SeqCst) + 1;
    let job = StampPreviewJob {
        gen_id,
        png_paths,
        stamp_data,
        app_weak: app.as_weak(),
    };

    let (lock, cvar) = &*STAMP_PREVIEW_QUEUE;
    if let Ok(mut guard) = lock.lock() {
        *guard = Some(job);
        cvar.notify_one();
    }
}

fn execute_sign_pdf(app: &AppWindow) -> anyhow::Result<String> {
    AppSettings::capture_from_ui(app).save();
    let input_pdf_str = app.get_input_pdf_path().to_string();
    let output_pdf_str = app.get_output_pdf_path().to_string();
    let key_path_str = app.get_private_key_path().to_string();
    let passphrase = app.get_key_passphrase().to_string();

    if input_pdf_str.trim().is_empty() {
        anyhow::bail!("Please select an input PDF file.");
    }
    if key_path_str.trim().is_empty() {
        anyhow::bail!("Please select a private key file.");
    }
    if output_pdf_str.trim().is_empty() {
        anyhow::bail!("Please specify an output PDF path.");
    }

    let png_paths: Vec<String> = SIGNATURE_PNG_PATHS.with(|c| c.borrow().clone());
    let base_stamps = PAGE_1_STAMPS.with(|c| c.borrow().clone());
    let overrides = PAGE_STAMP_OVERRIDES.with(|c| c.borrow().clone());

    let mut used_png_indices = HashSet::new();
    for sp in &base_stamps {
        used_png_indices.insert(sp.png_index);
    }
    for list in overrides.values() {
        for sp in list {
            used_png_indices.insert(sp.png_index);
        }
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

    let render_all_styles = |hw: Option<&RgbaImage>| -> [RgbaImage; 4] {
        let styles = [
            StampStyle::Full,
            StampStyle::LightMetadata,
            StampStyle::SignatureOnly,
            StampStyle::MetadataOnly,
        ];
        styles.map(|st| {
            let (w_px, h_px) = st.render_dimensions_px();
            render_signature_stamp_styled(hw, &stamp_data, st, w_px, h_px)
        })
    };

    // High-resolution stamp images: index 0 is <none>, indices 1..=N load only PNGs actually referenced
    let mut stamp_images_by_png_and_style: Vec<[RgbaImage; 4]> =
        Vec::with_capacity(png_paths.len() + 1);
    let none_images = render_all_styles(None);
    stamp_images_by_png_and_style.push(none_images.clone());

    for (i, p_str) in png_paths.iter().enumerate() {
        let png_idx = i + 1;
        if used_png_indices.contains(&png_idx) {
            let handwritten = load_handwritten_png(Path::new(p_str.trim()))?;
            stamp_images_by_png_and_style.push(render_all_styles(Some(&handwritten)));
        } else {
            stamp_images_by_png_and_style.push(none_images.clone());
        }
    }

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

    update_output_pdf_crypto_info(app);

    Ok(format!(
        "✓ {} -> Saved to {}",
        report.status_summary,
        output_pdf.display()
    ))
}

fn sync_visual_placement(app: &AppWindow) {
    let input_str = app.get_input_pdf_path().to_string();
    let trimmed = input_str.trim();

    let (page_w, page_h) = if !trimmed.is_empty() {
        let req_page = app.get_preview_page_index().max(0) as usize;
        let (file_len, file_mtime) = file_cache_stamp(Path::new(trimmed));
        let cache_key: PageCacheKey = (trimmed.to_string(), file_len, file_mtime, req_page);

        let already_displayed =
            LAST_RENDERED_PDF_PAGE.with(|cell| cell.borrow().as_ref() == Some(&cache_key));

        if already_displayed {
            (app.get_page_width_pt(), app.get_page_height_pt())
        } else {
            // Check bounded in-memory multi-page cache first
            let cached_opt = PDF_PAGE_CACHE.lock().ok().and_then(|mut cache| {
                cache.get_mut(&cache_key).map(|entry| {
                    entry.last_used = CACHE_USE_TICK.fetch_add(1, Ordering::Relaxed) + 1;
                    entry.clone()
                })
            });

            if let Some(cached) = cached_opt {
                let actual_idx = req_page.min(cached.page_count.saturating_sub(1));
                let actual_key = (trimmed.to_string(), file_len, file_mtime, actual_idx);
                LAST_RENDERED_PDF_PAGE.with(|cell| {
                    *cell.borrow_mut() = Some(actual_key);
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
                            last_used: 0,
                        };
                        let actual_key =
                            (path_owned.clone(), file_len, file_mtime, actual_idx);
                        insert_cached_page(
                            (path_owned.clone(), file_len, file_mtime, req_page),
                            entry.clone(),
                        );
                        insert_cached_page(actual_key.clone(), entry);

                        let _ = slint::invoke_from_event_loop(move || {
                            if PREVIEW_REQUEST_ID.load(Ordering::SeqCst) != req_id {
                                return;
                            }
                            if let Some(app) = app_weak.upgrade() {
                                LAST_RENDERED_PDF_PAGE.with(|cell| {
                                    *cell.borrow_mut() = Some(actual_key);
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
                            let next_key =
                                (path_owned.clone(), file_len, file_mtime, next_idx);
                            let already_cached = PDF_PAGE_CACHE
                                .lock()
                                .ok()
                                .map(|c| c.contains_key(&next_key))
                                .unwrap_or(false);
                            if !already_cached {
                                if let Some((n_img, n_w, n_h, n_cnt)) =
                                    render_pdf_page_preview(Path::new(&path_owned), next_idx)
                                {
                                    insert_cached_page(
                                        next_key,
                                        CachedPagePreview {
                                            image: n_img,
                                            width_pt: n_w,
                                            height_pt: n_h,
                                            page_count: n_cnt,
                                            last_used: 0,
                                        },
                                    );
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
                app.set_selected_stamp_style(sp.style.index());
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

fn sync_ui_selection_from_stamp(app: &AppWindow, placement: &StampPlacement) {
    app.set_selected_stamp_style(placement.style.index());
    app.set_selected_png_index(placement.png_index as i32);
}

fn apply_effective_page_placement_to_ui(app: &AppWindow, page_idx: usize) {
    let (stamps, is_custom) = effective_stamps_for_page(page_idx);
    app.set_current_page_has_custom_pos(is_custom);
    let sel = (app.get_selected_stamp_index().max(0) as usize).min(stamps.len().saturating_sub(1));
    app.set_selected_stamp_index(sel as i32);
    if let Some(sp) = stamps.get(sel) {
        sync_ui_selection_from_stamp(app, sp);
    }
}

fn update_selected_stamp_on_current_page(
    app: &AppWindow,
    mutate: impl FnOnce(&mut StampPlacement),
) {
    let cur_page = app.get_preview_page_index().max(0) as usize;
    let (mut stamps, _) = effective_stamps_for_page(cur_page);
    if stamps.is_empty() {
        let style = StampStyle::from_index(app.get_selected_stamp_style());
        let (w, h) = style.default_dimensions_pt();
        stamps.push(StampPlacement {
            style,
            png_index: app.get_selected_png_index().max(0) as usize,
            width_pt: w,
            height_pt: h,
            ..StampPlacement::default()
        });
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

    match verify_pdf_file(path) {
        Ok(report) if report.is_encrypted => {
            app.set_input_pdf_is_signed(false);
            app.set_input_pdf_is_valid(false);
            app.set_input_pdf_has_error(true);
            app.set_input_pdf_crypto_summary(
                "⚠️ Protected PDF: Document is encrypted and prevents editing.".into(),
            );
            app.set_input_pdf_crypto_details(
                "Remove security/permissions before adding stamps or signing.".into(),
            );
        }
        Ok(report) => {
            app.set_input_pdf_is_signed(report.is_signed);
            app.set_input_pdf_is_valid(report.is_signed && report.signature_valid);
            app.set_input_pdf_has_error(report.is_signed && !report.signature_valid);
            if report.is_signed {
                let signer = if report.signer.is_empty() || report.signer == "-" {
                    "Valid signer".to_string()
                } else {
                    report.signer
                };
                if report.signature_valid {
                    app.set_input_pdf_crypto_summary(
                        format!("✓ Valid signature • {} • {} page(s)", signer, report.page_count)
                            .into(),
                    );
                    app.set_input_pdf_crypto_details(
                        format!(
                            "Key: {} ({}) • Fingerprint: {}",
                            report.key_format, report.algorithm, report.fingerprint
                        )
                        .into(),
                    );
                } else {
                    app.set_input_pdf_crypto_summary(
                        format!("✗ Invalid signature: {}", report.status_summary).into(),
                    );
                    app.set_input_pdf_crypto_details(
                        format!(
                            "Key: {} ({}) • Fingerprint: {}",
                            report.key_format, report.algorithm, report.fingerprint
                        )
                        .into(),
                    );
                }
            } else {
                app.set_input_pdf_crypto_summary(
                    format!("Unsigned PDF ({} page(s))", report.page_count).into(),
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
        app.set_output_pdf_key_valid(false);
        app.set_output_pdf_status_summary("No output PDF specified.".into());
        app.set_output_pdf_crypto_details("".into());
        return;
    }

    let path = Path::new(trimmed);
    if !path.is_file() {
        app.set_output_pdf_file_exists(false);
        app.set_output_pdf_key_valid(false);
        let in_path = app.get_input_pdf_path().to_string();
        if in_path.trim().is_empty() {
            app.set_output_pdf_status_summary("Select an input PDF to begin.".into());
        } else {
            app.set_output_pdf_status_summary("Ready to sign (click 'Sign & Stamp PDF').".into());
        }
        app.set_output_pdf_crypto_details("".into());
        return;
    }

    app.set_output_pdf_file_exists(true);
    match verify_pdf_file(path) {
        Ok(report) => {
            app.set_output_pdf_key_valid(report.is_signed && report.signature_valid);

            if report.is_signed {
                if report.signature_valid {
                    let signer = if report.signer.is_empty() || report.signer == "-" {
                        "Valid signer".to_string()
                    } else {
                        report.signer
                    };
                    app.set_output_pdf_status_summary(
                        format!("✓ Valid signature • {} • {} page(s)", signer, report.page_count)
                            .into(),
                    );
                    app.set_output_pdf_crypto_details(
                        format!(
                            "Key: {} ({}) • Fingerprint: {}",
                            report.key_format, report.algorithm, report.fingerprint
                        )
                        .into(),
                    );
                } else {
                    app.set_output_pdf_status_summary(
                        format!("✗ Invalid signature: {}", report.status_summary).into(),
                    );
                    app.set_output_pdf_crypto_details(
                        format!(
                            "Key: {} ({}) • Fingerprint: {}",
                            report.key_format, report.algorithm, report.fingerprint
                        )
                        .into(),
                    );
                }
            } else {
                app.set_output_pdf_key_valid(false);
                app.set_output_pdf_status_summary(
                    format!("Output file exists but is unsigned ({} page(s))", report.page_count)
                        .into(),
                );
                app.set_output_pdf_crypto_details("".into());
            }
        }
        Err(err) => {
            app.set_output_pdf_key_valid(false);
            app.set_output_pdf_status_summary(format!("✗ Verification error: {:#}", err).into());
            app.set_output_pdf_crypto_details("".into());
        }
    }
}

fn rgba_to_slint_image(img: &RgbaImage) -> Image {
    let buffer =
        SharedPixelBuffer::<Rgba8Pixel>::clone_from_slice(img.as_raw(), img.width(), img.height());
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
    use lopdf::{Document, Object};

    fn make_test_dir(name: &str) -> anyhow::Result<PathBuf> {
        let dir = std::env::temp_dir().join(format!("pdf_sign_test_{}", name));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir)?;
        Ok(dir)
    }

    fn make_test_stamp_images(loaded_png: &RgbaImage, data: &StampData) -> [RgbaImage; 4] {
        [
            StampStyle::Full,
            StampStyle::LightMetadata,
            StampStyle::SignatureOnly,
            StampStyle::MetadataOnly,
        ]
        .map(|st| {
            let (w, h) = st.render_dimensions_px();
            render_signature_stamp_styled(Some(loaded_png), data, st, w, h)
        })
    }

    #[test]
    fn test_end_to_end_sign_and_verify_all_key_types() -> anyhow::Result<()> {
        let temp_dir = make_test_dir("e2e")?;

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
                "José Signer <signer@example.org>",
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
            let stamp_imgs = make_test_stamp_images(&loaded_png, &stamp_data);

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

    #[test]
    fn test_tamper_detection_and_security() -> anyhow::Result<()> {
        let temp_dir = make_test_dir("tamper")?;
        let input_pdf = temp_dir.join("input.pdf");
        create_sample_pdf(&input_pdf, 1)?;

        let priv_path = temp_dir.join("key");
        let pub_path = temp_dir.join("key.pub");
        let signed_pdf = temp_dir.join("signed.pdf");

        generate_keypair(
            KeyGenKind::OpenSshEd25519,
            "Tamper Tester",
            "pw",
            &priv_path,
            &pub_path,
        )?;
        let bundle = load_private_key_from_path(&priv_path, "pw")?;
        let stamp_data = StampData {
            signer_name: "Tamper Tester".to_string(),
            timestamp: "2026-10-20 12:00:00 +00:00".to_string(),
            algorithm: bundle.metadata.algorithm.clone(),
            fingerprint: bundle.metadata.fingerprint.clone(),
            bg_opacity_percent: 50,
        };
        let blank_png = RgbaImage::new(100, 40);
        let stamp_imgs = make_test_stamp_images(&blank_png, &stamp_data);

        sign_pdf_file(
            &input_pdf,
            &signed_pdf,
            &[stamp_imgs],
            &[StampPlacement::default()],
            &HashMap::new(),
            &bundle,
            "Tamper Tester",
            "2026-10-20 12:00:00 +00:00",
        )?;

        let orig_bytes = std::fs::read(&signed_pdf)?;
        assert!(verify_pdf_file(&signed_pdf)?.signature_valid);

        // 1. Tamper with PDF body content ("Sample Document" -> "Tamper Document")
        {
            let mut tampered = orig_bytes.clone();
            let pos = tampered
                .windows(b"Sample".len())
                .position(|w| w == b"Sample")
                .expect("expected Sample text in PDF");
            tampered[pos..pos + 6].copy_from_slice(b"Tamper");
            let p = temp_dir.join("tampered_body.pdf");
            std::fs::write(&p, &tampered)?;
            let rep = verify_pdf_file(&p)?;
            assert!(rep.is_signed && !rep.signature_valid, "body tamper must fail");
        }

        // 2. Append trailing bytes after %%EOF (incremental update attack)
        {
            let mut appended = orig_bytes.clone();
            appended.extend_from_slice(b"\n% appended incremental update\n");
            let p = temp_dir.join("appended.pdf");
            std::fs::write(&p, &appended)?;
            let rep = verify_pdf_file(&p)?;
            assert!(
                rep.is_signed && !rep.signature_valid,
                "trailing bytes outside /ByteRange must fail"
            );
        }

        // 3. Corrupt the CMS ECDSA signature bytes inside /Contents while leaving messageDigest intact
        {
            let mut corrupted = orig_bytes.clone();
            // Locate /Contents <...> hex block and flip a hex char in the CMS signature (just before OID_PDF_SIGN_NATIVE_SIG)
            let native_oid_hex = b"06092B0601040183D45F01";
            let oid_pos = corrupted
                .windows(native_oid_hex.len())
                .position(|w| w == native_oid_hex)
                .expect("expected native signature OID in /Contents hex");
            // Flip a byte ~20 hex chars before unsignedAttrs (inside SignerInfo.signature)
            let target = oid_pos - 24;
            corrupted[target] = if corrupted[target] == b'0' { b'1' } else { b'0' };
            let p = temp_dir.join("corrupted_cms_sig.pdf");
            std::fs::write(&p, &corrupted)?;
            let rep = verify_pdf_file(&p)?;
            assert!(
                rep.is_signed && !rep.signature_valid,
                "corrupted CMS signature must fail cryptographic verification"
            );
        }

        // 4. Strip OID_PDF_SIGN_NATIVE_SIG from /Contents (keeping CMS signature valid!)
        {
            let mut stripped = orig_bytes.clone();
            let native_oid_hex = b"06092B0601040183D45F01";
            let oid_pos = stripped
                .windows(native_oid_hex.len())
                .position(|w| w == native_oid_hex)
                .expect("expected native signature OID in /Contents hex");
            // Change OID last byte from 01 -> 02 so OID_PDF_SIGN_NATIVE_SIG is absent
            stripped[oid_pos + native_oid_hex.len() - 1] = b'2';
            let p = temp_dir.join("stripped_native_sig.pdf");
            std::fs::write(&p, &stripped)?;
            let rep = verify_pdf_file(&p)?;
            assert!(
                rep.is_signed && !rep.signature_valid,
                "stripping native signature attribute must fail when /PdfSignMeta has PublicKey"
            );
        }

        let _ = std::fs::remove_dir_all(&temp_dir);
        Ok(())
    }

    #[test]
    fn test_passphrase_validation() -> anyhow::Result<()> {
        let temp_dir = make_test_dir("passphrase")?;

        // OpenSSH wrong passphrase must fail
        let ssh_priv = temp_dir.join("ssh_k");
        let ssh_pub = temp_dir.join("ssh_k.pub");
        generate_keypair(KeyGenKind::OpenSshEd25519, "SSH", "goodpass", &ssh_priv, &ssh_pub)?;
        assert!(load_private_key_from_path(&ssh_priv, "wrongpass").is_err());
        assert!(load_private_key_from_path(&ssh_priv, "").is_err());

        // OpenPGP wrong/empty passphrase must fail immediately on load
        let pgp_priv = temp_dir.join("pgp_k");
        let pgp_pub = temp_dir.join("pgp_k.pub");
        generate_keypair(KeyGenKind::OpenPgpEd25519, "PGP", "goodpgp", &pgp_priv, &pgp_pub)?;
        assert!(load_private_key_from_path(&pgp_priv, "wrongpgp").is_err());
        assert!(load_private_key_from_path(&pgp_priv, "").is_err());

        // PEM key generation must reject non-empty passphrase instead of silently writing plaintext
        assert!(generate_keypair(
            KeyGenKind::PemEd25519,
            "PEM",
            "should_fail",
            &temp_dir.join("pem_ed"),
            &temp_dir.join("pem_ed.pub"),
        )
        .is_err());
        assert!(generate_keypair(
            KeyGenKind::PemRsa2048,
            "PEM",
            "should_fail",
            &temp_dir.join("pem_rsa"),
            &temp_dir.join("pem_rsa.pub"),
        )
        .is_err());

        let _ = std::fs::remove_dir_all(&temp_dir);
        Ok(())
    }

    #[test]
    fn test_rotated_and_cropped_pdf_stamping() -> anyhow::Result<()> {
        let temp_dir = make_test_dir("rotated")?;
        let input_pdf = temp_dir.join("rotated.pdf");
        create_sample_pdf(&input_pdf, 1)?;

        // Add /Rotate 90 and /CropBox [10 20 500 700] to page 1
        let mut doc = Document::load(&input_pdf)?;
        let first_page_id = *doc.get_pages().values().next().unwrap();
        let page_dict = doc.get_object_mut(first_page_id)?.as_dict_mut()?;
        page_dict.set("Rotate", Object::Integer(90));
        page_dict.set(
            "CropBox",
            Object::Array(vec![10.into(), 20.into(), 500.into(), 700.into()]),
        );
        doc.save(&input_pdf)?;

        // Visual dimensions must swap CropBox width (490) and height (680) due to /Rotate 90
        let (vis_w, vis_h) = get_first_page_dimensions(&input_pdf).expect("dimensions");
        assert!((vis_w - 680.0).abs() < 0.1);
        assert!((vis_h - 490.0).abs() < 0.1);

        let priv_path = temp_dir.join("rot_key");
        let pub_path = temp_dir.join("rot_key.pub");
        generate_keypair(KeyGenKind::PemEd25519, "Rot", "", &priv_path, &pub_path)?;
        let bundle = load_private_key_from_path(&priv_path, "")?;
        let stamp_data = StampData {
            signer_name: "Rot".to_string(),
            timestamp: "2026-10-20 12:00:00 +00:00".to_string(),
            algorithm: bundle.metadata.algorithm.clone(),
            fingerprint: bundle.metadata.fingerprint.clone(),
            bg_opacity_percent: 80,
        };
        let blank_png = RgbaImage::new(100, 40);
        let stamp_imgs = make_test_stamp_images(&blank_png, &stamp_data);

        let signed_pdf = temp_dir.join("rotated_signed.pdf");
        let rep = sign_pdf_file(
            &input_pdf,
            &signed_pdf,
            &[stamp_imgs],
            &[StampPlacement::default()],
            &HashMap::new(),
            &bundle,
            "Rot",
            "2026-10-20 12:00:00 +00:00",
        )?;
        assert!(rep.signature_valid);
        assert!(verify_pdf_file(&signed_pdf)?.signature_valid);

        let _ = std::fs::remove_dir_all(&temp_dir);
        Ok(())
    }

    #[test]
    fn test_settings_round_trip() -> anyhow::Result<()> {
        let temp_dir = make_test_dir("settings")?;
        let conf = temp_dir.join("settings.conf");
        let s = AppSettings {
            input_pdf_path: "/tmp/a.pdf".to_string(),
            output_pdf_path: "/tmp/a_signed.pdf".to_string(),
            signature_png_paths: vec!["/tmp/sig1.png".to_string(), "/tmp/sig2.png".to_string()],
            selected_png_index: 2,
            stamp_bg_opacity: 42.0,
            ..AppSettings::default()
        };
        s.save_to_path(&conf)?;

        let loaded = AppSettings::load_from_path(&conf);
        assert_eq!(loaded.input_pdf_path, "/tmp/a.pdf");
        assert_eq!(loaded.output_pdf_path, "/tmp/a_signed.pdf");
        assert_eq!(loaded.signature_png_paths, vec!["/tmp/sig1.png", "/tmp/sig2.png"]);
        assert_eq!(loaded.selected_png_index, 2);
        assert!((loaded.stamp_bg_opacity - 42.0).abs() < 0.01);

        let _ = std::fs::remove_dir_all(&temp_dir);
        Ok(())
    }
}
