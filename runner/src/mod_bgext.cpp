// mod_bgext.cpp -- the nds_bgext_* half of the mod ABI (nds_mod.h), forwarding
// to the 2D renderer (gpu2d.cpp). Kept out of mod_hooks.cpp so the unit tests
// that link mod_hooks.cpp without the renderer keep linking.
#include "nds_mod.h"
#include "gpu2d.h"

extern "C" {

int nds_bgext_set(int engine, int bg, const NdsBgExtDesc* d) {
    if (!d) return 1;
    NdsGpu2dBgExt g{};
    g.scale = d->scale;
    g.tile_count = d->tile_count;
    g.tiles = d->tiles;
    g.map_w = d->map_w;
    g.map_h = d->map_h;
    g.map = d->map;
    g.bgcnt_value = d->bgcnt_value;
    g.bgcnt_mask = d->bgcnt_mask;
    return nds_gpu2d_bgext_set(engine, bg, g) ? 0 : 1;
}

void nds_bgext_clear(int engine, int bg) { nds_gpu2d_bgext_clear(engine, bg); }

int nds_bgext_active(int engine, int bg) {
    return nds_gpu2d_bgext_active(engine, bg) ? 1 : 0;
}

void nds_bgext_origin(int engine, int bg, int32_t x, int32_t y) {
    nds_gpu2d_bgext_origin(engine, bg, x, y);
}

void nds_bgext_hide_lines(int engine, int bg, int32_t y0, int32_t y1) {
    nds_gpu2d_bgext_hide_lines(engine, bg, y0, y1);
}

int nds_bgext_write_cells(int engine, int bg, uint32_t x, uint32_t y,
                          uint32_t w, uint32_t h, const uint32_t* cells) {
    return nds_gpu2d_bgext_write_cells(engine, bg, x, y, w, h, cells) ? 0 : 1;
}

}  // extern "C"
