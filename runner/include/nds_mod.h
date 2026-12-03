// nds_mod.h — public ABI for code built into the runner from NDS_MOD_DIR.
//
// This is the only header a mod includes. It never pulls in generated-bank
// or runner-internal types: a mod's job is to arm hooks by (bank, addr) and
// read/observe the active CPU's registers and memory through this surface,
// exactly as docs/mod-hooks.md "Mod ABI" describes. Implemented by
// runner/src/mod_hooks.cpp.
//
// Every registered `.c`/`.cpp` file under NDS_MOD_DIR must define
// `void nds_mod_init_<stem>(void)` (stem = its filename without extension,
// sanitized to a C identifier); the generated registry calls it once at
// startup, before the machine runs. That is the right (and only) place to
// call nds_hook_enter / nds_hook_leave: registration happens once, on the
// emulation thread, before any guest code executes.

#pragma once

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef enum NdsHookResult {
    NDS_HOOK_CONTINUE = 0,  // let the original (or already-mutated) body run
    NDS_HOOK_HANDLED  = 1   // the handler produced the result; return now
} NdsHookResult;

// The active CPU's visible state at the moment a hook fires. `r` and `cpsr`
// point directly at the live register file (R0..R15, then CPSR) -- reading
// or writing through them takes effect immediately, the same as the guest
// instruction that would otherwise have run. `entry_lr`/`entry_sp` are a
// snapshot of R14/R13 taken at ENTER and handed unchanged to the matching
// LEAVE call, since by the time leave fires r[13]/r[14] already hold the
// post-return values.
typedef struct NdsHookCtx {
    uint32_t*   r;      // R0..R15 of the active CPU (16 entries)
    uint32_t*   cpsr;
    int         cpu;    // NDS_ARM9 (0) / NDS_ARM7 (1)
    const char* bank;
    uint32_t    addr;
    uint32_t    entry_lr;
    uint32_t    entry_sp;
} NdsHookCtx;

// Register an enter/leave handler for the function at (bank, addr). `addr`
// may carry the BX-style mode bit (bit 0 set = thumb) to disambiguate a bank
// that has both an ARM and a Thumb function at the same address; when only
// one function exists there, the bit is not required and either value is
// accepted. When both exist, bit 0 picks which one -- pass it deliberately,
// the same as you would to BX. Returns 0 on success. A nonzero return means
// (bank, addr) is not a seamed function in this build at all (1) -- a stale
// or misspelled selector fails loudly at startup rather than silently never
// firing.
int nds_hook_enter(const char* bank, uint32_t addr,
                   NdsHookResult (*fn)(NdsHookCtx*));
int nds_hook_leave(const char* bank, uint32_t addr,
                   void (*fn)(NdsHookCtx*));

// Memory access through the active CPU's bus (TCM, mirrors, and I/O behave
// exactly as the guest sees them). `ctx` is accepted for symmetry with the
// register accessors above and for future per-CPU addressing; the current
// implementation always targets whichever CPU is active when called, which
// during a hook callback is always ctx->cpu.
uint32_t nds_mod_read32(NdsHookCtx* ctx, uint32_t addr);
uint16_t nds_mod_read16(NdsHookCtx* ctx, uint32_t addr);
uint8_t  nds_mod_read8 (NdsHookCtx* ctx, uint32_t addr);
void nds_mod_write32(NdsHookCtx* ctx, uint32_t addr, uint32_t value);
void nds_mod_write16(NdsHookCtx* ctx, uint32_t addr, uint16_t value);
void nds_mod_write8 (NdsHookCtx* ctx, uint32_t addr, uint8_t value);

// ---- Extra RAM (runner-only) -------------------------------------------------
// Lay `size` bytes of real, zeroed RAM over part of the main-RAM mirror
// [base, base+size) so a mod can keep tables bigger than the free space in
// the guest's 4 MB (and point the game's literal pools at them). NOT what
// hardware does: pick a range the game never touches -- check with
// nds_mod_extra_ram_stats, which counts every guest (non-mod) access there.
// base/size 4 KiB aligned, inside 0x02400000..0x027DFFFF; call once, from
// nds_mod_init_* or a hook. The contents survive resets and are not in
// savestates (rebuild them from the mod). Returns 0 = ok.
typedef struct NdsExtraRamStats {
    uint64_t reads[2], writes[2];   // [0] ARM9, [1] ARM7; guest accesses only
    uint32_t last_pc[2], last_addr[2];
} NdsExtraRamStats;
int  nds_mod_extra_ram(uint32_t base, uint32_t size);
void nds_mod_extra_ram_stats(NdsExtraRamStats* out);

// ---- Additive 3D polygons (not DS hardware) ---------------------------------
// The DS has no additive blending. A mod that wants a PC-style "add" glow draws
// those polygons translucent with polygon ID `poly_id` and alpha `alpha5`
// (1..30). Their pixels are then added (saturating, src * (alpha5+1)/32 + dst)
// instead of alpha-blended: in the 3D renderer onto the 3D pixel behind (soft
// and compute), and in the 2D compositor onto the layer below when the 3D pixel
// keeps alpha `alpha5` (nothing 3D behind it). poly_id < 0 = off (default).
// Other polygons with the same ID / 3D pixels with the same alpha are affected
// too, so pick values the game does not use.
void nds_mod_set_additive_3d(int poly_id, int alpha5);

// ---- Host-drawn effects (not DS hardware) ----------------------------------
// The runner draws RGBA8 frame strips over the finished composite of a 2D
// engine's line (after BG/OBJ/3D and color effects, before master brightness),
// at WORLD positions: screen = world - origin, where the mod passes the world
// pixel at screen (0,0) every frame (nds_fx_origin). Nothing goes through guest
// RAM/VRAM, so there is no size or colour limit. See docs/mod-hooks.md
// "Effects". Call from a hook (the emulation thread). Data is copied.
//   ADD   (default): dst + rgb * a/255 per channel, saturating (PC "light").
//   ALPHA          : dst * (1 - a) + rgb * a.
// The clock is the runner's frame counter (nds_fx_frame); a spawned effect
// shows frame (now - start) / ticks and is dropped after the last one.
#define NDS_FX_ALPHA (1u << 0)
#define NDS_FX_HFLIP (1u << 1)
typedef struct NdsFxSheetDesc {
    uint32_t        w, h, frames;  // each frame w x h; frames stacked top to bottom
    int32_t         cx, cy;        // anchor inside a frame (lands on the world point)
    const uint32_t* rgba;          // frames*h*w, 0xAABBGGRR (straight alpha)
} NdsFxSheetDesc;
int  nds_fx_sheet(const NdsFxSheetDesc* desc);      // sheet id >= 0, or -1
// gain 0..256 scales a (256 = as stored). delay = frames before the first one.
int  nds_fx_spawn(int engine, int sheet, int32_t world_x, int32_t world_y,
                  uint32_t delay, uint32_t ticks, uint32_t flags, uint32_t gain);  // 0 = ok
void nds_fx_origin(int engine, int32_t world_x, int32_t world_y);
// Screen lines [y0, y1) get no effects (e.g. a HUD drawn in the same 3D layer).
void nds_fx_clip_lines(int engine, int32_t y0, int32_t y1);
void nds_fx_clear(int engine);
uint32_t nds_fx_frame(int engine);

// ---- Extended BG (host tiles over a world map) -----------------------------
// Replace what a TEXT BG of one 2D engine draws with host-side tiles looked up
// through a 32-bit world map, so a layer is no longer limited to the 1024
// tiles a VRAM screen entry can name. The guest keeps scrolling the BG as
// usual: the runner unwraps the latched BGxHOFS/VOFS ring position into world
// space using the origin hint below (world pixel at screen (0,0) this frame),
// which only has to be within half a ring (128/256 px) of the truth.
// Priority, blending, windows and OBJ/3D ordering are unchanged -- only the
// pixels of that BG come from here. See docs/mod-hooks.md "Extended BG".
//
// Call from a hook (the emulation thread). Data is copied; the caller may
// free it after the call. engine 0 = A (main), 1 = B (sub); bg 0..3.
#define NDS_BGEXT_EMPTY 0xFFFFFFFFu   // map cell: transparent
#define NDS_BGEXT_HFLIP (1u << 24)
#define NDS_BGEXT_VFLIP (1u << 25)
typedef struct NdsBgExtDesc {
    uint32_t        scale;       // 1 = 8x8 px tiles; N = (8N)x(8N) (sampled at native res)
    uint32_t        tile_count;
    const uint16_t* tiles;       // tile_count * (8*scale)^2 RGB555, bit15 = opaque
    uint32_t        map_w, map_h;  // world size in 8x8 (native) cells
    const uint32_t* map;         // map_w*map_h: bits 0-23 tile, HFLIP, VFLIP, or EMPTY
    uint16_t        bgcnt_value; // draw from here only while (BGCNT & mask) == value,
    uint16_t        bgcnt_mask;  // else the VRAM path draws (another screen reusing the BG)
} NdsBgExtDesc;
int  nds_bgext_set(int engine, int bg, const NdsBgExtDesc* desc);  // 0 = ok
void nds_bgext_clear(int engine, int bg);                         // back to VRAM
int  nds_bgext_active(int engine, int bg);
void nds_bgext_origin(int engine, int bg, int32_t world_x, int32_t world_y);
// Screen lines [y0, y1) of this BG draw transparent (y0 >= y1 = none; reset by clear).
// For a layer that must not cover a HUD the game draws below it (e.g. in 3D).
void nds_bgext_hide_lines(int engine, int bg, int32_t y0, int32_t y1);
// Overwrite a w x h rectangle of map cells at (x, y) (clipped to the map).
// Cheap when nothing changes; otherwise waits for queued scanlines first.
int  nds_bgext_write_cells(int engine, int bg, uint32_t x, uint32_t y,
                           uint32_t w, uint32_t h, const uint32_t* cells);

// ---- Host-GPU scenery (not DS hardware, RODS T39) ---------------------------
// A static mesh (.rscn, tools/scene_export.py in RODS) is drawn by the host GPU
// (GL ES 3 on Android, desktop GL on Windows) into a colour + depth image with
// the game's own matrices, and the software 3D renderer starts each frame from
// that image instead of the plain clear colour: DS polygons (characters,
// shadows, effects) then depth-test against the scenery exactly as against
// polygons, and nothing of the mesh goes through GX, guest RAM or VRAM.
// Software 3D renderer only (the compute renderer ignores it).
//   nds_scene_load:  read a mesh file (path relative to the working folder);
//                    returns an id >= 0, or -1. Loading the same path again
//                    returns the same id. Uploaded to the GPU on first use.
//   nds_scene_draw:  queue a mesh for the 3D frame the game is building (call
//                    from a hook, emulation thread). Fixed-point 20.12 inputs
//                    as the game keeps them: proj = 4x4 projection,
//                    view = 4x3 camera (position matrix), model = 4x3 object
//                    matrix, row-vector (v * M): clip = v*model*view*proj.
//                    The queue is latched by the frame's SWAP_BUFFERS.
//   nds_scene_stats: numbers of the last latched frame (debug).
int  nds_scene_load(const char* path);
void nds_scene_draw(int id, const int32_t proj[16], const int32_t view[12],
                    const int32_t model[12]);
typedef struct NdsSceneStats {
    uint32_t frames, draws, triangles, scale, wbuffer;
    uint32_t gpu_ns, wait_ns, fill_ns;  // last frame: GPU draw+readback, consumers' wait, fill
    uint32_t ok;                        // 1 = GL ready
} NdsSceneStats;
void nds_scene_stats(NdsSceneStats* out);

// Host audio track (RODS T40) -- one looping music track mixed into the SPU
// output, e.g. a PC soundtrack in place of the game's sequence BGM.
//   nds_audio_track_load: read raw stereo s16le PCM at 32768 Hz (path relative
//                         to the working folder); id >= 0, or -1. Same path =
//                         same id. Whole file is kept in host memory.
//   nds_audio_track_play: start from the beginning; volume 256 = 1.0 (0..1024);
//                         fade_frames = fade-in length in output frames.
//   nds_audio_track_stop: fade out over fade_frames output frames (0 = cut).
//   nds_audio_track_current: id playing (or fading out), -1 = none.
// Emulation thread only (call from hooks / init).
int  nds_audio_track_load(const char* path);
void nds_audio_track_play(int id, int loop, int volume, int fade_frames);
void nds_audio_track_stop(int fade_frames);
int  nds_audio_track_current(void);

#ifdef __cplusplus
}  // extern "C"
#endif
