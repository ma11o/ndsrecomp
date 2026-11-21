# Mod hooks: replacing and observing guest functions without editing generated C

Status: design. Nothing here is implemented yet.

## Goal

Let code that lives outside `generated/` intercept a recompiled guest
function, identified by `<bank>:0xADDR` (the identity `--analysis-json` and
the dispatch tables already use):

- **enter** — run host code when the function is entered; it may inspect and
  change registers and memory, then either let the original body run or
  complete the call itself (a full replacement);
- **leave** — run host code when that particular invocation returns to its
  caller, with the return value visible in `r0`.

"Before", "Replace" and "After" are all expressible with these two. Generated
C stays machine output: regenerating a bank never loses a mod, and a mod never
patches a bank.

This is a separate seam from performance HLE (`HLE_ARCHITECTURE.md`). HLE
replacements must be byte-identical to the LLE floor and are promoted by
measurement. Mod hooks exist to *change* behavior, are off unless a mod
registers one, and make no parity claim while active.

## What the generated code allows (constraints found by reading it)

1. **A generated C function is not a guest call frame.** Every instruction
   starts with `if (runtime_should_yield()) return;`, and the scheduler
   re-enters the same C function later at an interior PC through the resume
   `switch (g_cpu.R[15])`. A C `return` therefore means "yield, IRQ, unwind,
   or guest return" — host code placed after the call to the body would run
   at arbitrary points. **Leave hooks cannot be "code after the call".**
2. **Static banks call each other directly** (`BL` lowers to a C call of the
   callee's public symbol; literal branches cache a function pointer in an
   `NdsLinkSlot`). A hook that lives only in `runtime_dispatch` misses those
   calls — the same observation `HLE_ARCHITECTURE.md` makes. The seam has to
   be the callee's public symbol.
3. **The call-return stack (`g_crs`) is a host-side fast path, not a guest
   call stack.** Entries are cancelled on unwind, dropped in bulk on
   overflow, and a return that misses it is simply dispatched. It cannot be
   trusted to pair a return with its call.
4. **Every computed PC write in generated code funnels through two runtime
   functions**, with `g_cpu` fully updated (SP already written back) before
   the call: `runtime_call_should_return(target)` for return-shaped transfers
   (`bx lr`, `mov pc, lr`, `pop {…, pc}`), and `runtime_dispatch*()` →
   `runtime_dispatch_impl()` for everything else and for should-return
   misses. The Tier-3 interpreter reaches native code again only through its
   per-transfer `nds_has_bank()` probe in `tier3_run()`.
5. **Entry can be observed twice.** If the very first instruction yields, the
   function is re-entered with `R15 == start` again. `g_insn_count[cpu]` is
   incremented only after the yield check, so "no instruction retired since
   the enter hook ran" identifies the duplicate.
6. **Leaf inlining and fall-through coalescing bypass the public symbol.**
   The HLE profile path already excludes its candidates from both
   (`build_inline_leaves`, `build_superblocks`); hookable functions need the
   same exclusion.

## Design

### Seam: a wrapper on the public symbol

For each hookable function the recompiler emits the body under a private name
and a public wrapper, the shape `HLE_ARCHITECTURE.md` already uses:

```c
static void mkds_arm9_func_02012340__lle(void) { /* unchanged body */ }

void mkds_arm9_func_02012340(void) {
    if (g_hook_mkds_arm9_02012340.armed &&
        g_cpu.R[15] == 0x02012340u &&
        runtime_hook_enter(&g_hook_mkds_arm9_02012340))
        return;                       /* the mod completed the call */
    mkds_arm9_func_02012340__lle();
}
```

Direct calls, link slots and dispatch rows all target the wrapper; interior-PC
resumes fail the `R15 == start` test and fall straight into the body. An
unarmed slot costs one load and a predictable branch per guest call, next to
the per-instruction yield check the body already pays.

Each bank gets `<bank>_hooks.c`: the slot definitions plus a sorted
`{addr, thumb, &slot}` table, so a mod can arm a slot by `(bank, addr)` at
startup without the generated header.

**Which functions get a seam** is a recompiler flag, default off so existing
output (and `codegen_golden`) is untouched:

- `--hook-seams manifest --hook-manifest <toml>` — only listed functions.
  Adding a target means regenerating and recompiling one shard.
- `--hook-seams all` — every function in the bank. Any function becomes
  hookable by relinking a mod; no regeneration per experiment. Disables leaf
  inlining for the bank.

### Enter

`runtime_hook_enter(slot)`:

1. If the top hook frame for this CPU is this slot with the same entry SP and
   `g_insn_count` has not advanced, this is the duplicate entry from
   constraint 5 — return 0 without calling the mod again.
2. Call the mod's enter handler with a context (register file, CPSR, CPU,
   function id, entry LR/SP).
3. `NDS_HOOK_CONTINUE` → if the slot has a leave handler, push a return watch
   (below); return 0 so the original body runs — with whatever register or
   memory changes the handler made.
4. `NDS_HOOK_HANDLED` → the handler has produced the result. The runtime
   performs the guest return on its behalf (`R15 = entry LR`, CPSR.T from
   bit 0 on ARMv5 / unchanged rules as for `bx lr`), runs the leave handler
   immediately if one is armed, and returns 1. The wrapper returns to its C
   caller, whose existing `R15 != return_pc` check handles the rest; when
   entered from dispatch, the scheduler continues at the new PC.

A handler must not call back into guest code synchronously: the callee may
yield, and there is no host frame to resume into. "Call the original, then
post-process" is written as *enter → CONTINUE* plus a *leave* handler.
Synchronous guest calls from mods need a nested run loop with its own
scheduling rules and are out of scope here.

### Leave: a return watch, not a trampoline

Rewriting LR to point at a trampoline would be guest-visible (functions that
store, compare or tail-call through LR) and needs an executable address to
exist. Instead the runtime keeps, per CPU, a small stack of **return watches**
`{slot, return_pc (with mode bit), entry_sp}` pushed at enter.

A watch fires when the CPU transfers to `return_pc` **with `SP == entry_sp`**:
under AAPCS the callee restores SP before returning, recursion leaves deeper
frames with a lower SP, IRQ handlers run on the IRQ-mode SP, and another OS
thread runs on another stack — so SP disambiguates all of them without
inspecting LR. The check sits at the three choke points from constraint 4
(`runtime_call_should_return`, `runtime_dispatch_impl`, the Tier-3 transfer
probe), guarded by a per-CPU "any watch armed" flag so the unhooked path costs
one load.

On a match the watch is popped and the leave handler runs with the post-return
register state; it may rewrite `r0`/`r1` or memory. Tail calls need nothing
special: a function entered by `b` is watched with the LR its caller left,
which is exactly where it will return.

Watches whose function never returns (thread killed, `longjmp`-style unwinds)
would leak; the stack is bounded, evicts oldest-first, and counts evictions in
the diagnostics so a mod author can see it.

### Mod ABI (host side)

```c
typedef enum { NDS_HOOK_CONTINUE = 0, NDS_HOOK_HANDLED = 1 } NdsHookResult;

typedef struct NdsHookCtx {
    uint32_t*   r;          /* R0..R15 of the active CPU */
    uint32_t*   cpsr;
    int         cpu;        /* NDS_ARM9 / NDS_ARM7 */
    const char* bank;
    uint32_t    addr;
    uint32_t    entry_lr, entry_sp;
} NdsHookCtx;

int nds_hook_enter(const char* bank, uint32_t addr,
                   NdsHookResult (*fn)(NdsHookCtx*));
int nds_hook_leave(const char* bank, uint32_t addr, void (*fn)(NdsHookCtx*));

uint32_t nds_mod_read32(NdsHookCtx*, uint32_t addr);   /* + 8/16, write*  */
```

Memory access goes through the active CPU's bus so TCM, mirrors and I/O behave
as the guest sees them. Registration returns non-zero when `(bank, addr)` has
no seam, so a mod built against a stale analysis index fails loudly at startup
instead of silently never firing.

Mods are compiled into the runner from a directory given at configure time
(`-DNDS_MOD_DIR=…`), each exposing `void nds_mod_init(void)`. Loading shared
libraries at runtime can come later; static linking keeps the first version
free of platform loader differences.

### Extended BG (host tiles over a world map)

A text BG screen entry names a tile with 10 bits, so one layer can show at
most 1024 distinct 8x8 tiles. Since the 2D engines are drawn by the CPU
compositor (`gpu2d.cpp`), a mod can lift that limit for one BG without
touching guest VRAM:

```c
typedef struct NdsBgExtDesc {
    uint32_t scale;              /* tiles are (8*scale)^2 px; sampled at native res */
    uint32_t tile_count;
    const uint16_t* tiles;       /* RGB555, bit15 = opaque */
    uint32_t map_w, map_h;       /* world size in 8x8 cells */
    const uint32_t* map;         /* bits 0-23 tile, NDS_BGEXT_HFLIP/VFLIP, or NDS_BGEXT_EMPTY */
    uint16_t bgcnt_value, bgcnt_mask;
} NdsBgExtDesc;

int  nds_bgext_set(int engine, int bg, const NdsBgExtDesc*);   /* copies; 0 = ok */
void nds_bgext_clear(int engine, int bg);
int  nds_bgext_active(int engine, int bg);
void nds_bgext_origin(int engine, int bg, int32_t world_x, int32_t world_y);
void nds_bgext_hide_lines(int engine, int bg, int32_t y0, int32_t y1);
int  nds_bgext_write_cells(int engine, int bg, uint32_t x, uint32_t y,
                           uint32_t w, uint32_t h, const uint32_t* cells);
```

- **Hidden lines**: `nds_bgext_hide_lines(engine, bg, y0, y1)` makes screen
  lines `[y0, y1)` of the extended BG transparent (`y0 >= y1` = none; reset
  by `clear`). Use it when a raised-priority layer would cover a HUD the game
  draws behind it, e.g. a 3D status bar: unlike the DS windows it does not
  fight the game's own WININ/WINOUT/DISPCNT writes.  Changing the range
  drains queued scanlines first; repeating the same range is free.

- **Where it plugs in**: `decode_bg_line()`, the single entry every text BG
  goes through (the plain compositor, the general/3D path and the wide HUD
  path). With the BG's bit set in a per-engine mask, `decode_bgext_line()`
  fills the same `BgLine` (15-bit colour + opaque bit) the VRAM decoder
  would, so priority, windows, blending, OBJ and 3D ordering are untouched.
  With no extended BG registered the cost is one mask test per text line,
  and the VRAM path (the one compared against the oracle) is unchanged.
- **Positioning**: the guest keeps scrolling the BG. Per line the latched
  BGxHOFS/VOFS ring position (256/512 px) is unwrapped into world space
  around the mod's origin hint (`world = hint + wrap(ring - hint)`), so the
  hint only has to be within half a ring of the truth (128 px vertically for
  a 256-high ring). This is what lets the hint come from a once-per-frame
  hook while scanlines are rendered later on worker threads. It assumes the
  game keeps ring ≡ world (mod ring size), which is how streamed tile maps
  are normally written.
- **Gate**: the layer draws from the host only while the line's latched
  `(BGCNT & bgcnt_mask) == bgcnt_value`. A menu or another screen that reuses
  the BG with a different BGCNT falls back to VRAM on that very line, with no
  help from the mod. Mask out the priority bits if the mod changes them.
- **Lifetime**: the mod sets it on entering the place it applies to and clears
  it on leaving (both cheap; set copies the data). `write_cells` patches a
  rectangle of the map (e.g. per-frame show/hide by depth) and skips the
  drain when nothing changed.
- **Threading**: all calls run on the emulation thread. `set`, `clear` and a
  changing `write_cells` drain outstanding scanline jobs first (fence cause
  `bgext`); the origin is a relaxed atomic and needs no drain.
- **HD reuse**: `scale > 1` already accepts higher-resolution tiles; today
  they are point-sampled at native resolution. An internal-resolution
  presenter can later sample them at full density from the same world map.
- Not handled: mosaic (ignored on an extended BG), affine/extended BGs,
  savestates (the mod re-registers on its next frame hook).

### Effects (host-drawn RGBA strips, not DS hardware)

`nds_fx_sheet` registers a strip of RGBA8 frames (copied); `nds_fx_spawn`
shows one at a WORLD position on engine A or B. The runner draws it over the
finished composite of each line (after BG/OBJ/3D and the color effects, before
master brightness), so it needs no guest RAM, VRAM, palette or OAM: frames keep
their full size and 24-bit colour. Real hardware cannot do this.

- **Blend**: `ADD` (default) = `dst + rgb * a/255` per channel, saturating --
  the PC client's "light" blend, where black adds nothing. `NDS_FX_ALPHA` =
  `dst * (1 - a) + rgb * a`. `gain` (0..256) scales `a`. `NDS_FX_HFLIP` mirrors
  the frame (the anchor is mirrored with it).
- **Position**: `screen = world - origin`, with the origin (world pixel at
  screen (0,0)) passed by the mod every frame (`nds_fx_origin`). The origin,
  like the frame clock, lives in the 2D unit state and is latched with each
  line, so a line draws with the values of its own frame.
- **Time**: the runner's frame counter (`nds_fx_frame`, +1 per frame). A spawn
  shows frame `(now - start) / ticks` from `start = now + delay` and is
  dropped after the last frame.
- **Depth**: on top of everything on the engine (effects of a hit are drawn
  last on the PC too). `nds_fx_clip_lines(engine, y0, y1)` keeps screen lines
  `[y0, y1)` clear, e.g. a HUD the game draws in the same 3D layer.
- **Cost / parity**: with nothing spawned on an engine a line pays one count
  test; while something is spawned that engine takes the general compositor
  path. The parity path is unchanged while no effect is alive.
- **Threading**: emulation thread only. `sheet`, `spawn`, `clear` and a
  changed clip drain outstanding scanline jobs first (fence cause `bgext`).
- Not handled: the direct / adaptive (HD) presenters (they do not call the
  line compositor), savestates (spawned effects are dropped on load; sheets
  stay registered).

### Extra RAM (runner-only, over a main-RAM mirror)

`nds_mod_extra_ram(base, size)` lays `size` bytes of real, zeroed RAM over
`[base, base+size)` inside the main-RAM mirror `0x02400000..0x027DFFFF`, so a
mod can keep a table bigger than the free space in the guest's 4 MB and point
the game's literal pools at it (Red Stone: a 16 x 25 skill table, 99,200 B,
at `0x02600000`). This is **not hardware**: on a DS that range aliases the
first 4 MB.

- **Bus**: the inline fast path (`nds_busf_classify`) sends the range to the
  slow path (one compare against `g_busf_xram_base/size`), and `resolve()`
  serves the extra backing there. With no extra RAM requested (size 0, the
  default) every path is unchanged; verification builds never request it.
  The header change means generated banks must be recompiled once.
- **Proof the game does not use it**: every guest access to the range is
  counted (`nds_mod_extra_ram_stats`, debug port `{"cmd":"xram_stats"}`:
  reads/writes per CPU and the last pc/address). A mod's own
  `nds_mod_read*/write*` are not counted. Request the RAM without redirecting
  anything first; the counters must stay 0 across the game's scenes.
- **Lifetime**: base/size 4 KiB aligned, requested once (from
  `nds_mod_init_*`). The contents survive resets, are not in savestates and
  carry no Tier-3 provenance (never execute from it). Rebuild it from the mod.
- **Ports**: Android shares bus.cpp, so the same call works there (the
  allocation is 128 KiB of heap).

### Timing and determinism

Hook handlers consume no guest cycles. With no hook armed the machine must be
bit-identical to a build without seams; that is the acceptance gate below.
With a hook armed, parity with the oracle is intentionally given up. Return
watches are not part of savestates in the first version: loading a state
clears them, and the diagnostics say so.

## Limits of the first version

- Only functions in **static banks** have seams. Code that runs on Tier 3 (on
  macOS that includes every overlay, since the live shard compiler is not
  available there) cannot be hooked until it is covered by a bank.
- Content-validated banks (`--validate-live-bytes`) have seams too: slots are
  per bank, and each validated bank describes one generation of the bytes at
  its addresses (another overlay at the same address is another bank, with
  its own slots). Dispatch rows keep their validation record and name the
  public wrapper, so a hook fires only after the live bytes matched; on a
  mismatch the row is skipped and whatever else covers the address (another
  bank, or Tier 3) runs instead, without this bank's hook. Only
  `--coalesce-fallthroughs` is still rejected, because it folds a hookable
  function into its caller and deletes the public symbol the seam lives on.
  With `--prune-preceding-owned`, an address whose row was pruned in favour
  of an earlier bank is reached through that bank's seam, not this one.
- No synchronous guest calls from a handler; no mid-function (address-level)
  hooks. Both are natural follow-ups: the second is an enter seam on a
  basic-block leader.

## Acceptance

1. `codegen_golden` unchanged with the flag off; a new golden case pins the
   wrapper shape with it on.
2. Runtime unit test on a synthetic bank: enter/CONTINUE, enter/HANDLED,
   leave with modified `r0`, recursion (two watches, correct order), a yield
   on the first instruction (enter fires once), a return reached through
   `runtime_dispatch` rather than the fast path, and watch eviction.
3. A/B on a real title built with `--hook-seams all` and no mod registered:
   identical framebuffer/RAM digests at a fixed VBlank versus a build without
   seams, and frame time within noise.
4. End to end: pick a function from the analysis index, register an enter
   hook that counts calls and a leave hook that changes its result, and show
   both take effect in the running game.
