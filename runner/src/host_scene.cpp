// host_scene.cpp -- host-GPU static scenery under the DS 3D layer (RODS T39).
//
// A mod queues a mesh with the game's matrices (nds_scene_draw) while the game
// builds a 3D frame. At that frame's SWAP_BUFFERS (GPU3D VBlank with a flush
// request) the queue is latched and handed to a worker thread that owns its
// own GL context (EGL pbuffer + GL ES 3.0 on Android, a hidden WGL window on
// Windows). The worker draws the meshes into an RGBA8 colour target and a
// second RGBA8 target holding the DS 24-bit depth value of each pixel, reads
// both back and converts them to the software renderer's buffer formats. The
// software renderer (native frame and the hi-res tiles, T29) calls
// nds_scene_fill_hook at the end of ClearBuffers: the scenery replaces the
// clear plane wherever it is nearer, so DS polygons drawn afterwards depth
// test against it exactly as against polygons.
//
// Not DS hardware. The compute renderer is not covered.

#include "nds_mod.h"

#include <algorithm>
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstdarg>
#include <cmath>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

#if defined(__ANDROID__)
#include <EGL/egl.h>
#include <GLES3/gl3.h>
#include <android/log.h>
#define SCENE_GLSL_HEADER "#version 300 es\nprecision highp float;\nprecision highp int;\n"
#elif defined(_WIN32)
#include <windows.h>
#include <GL/gl.h>
#include <GL/glext.h>
#define SCENE_GLSL_HEADER "#version 330 core\n"
#define SCENE_HAVE_GL 1
#else
#define SCENE_NO_GL 1
#endif
#if defined(__ANDROID__)
#define SCENE_HAVE_GL 1
#endif

bool (*nds_scene_fill_hook)(uint32_t* color, uint32_t* depth, uint32_t* attr,
                            int width, int stride, int scale, int tileX, int tileY) = nullptr;

namespace {

using Clock = std::chrono::steady_clock;
uint64_t ns_since(Clock::time_point t) {
    return static_cast<uint64_t>(
        std::chrono::duration_cast<std::chrono::nanoseconds>(Clock::now() - t).count());
}

void scene_log(const char* fmt, ...) {
    char buf[512];
    va_list ap;
    va_start(ap, fmt);
    std::vsnprintf(buf, sizeof(buf), fmt, ap);
    va_end(ap);
    std::fprintf(stderr, "[scene] %s\n", buf);
#if defined(__ANDROID__)
    __android_log_print(ANDROID_LOG_INFO, "rods", "[scene] %s", buf);
#endif
}

// ---- mesh (CPU side) ---------------------------------------------------------
struct SceneTex { uint32_t w = 0, h = 0, flags = 0; std::vector<uint8_t> rgba; };
struct SceneBatch { uint32_t tex, first, count, polyattr; };
#pragma pack(push, 1)
struct SceneVtx { float x, y, z, s, t; uint8_t r, g, b, a; };
#pragma pack(pop)
struct SceneMesh {
    std::string path;
    std::vector<SceneTex> texs;
    std::vector<SceneBatch> batches;
    std::vector<SceneVtx> verts;
    std::vector<uint32_t> idx;
    // GL objects (worker thread only)
    bool uploaded = false;
    unsigned vao = 0, vbo = 0, ibo = 0;
    std::vector<unsigned> gl_tex;
};

struct SceneDraw { int id; float mvp[16]; };   // row-vector clip = v * mvp

struct SceneSlot {
    std::vector<SceneDraw> draws;
    int scale = 1;
    bool wbuffer = false;
    uint64_t seq = 0;          // job number
    uint64_t done_seq = 0;     // == seq when the image is ready
    bool ok = false;           // image valid (GL worked)
    std::vector<uint32_t> color;  // DS soft colour (6-bit rgb, 5-bit a), 0 alpha = empty
    std::vector<uint32_t> depth;  // 24-bit DS depth, 0xFFFFFFFF = empty
};

std::mutex g_mesh_m;
std::vector<SceneMesh*> g_meshes;   // never freed (a handful per session)

std::vector<SceneDraw> g_pending;   // emulation thread
SceneSlot g_slots[2];
std::mutex g_m;
std::condition_variable g_cv_job, g_cv_done;
uint64_t g_job_seq = 0;              // last submitted
int g_job_slot = -1;                 // slot of the last submitted job
int g_frame_slot = -1;               // slot the renderer uses (-1 = no scenery)
uint64_t g_frame_seq = 0;
bool g_quit = false;
std::thread g_worker;
std::atomic<bool> g_gl_ok{false};
std::atomic<bool> g_gl_failed{false};
NdsSceneStats g_stats{};
std::atomic<uint64_t> g_wait_ns{0}, g_fill_ns{0};

double fx(int32_t v) { return static_cast<double>(v) / 4096.0; }

// row-vector 4x4 helpers (m[r*4+c])
void mat_mul(const double* a, const double* b, double* o) {
    double t[16];
    for (int r = 0; r < 4; ++r)
        for (int c = 0; c < 4; ++c) {
            double s = 0;
            for (int k = 0; k < 4; ++k) s += a[r * 4 + k] * b[k * 4 + c];
            t[r * 4 + c] = s;
        }
    std::memcpy(o, t, sizeof(t));
}
void mat43(const int32_t* m, double* o) {
    for (int r = 0; r < 4; ++r) {
        for (int c = 0; c < 3; ++c) o[r * 4 + c] = fx(m[r * 3 + c]);
        o[r * 4 + 3] = r == 3 ? 1.0 : 0.0;
    }
}

bool read_mesh(const char* path, SceneMesh& m) {
    FILE* f = std::fopen(path, "rb");
    if (!f) return false;
    std::fseek(f, 0, SEEK_END);
    long n = std::ftell(f);
    std::fseek(f, 0, SEEK_SET);
    std::vector<uint8_t> d(static_cast<size_t>(n > 0 ? n : 0));
    size_t got = d.empty() ? 0 : std::fread(d.data(), 1, d.size(), f);
    std::fclose(f);
    if (got != d.size() || d.size() < 20 || std::memcmp(d.data(), "RSC1", 4) != 0) return false;
    size_t p = 4;
    auto u32 = [&](uint32_t& v) {
        if (p + 4 > d.size()) return false;
        std::memcpy(&v, &d[p], 4); p += 4; return true;
    };
    uint32_t ntex, nbat, nv, ni;
    if (!u32(ntex) || !u32(nbat) || !u32(nv) || !u32(ni)) return false;
    m.texs.resize(ntex);
    for (auto& t : m.texs) {
        if (p + 8 > d.size()) return false;
        uint16_t w, h; std::memcpy(&w, &d[p], 2); std::memcpy(&h, &d[p + 2], 2); p += 4;
        if (!u32(t.flags)) return false;
        t.w = w; t.h = h;
        size_t bytes = static_cast<size_t>(w) * h * 4;
        if (p + bytes > d.size()) return false;
        t.rgba.assign(d.begin() + static_cast<long>(p), d.begin() + static_cast<long>(p + bytes));
        p += bytes;
    }
    m.batches.resize(nbat);
    for (auto& b : m.batches)
        if (!u32(b.tex) || !u32(b.first) || !u32(b.count) || !u32(b.polyattr)) return false;
    if (p + static_cast<size_t>(nv) * sizeof(SceneVtx) + static_cast<size_t>(ni) * 4 > d.size()) return false;
    m.verts.resize(nv);
    std::memcpy(m.verts.data(), &d[p], static_cast<size_t>(nv) * sizeof(SceneVtx));
    p += static_cast<size_t>(nv) * sizeof(SceneVtx);
    m.idx.resize(ni);
    std::memcpy(m.idx.data(), &d[p], static_cast<size_t>(ni) * 4);
    return true;
}

#if defined(SCENE_HAVE_GL)
// ---- GL entry points ------------------------------------------------------------
#if defined(_WIN32)
#define SGL_APIENTRY APIENTRY
#else
#define SGL_APIENTRY GL_APIENTRY
#endif
#define SCENE_GL_FUNCS(X) \
    X(void, GenBuffers, (GLsizei, GLuint*)) \
    X(void, BindBuffer, (GLenum, GLuint)) \
    X(void, BufferData, (GLenum, GLsizeiptr, const void*, GLenum)) \
    X(void, GenVertexArrays, (GLsizei, GLuint*)) \
    X(void, BindVertexArray, (GLuint)) \
    X(void, EnableVertexAttribArray, (GLuint)) \
    X(void, VertexAttribPointer, (GLuint, GLint, GLenum, GLboolean, GLsizei, const void*)) \
    X(GLuint, CreateShader, (GLenum)) \
    X(void, ShaderSource, (GLuint, GLsizei, const GLchar* const*, const GLint*)) \
    X(void, CompileShader, (GLuint)) \
    X(void, GetShaderiv, (GLuint, GLenum, GLint*)) \
    X(void, GetShaderInfoLog, (GLuint, GLsizei, GLsizei*, GLchar*)) \
    X(GLuint, CreateProgram, (void)) \
    X(void, AttachShader, (GLuint, GLuint)) \
    X(void, BindAttribLocation, (GLuint, GLuint, const GLchar*)) \
    X(void, LinkProgram, (GLuint)) \
    X(void, GetProgramiv, (GLuint, GLenum, GLint*)) \
    X(void, GetProgramInfoLog, (GLuint, GLsizei, GLsizei*, GLchar*)) \
    X(void, UseProgram, (GLuint)) \
    X(GLint, GetUniformLocation, (GLuint, const GLchar*)) \
    X(void, Uniform1i, (GLint, GLint)) \
    X(void, Uniform2f, (GLint, GLfloat, GLfloat)) \
    X(void, Uniform1f, (GLint, GLfloat)) \
    X(void, BlendFuncSeparate, (GLenum, GLenum, GLenum, GLenum)) \
    X(void, UniformMatrix4fv, (GLint, GLsizei, GLboolean, const GLfloat*)) \
    X(void, ActiveTexture, (GLenum)) \
    X(void, GenFramebuffers, (GLsizei, GLuint*)) \
    X(void, BindFramebuffer, (GLenum, GLuint)) \
    X(void, FramebufferTexture2D, (GLenum, GLenum, GLenum, GLuint, GLint)) \
    X(GLenum, CheckFramebufferStatus, (GLenum)) \
    X(void, GenRenderbuffers, (GLsizei, GLuint*)) \
    X(void, BindRenderbuffer, (GLenum, GLuint)) \
    X(void, RenderbufferStorage, (GLenum, GLenum, GLsizei, GLsizei)) \
    X(void, FramebufferRenderbuffer, (GLenum, GLenum, GLenum, GLuint)) \
    X(void, DrawBuffers, (GLsizei, const GLenum*)) \
    X(void, ClearBufferfv, (GLenum, GLint, const GLfloat*)) \
    X(void, ClearBufferfi, (GLenum, GLint, GLfloat, GLint))
#define SCENE_GL11_FUNCS(X) \
    X(void, GenTextures, (GLsizei, GLuint*)) \
    X(void, BindTexture, (GLenum, GLuint)) \
    X(void, TexImage2D, (GLenum, GLint, GLint, GLsizei, GLsizei, GLint, GLenum, GLenum, const void*)) \
    X(void, TexParameteri, (GLenum, GLenum, GLint)) \
    X(void, Enable, (GLenum)) \
    X(void, Disable, (GLenum)) \
    X(void, DepthFunc, (GLenum)) \
    X(void, DepthMask, (GLboolean)) \
    X(void, Viewport, (GLint, GLint, GLsizei, GLsizei)) \
    X(void, DrawElements, (GLenum, GLsizei, GLenum, const void*)) \
    X(void, ReadBuffer, (GLenum)) \
    X(void, ReadPixels, (GLint, GLint, GLsizei, GLsizei, GLenum, GLenum, void*)) \
    X(void, PixelStorei, (GLenum, GLint)) \
    X(const GLubyte*, GetString, (GLenum)) \
    X(GLenum, GetError, (void)) \
    X(void, Finish, (void))

struct Gl {
#define SGL_DECL(ret, name, args) ret (SGL_APIENTRY* name) args = nullptr;
    SCENE_GL_FUNCS(SGL_DECL)
    SCENE_GL11_FUNCS(SGL_DECL)
#undef SGL_DECL
} gl;

#if defined(_WIN32)
HWND g_hwnd = nullptr;
HDC g_hdc = nullptr;
HGLRC g_hglrc = nullptr;
HMODULE g_gl32 = nullptr;
void* gl_proc(const char* name) {
    void* p = reinterpret_cast<void*>(wglGetProcAddress(name));
    if (!p || p == reinterpret_cast<void*>(1) || p == reinterpret_cast<void*>(2) ||
        p == reinterpret_cast<void*>(3) || p == reinterpret_cast<void*>(-1))
        p = reinterpret_cast<void*>(GetProcAddress(g_gl32, name));
    return p;
}
bool gl_context_create() {
    g_gl32 = LoadLibraryA("opengl32.dll");
    WNDCLASSA wc{};
    wc.lpfnWndProc = DefWindowProcA;
    wc.hInstance = GetModuleHandleA(nullptr);
    wc.lpszClassName = "rods_scene_gl";
    RegisterClassA(&wc);
    g_hwnd = CreateWindowA(wc.lpszClassName, "rods scene", WS_OVERLAPPEDWINDOW, 0, 0, 16, 16,
                           nullptr, nullptr, wc.hInstance, nullptr);
    if (!g_hwnd) return false;
    g_hdc = GetDC(g_hwnd);
    PIXELFORMATDESCRIPTOR pfd{};
    pfd.nSize = sizeof(pfd);
    pfd.nVersion = 1;
    pfd.dwFlags = PFD_DRAW_TO_WINDOW | PFD_SUPPORT_OPENGL;
    pfd.iPixelType = PFD_TYPE_RGBA;
    pfd.cColorBits = 32;
    pfd.cDepthBits = 24;
    int pf = ChoosePixelFormat(g_hdc, &pfd);
    if (!pf || !SetPixelFormat(g_hdc, pf, &pfd)) return false;
    g_hglrc = wglCreateContext(g_hdc);
    if (!g_hglrc || !wglMakeCurrent(g_hdc, g_hglrc)) return false;
    return true;
}
#else
EGLDisplay g_dpy = EGL_NO_DISPLAY;
EGLContext g_ctx = EGL_NO_CONTEXT;
EGLSurface g_surf = EGL_NO_SURFACE;
void* gl_proc(const char* name) { return reinterpret_cast<void*>(eglGetProcAddress(name)); }
bool gl_context_create() {
    g_dpy = eglGetDisplay(EGL_DEFAULT_DISPLAY);
    if (g_dpy == EGL_NO_DISPLAY) return false;
    EGLint major = 0, minor = 0;
    if (!eglInitialize(g_dpy, &major, &minor)) return false;
    const EGLint cfg_attr[] = {EGL_RENDERABLE_TYPE, 0x40 /* EGL_OPENGL_ES3_BIT */,
                               EGL_SURFACE_TYPE, EGL_PBUFFER_BIT,
                               EGL_RED_SIZE, 8, EGL_GREEN_SIZE, 8, EGL_BLUE_SIZE, 8,
                               EGL_NONE};
    EGLConfig cfg;
    EGLint n = 0;
    if (!eglChooseConfig(g_dpy, cfg_attr, &cfg, 1, &n) || n < 1) return false;
    const EGLint pb_attr[] = {EGL_WIDTH, 16, EGL_HEIGHT, 16, EGL_NONE};
    g_surf = eglCreatePbufferSurface(g_dpy, cfg, pb_attr);
    if (g_surf == EGL_NO_SURFACE) return false;
    eglBindAPI(EGL_OPENGL_ES_API);
    const EGLint ctx_attr[] = {EGL_CONTEXT_CLIENT_VERSION, 3, EGL_NONE};
    g_ctx = eglCreateContext(g_dpy, cfg, EGL_NO_CONTEXT, ctx_attr);
    if (g_ctx == EGL_NO_CONTEXT) return false;
    if (!eglMakeCurrent(g_dpy, g_surf, g_surf, g_ctx)) return false;
    scene_log("EGL %d.%d", major, minor);
    return true;
}
#endif

bool gl_load() {
#if defined(__ANDROID__)
    // Core GL ES 3.0 entry points are linked directly (libGLESv3).
#define SGL_LINK(ret, name, args) gl.name = ::gl##name;
    SCENE_GL_FUNCS(SGL_LINK)
    SCENE_GL11_FUNCS(SGL_LINK)
#undef SGL_LINK
#else
    bool ok = true;
#define SGL_LOAD(ret, name, args) \
    gl.name = reinterpret_cast<ret (SGL_APIENTRY*) args>(gl_proc("gl" #name)); \
    if (!gl.name) { scene_log("missing gl" #name); ok = false; }
    SCENE_GL_FUNCS(SGL_LOAD)
    SCENE_GL11_FUNCS(SGL_LOAD)
#undef SGL_LOAD
    if (!ok) return false;
#endif
    return true;
}

// ---- renderer state (worker) --------------------------------------------------
GLuint g_prog = 0, g_fbo = 0, g_col = 0, g_dep = 0, g_zbuf = 0;
GLint g_u_mvp = -1, g_u_tex = -1, g_u_size = -1, g_u_has = -1, g_u_wbuf = -1, g_u_alpha = -1;
int g_fb_w = 0, g_fb_h = 0;
std::vector<uint8_t> g_rb_col, g_rb_dep;

const char* kVs =
    "in vec3 aPos;\n"
    "in vec2 aST;\n"
    "in vec4 aCol;\n"
    "uniform mat4 uMVP;\n"
    "out vec2 vST;\n"
    "out vec4 vCol;\n"
    "void main() {\n"
    "  gl_Position = uMVP * vec4(aPos, 1.0);\n"
    "  vST = aST;\n"
    "  vCol = aCol;\n"
    "}\n";
// Colour: texture x vertex colour (DS modulate, approximated in 8 bit).
// Depth: the DS 24-bit value the software renderer would compute, packed in
// RGB8 (Z-buffer: linear in screen space like gl_FragCoord.z; W-buffer: 1/w).
const char* kFs =
    "in vec2 vST;\n"
    "in vec4 vCol;\n"
    "uniform sampler2D uTex;\n"
    "uniform vec2 uTexSize;\n"
    "uniform int uHasTex;\n"
    "uniform int uWBuf;\n"
    "uniform float uAlpha;\n"
    "layout(location = 0) out vec4 oColor;\n"
    "layout(location = 1) out vec4 oDepth;\n"
    "void main() {\n"
    "  vec4 t = vec4(1.0);\n"
    "  if (uHasTex != 0) t = texture(uTex, vST / uTexSize);\n"
    "  if (t.a < 0.5) discard;\n"
    // DS modulate on 6-bit channels: 5-bit c -> 2c+1 (0 stays 0),
    // ((t+1)*(v+1)-1)>>6. Written as o*4/255 so the RGBA8 readback >> 2
    // gives back the 6-bit value exactly.
    "  vec3 t5 = floor(t.rgb * 255.0 / 8.0 + 0.001);\n"
    "  vec3 v5 = floor(vCol.rgb * 255.0 / 8.0 + 0.001);\n"
    "  vec3 t6 = t5 * 2.0 + step(0.5, t5);\n"
    "  vec3 v6 = v5 * 2.0 + step(0.5, v5);\n"
    "  vec3 o6 = floor(((t6 + 1.0) * (v6 + 1.0) - 1.0) / 64.0);\n"
    "  oColor = vec4(o6 * 4.0 / 255.0, uAlpha > 0.0 ? uAlpha : 1.0);\n"
    "  float d;\n"
    "  if (uWBuf != 0) d = 4096.0 / gl_FragCoord.w;\n"
    "  else d = ((gl_FragCoord.z * 2.0 - 1.0) * 16384.0 + 16383.0) * 512.0;\n"
    "  uint u = uint(clamp(d, 0.0, 16777214.0));\n"
    "  oDepth = vec4(float((u >> 16) & 255u), float((u >> 8) & 255u), float(u & 255u), 255.0) / 255.0;\n"
    "}\n";

GLuint compile(GLenum type, const char* body) {
    GLuint s = gl.CreateShader(type);
    const char* src[2] = {SCENE_GLSL_HEADER, body};
    gl.ShaderSource(s, 2, src, nullptr);
    gl.CompileShader(s);
    GLint ok = 0;
    gl.GetShaderiv(s, GL_COMPILE_STATUS, &ok);
    if (!ok) {
        char log[1024] = {};
        gl.GetShaderInfoLog(s, sizeof(log), nullptr, log);
        scene_log("shader error: %s", log);
        return 0;
    }
    return s;
}

bool gl_setup() {
    if (!gl_context_create()) { scene_log("GL context failed"); return false; }
    if (!gl_load()) return false;
    scene_log("GL: %s / %s / %s", gl.GetString(GL_VERSION), gl.GetString(GL_RENDERER),
              gl.GetString(GL_VENDOR));
    GLuint vs = compile(GL_VERTEX_SHADER, kVs), fs = compile(GL_FRAGMENT_SHADER, kFs);
    if (!vs || !fs) return false;
    g_prog = gl.CreateProgram();
    gl.AttachShader(g_prog, vs);
    gl.AttachShader(g_prog, fs);
    gl.BindAttribLocation(g_prog, 0, "aPos");
    gl.BindAttribLocation(g_prog, 1, "aST");
    gl.BindAttribLocation(g_prog, 2, "aCol");
    gl.LinkProgram(g_prog);
    GLint ok = 0;
    gl.GetProgramiv(g_prog, GL_LINK_STATUS, &ok);
    if (!ok) {
        char log[1024] = {};
        gl.GetProgramInfoLog(g_prog, sizeof(log), nullptr, log);
        scene_log("link error: %s", log);
        return false;
    }
    g_u_mvp = gl.GetUniformLocation(g_prog, "uMVP");
    g_u_tex = gl.GetUniformLocation(g_prog, "uTex");
    g_u_size = gl.GetUniformLocation(g_prog, "uTexSize");
    g_u_has = gl.GetUniformLocation(g_prog, "uHasTex");
    g_u_alpha = gl.GetUniformLocation(g_prog, "uAlpha");
    g_u_wbuf = gl.GetUniformLocation(g_prog, "uWBuf");
    return true;
}

GLuint make_target_tex(int w, int h) {
    GLuint t = 0;
    gl.GenTextures(1, &t);
    gl.BindTexture(GL_TEXTURE_2D, t);
    gl.TexImage2D(GL_TEXTURE_2D, 0, GL_RGBA8, w, h, 0, GL_RGBA, GL_UNSIGNED_BYTE, nullptr);
    gl.TexParameteri(GL_TEXTURE_2D, GL_TEXTURE_MIN_FILTER, GL_NEAREST);
    gl.TexParameteri(GL_TEXTURE_2D, GL_TEXTURE_MAG_FILTER, GL_NEAREST);
    return t;
}

bool ensure_fbo(int w, int h) {
    if (g_fbo && g_fb_w == w && g_fb_h == h) return true;
    if (!g_fbo) gl.GenFramebuffers(1, &g_fbo);
    gl.BindFramebuffer(GL_FRAMEBUFFER, g_fbo);
    g_col = make_target_tex(w, h);   // old ones leak on a resize (rare, PoC)
    g_dep = make_target_tex(w, h);
    gl.GenRenderbuffers(1, &g_zbuf);
    gl.BindRenderbuffer(GL_RENDERBUFFER, g_zbuf);
    gl.RenderbufferStorage(GL_RENDERBUFFER, GL_DEPTH_COMPONENT24, w, h);
    gl.FramebufferTexture2D(GL_FRAMEBUFFER, GL_COLOR_ATTACHMENT0, GL_TEXTURE_2D, g_col, 0);
    gl.FramebufferTexture2D(GL_FRAMEBUFFER, GL_COLOR_ATTACHMENT1, GL_TEXTURE_2D, g_dep, 0);
    gl.FramebufferRenderbuffer(GL_FRAMEBUFFER, GL_DEPTH_ATTACHMENT, GL_RENDERBUFFER, g_zbuf);
    const GLenum bufs[2] = {GL_COLOR_ATTACHMENT0, GL_COLOR_ATTACHMENT1};
    gl.DrawBuffers(2, bufs);
    GLenum st = gl.CheckFramebufferStatus(GL_FRAMEBUFFER);
    if (st != GL_FRAMEBUFFER_COMPLETE) { scene_log("fbo incomplete %x", st); return false; }
    g_fb_w = w; g_fb_h = h;
    g_rb_col.resize(static_cast<size_t>(w) * h * 4);
    g_rb_dep.resize(static_cast<size_t>(w) * h * 4);
    scene_log("target %dx%d", w, h);
    return true;
}

void upload(SceneMesh& m) {
    gl.GenVertexArrays(1, &m.vao);
    gl.BindVertexArray(m.vao);
    gl.GenBuffers(1, &m.vbo);
    gl.BindBuffer(GL_ARRAY_BUFFER, m.vbo);
    gl.BufferData(GL_ARRAY_BUFFER, static_cast<GLsizeiptr>(m.verts.size() * sizeof(SceneVtx)),
                  m.verts.data(), GL_STATIC_DRAW);
    gl.GenBuffers(1, &m.ibo);
    gl.BindBuffer(GL_ELEMENT_ARRAY_BUFFER, m.ibo);
    gl.BufferData(GL_ELEMENT_ARRAY_BUFFER, static_cast<GLsizeiptr>(m.idx.size() * 4),
                  m.idx.data(), GL_STATIC_DRAW);
    gl.EnableVertexAttribArray(0);
    gl.VertexAttribPointer(0, 3, GL_FLOAT, GL_FALSE, sizeof(SceneVtx), reinterpret_cast<void*>(0));
    gl.EnableVertexAttribArray(1);
    gl.VertexAttribPointer(1, 2, GL_FLOAT, GL_FALSE, sizeof(SceneVtx), reinterpret_cast<void*>(12));
    gl.EnableVertexAttribArray(2);
    gl.VertexAttribPointer(2, 4, GL_UNSIGNED_BYTE, GL_TRUE, sizeof(SceneVtx), reinterpret_cast<void*>(20));
    gl.BindVertexArray(0);
    for (auto& t : m.texs) {
        GLuint id = 0;
        gl.GenTextures(1, &id);
        gl.BindTexture(GL_TEXTURE_2D, id);
        gl.PixelStorei(GL_UNPACK_ALIGNMENT, 1);
        gl.TexImage2D(GL_TEXTURE_2D, 0, GL_RGBA8, static_cast<GLsizei>(t.w), static_cast<GLsizei>(t.h),
                      0, GL_RGBA, GL_UNSIGNED_BYTE, t.rgba.data());
        gl.TexParameteri(GL_TEXTURE_2D, GL_TEXTURE_MIN_FILTER, GL_NEAREST);
        gl.TexParameteri(GL_TEXTURE_2D, GL_TEXTURE_MAG_FILTER, GL_NEAREST);
        auto wrap = [](bool rep, bool flip) {
            return rep ? (flip ? GL_MIRRORED_REPEAT : GL_REPEAT) : GL_CLAMP_TO_EDGE;
        };
        gl.TexParameteri(GL_TEXTURE_2D, GL_TEXTURE_WRAP_S, wrap(t.flags & 1, t.flags & 4));
        gl.TexParameteri(GL_TEXTURE_2D, GL_TEXTURE_WRAP_T, wrap(t.flags & 2, t.flags & 8));
        m.gl_tex.push_back(id);
    }
    m.uploaded = true;
    scene_log("uploaded %s: %zu tris, %zu textures", m.path.c_str(), m.idx.size() / 3, m.texs.size());
}

void render_slot(SceneSlot& s) {
    const int W = 256 * s.scale, H = 192 * s.scale;
    if (!ensure_fbo(W, H)) { s.ok = false; return; }
    gl.BindFramebuffer(GL_FRAMEBUFFER, g_fbo);
    gl.Viewport(0, 0, W, H);
    const GLfloat zero[4] = {0, 0, 0, 0};
    const GLfloat far_dep[4] = {1, 1, 1, 0};
    gl.ClearBufferfv(GL_COLOR, 0, zero);
    gl.ClearBufferfv(GL_COLOR, 1, far_dep);
    const GLfloat one = 1.0f;
    gl.ClearBufferfv(GL_DEPTH, 0, &one);
    gl.Enable(GL_DEPTH_TEST);
    gl.DepthFunc(GL_LESS);
    gl.DepthMask(GL_TRUE);
    gl.Disable(GL_CULL_FACE);
    gl.Disable(GL_BLEND);
    gl.UseProgram(g_prog);
    gl.Uniform1i(g_u_tex, 0);
    gl.Uniform1i(g_u_wbuf, s.wbuffer ? 1 : 0);
    gl.ActiveTexture(GL_TEXTURE0);
    // Pass 0: opaque batches (colour + DS depth, depth write). Pass 1: batches
    // flagged translucent (polyattr bit 31, alpha in bits 16-20, e.g. water):
    // blended into the colour only, no depth write, the DS depth target keeps
    // what is behind (characters depth-test against the floor under the water).
    for (int pass = 0; pass < 2; ++pass) {
        if (pass == 1) {
            const GLenum only_col[2] = {GL_COLOR_ATTACHMENT0, GL_NONE};
            gl.DrawBuffers(2, only_col);
            gl.Enable(GL_BLEND);
            gl.BlendFuncSeparate(GL_SRC_ALPHA, GL_ONE_MINUS_SRC_ALPHA, GL_ONE, GL_ONE);
            gl.DepthMask(GL_FALSE);
        }
        for (const SceneDraw& d : s.draws) {
            SceneMesh* m = nullptr;
            {
                std::lock_guard<std::mutex> lk(g_mesh_m);
                if (d.id >= 0 && d.id < static_cast<int>(g_meshes.size())) m = g_meshes[static_cast<size_t>(d.id)];
            }
            if (!m) continue;
            if (!m->uploaded) upload(*m);
            // mvp is row-vector (v * M) stored row-major; GL reads column-major,
            // so uMVP * v in the shader is exactly v * M.
            gl.UniformMatrix4fv(g_u_mvp, 1, GL_FALSE, d.mvp);
            gl.BindVertexArray(m->vao);
            for (const SceneBatch& b : m->batches) {
                const bool blend = (b.polyattr & 0x80000000u) != 0;
                if (blend != (pass == 1)) continue;
                gl.Uniform1f(g_u_alpha, blend ? static_cast<float>((b.polyattr >> 16) & 31u) / 31.0f : 0.0f);
                if (b.tex < m->gl_tex.size()) {
                    gl.BindTexture(GL_TEXTURE_2D, m->gl_tex[b.tex]);
                    gl.Uniform2f(g_u_size, static_cast<float>(m->texs[b.tex].w), static_cast<float>(m->texs[b.tex].h));
                    gl.Uniform1i(g_u_has, 1);
                } else {
                    gl.Uniform1i(g_u_has, 0);
                }
                gl.DrawElements(GL_TRIANGLES, static_cast<GLsizei>(b.count), GL_UNSIGNED_INT,
                                reinterpret_cast<void*>(static_cast<uintptr_t>(b.first) * 4));
            }
        }
    }
    const GLenum both[2] = {GL_COLOR_ATTACHMENT0, GL_COLOR_ATTACHMENT1};
    gl.DrawBuffers(2, both);
    gl.Disable(GL_BLEND);
    gl.DepthMask(GL_TRUE);
    gl.BindVertexArray(0);
    gl.PixelStorei(GL_PACK_ALIGNMENT, 1);
    gl.ReadBuffer(GL_COLOR_ATTACHMENT0);
    gl.ReadPixels(0, 0, W, H, GL_RGBA, GL_UNSIGNED_BYTE, g_rb_col.data());
    gl.ReadBuffer(GL_COLOR_ATTACHMENT1);
    gl.ReadPixels(0, 0, W, H, GL_RGBA, GL_UNSIGNED_BYTE, g_rb_dep.data());
    // GL rows run bottom-up; DS rows top-down (clip +y = row 0).
    const size_t n = static_cast<size_t>(W) * H;
    s.color.resize(n);
    s.depth.resize(n);
    for (int y = 0; y < H; ++y) {
        const uint8_t* c = &g_rb_col[static_cast<size_t>(H - 1 - y) * W * 4];
        const uint8_t* z = &g_rb_dep[static_cast<size_t>(H - 1 - y) * W * 4];
        uint32_t* oc = &s.color[static_cast<size_t>(y) * W];
        uint32_t* oz = &s.depth[static_cast<size_t>(y) * W];
        for (int x = 0; x < W; ++x, c += 4, z += 4) {
            if (!c[3]) { oc[x] = 0; oz[x] = 0xFFFFFFFFu; continue; }
            oc[x] = static_cast<uint32_t>(c[0] >> 2) | (static_cast<uint32_t>(c[1] >> 2) << 8) |
                    (static_cast<uint32_t>(c[2] >> 2) << 16) | (0x1Fu << 24);
            oz[x] = (static_cast<uint32_t>(z[0]) << 16) | (static_cast<uint32_t>(z[1]) << 8) | z[2];
        }
    }
    s.ok = true;
}

void worker_main() {
    bool ready = gl_setup();
    g_gl_ok = ready;
    g_gl_failed = !ready;
    if (!ready) scene_log("disabled (GL setup failed)");
    std::unique_lock<std::mutex> lk(g_m);
    uint64_t seen = 0;
    for (;;) {
        g_cv_job.wait(lk, [&] { return g_quit || g_job_seq != seen; });
        if (g_quit) return;
        seen = g_job_seq;
        SceneSlot& s = g_slots[g_job_slot];
        lk.unlock();
        const auto t0 = Clock::now();
        if (ready) render_slot(s); else s.ok = false;
        const uint64_t gpu_ns = ns_since(t0);
        lk.lock();
        s.done_seq = s.seq;
        g_stats.gpu_ns = static_cast<uint32_t>(std::min<uint64_t>(gpu_ns, 0xFFFFFFFFu));
        g_cv_done.notify_all();
    }
}
#else
void worker_main() { g_gl_failed = true; }
#endif  // SCENE_HAVE_GL

bool scene_fill(uint32_t* color, uint32_t* depth, uint32_t* attr, int width, int stride,
                int scale, int tileX, int tileY) {
    int slot;
    uint64_t seq;
    {
        std::unique_lock<std::mutex> lk(g_m);
        slot = g_frame_slot;
        seq = g_frame_seq;
        if (slot < 0) return false;
        if (g_slots[slot].done_seq != seq) {
            const auto t0 = Clock::now();
            g_cv_done.wait(lk, [&] { return g_quit || g_slots[slot].done_seq == seq; });
            g_wait_ns += ns_since(t0);
        }
    }
    const SceneSlot& s = g_slots[slot];
    if (!s.ok) return false;
    const auto t0 = Clock::now();
    const int Ns = s.scale, W = 256 * Ns;
    for (int y = 0; y < 192; ++y) {
        const int sy = ((tileY + y) * Ns) / scale;
        if (sy < 0 || sy >= 192 * Ns) continue;
        const uint32_t* sc = &s.color[static_cast<size_t>(sy) * W];
        const uint32_t* sz = &s.depth[static_cast<size_t>(sy) * W];
        uint32_t* c = color + y * stride;
        uint32_t* z = depth + y * stride;
        uint32_t* a = attr + y * stride;
        for (int x = 0; x < width; ++x) {
            const int sx = ((tileX + x) * Ns) / scale;
            if (sx < 0 || sx >= W) continue;
            const uint32_t d = sz[sx];
            if (d < z[x]) {
                c[x] = sc[sx];
                z[x] = d;
                a[x] = 0;   // opaque, polygon ID 0, no fog, no edges
            }
        }
    }
    g_fill_ns += ns_since(t0);
    return true;
}

void ensure_worker() {
    if (g_worker.joinable() || g_gl_failed) return;
    nds_scene_fill_hook = scene_fill;
    g_worker = std::thread(worker_main);
}

struct WorkerJoin {
    ~WorkerJoin() {
        {
            std::lock_guard<std::mutex> lk(g_m);
            g_quit = true;
        }
        g_cv_job.notify_all();
        g_cv_done.notify_all();
        if (g_worker.joinable()) g_worker.join();
    }
} g_worker_join;

}  // namespace

extern "C" int nds_scene_load(const char* path) {
    if (!path) return -1;
    {
        std::lock_guard<std::mutex> lk(g_mesh_m);
        for (size_t i = 0; i < g_meshes.size(); ++i)
            if (g_meshes[i]->path == path) return static_cast<int>(i);
    }
    auto* m = new SceneMesh();
    m->path = path;
    if (!read_mesh(path, *m)) {
        scene_log("cannot read %s", path);
        delete m;
        return -1;
    }
    std::lock_guard<std::mutex> lk(g_mesh_m);
    g_meshes.push_back(m);
    scene_log("loaded %s: %zu tris, %zu batches, %zu textures", path, m->idx.size() / 3,
              m->batches.size(), m->texs.size());
    return static_cast<int>(g_meshes.size() - 1);
}

extern "C" void nds_scene_draw(int id, const int32_t proj[16], const int32_t view[12],
                               const int32_t model[12]) {
    if (id < 0) return;
    ensure_worker();
    double P[16], V[16], M[16], MV[16], MVP[16];
    for (int i = 0; i < 16; ++i) P[i] = fx(proj[i]);
    mat43(view, V);
    mat43(model, M);
    mat_mul(M, V, MV);
    mat_mul(MV, P, MVP);
    SceneDraw d;
    d.id = id;
    for (int i = 0; i < 16; ++i) d.mvp[i] = static_cast<float>(MVP[i]);
    g_pending.push_back(d);
}

extern "C" void nds_scene_stats(NdsSceneStats* out) {
    if (!out) return;
    std::lock_guard<std::mutex> lk(g_m);
    *out = g_stats;
    out->ok = g_gl_ok ? 1u : 0u;
}

// Called by gpu3d.cpp right before GPU3D::VBlank when a SWAP_BUFFERS is
// pending (the frame's polygon list is being latched for rendering).
// scale: resolution the software renderer will draw this frame at.
void nds_scene_on_swap(int scale, bool wbuffer) {
    std::lock_guard<std::mutex> lk(g_m);
    if (g_pending.empty()) {
        g_frame_slot = -1;
        return;
    }
    const int slot = (g_job_slot + 1) & 1;
    SceneSlot& s = g_slots[slot];
    s.draws.swap(g_pending);
    g_pending.clear();
    s.scale = scale < 1 ? 1 : scale;
    s.wbuffer = wbuffer;
    s.seq = ++g_job_seq;
    g_job_slot = slot;
    g_frame_slot = slot;
    g_frame_seq = s.seq;
    uint32_t tris = 0;
    {
        std::lock_guard<std::mutex> mk(g_mesh_m);
        for (const SceneDraw& d : s.draws)
            if (d.id >= 0 && d.id < static_cast<int>(g_meshes.size()))
                tris += static_cast<uint32_t>(g_meshes[static_cast<size_t>(d.id)]->idx.size() / 3);
    }
    ++g_stats.frames;
    g_stats.draws = static_cast<uint32_t>(s.draws.size());
    g_stats.triangles = tris;
    g_stats.scale = static_cast<uint32_t>(s.scale);
    g_stats.wbuffer = wbuffer ? 1u : 0u;
    g_stats.wait_ns = static_cast<uint32_t>(std::min<uint64_t>(g_wait_ns.exchange(0), 0xFFFFFFFFu));
    g_stats.fill_ns = static_cast<uint32_t>(std::min<uint64_t>(g_fill_ns.exchange(0), 0xFFFFFFFFu));
    g_cv_job.notify_all();
}
