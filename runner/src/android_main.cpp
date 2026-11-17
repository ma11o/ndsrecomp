// android_main.cpp — Android entry point (libmain.so, loaded by SDLActivity).
//
// SDLActivity calls SDL_main() on its Java "SDLThread". The default Java
// thread stack is far too small for the dual-CPU boot (see the macOS stack
// note in CMakeLists.txt); the APK build script patches SDLActivity.java to
// create that thread with a 64 MiB stack. The real runner main (main.cpp's
// main(), renamed to nds_runner_main for this target) runs on it directly.
//
// Everything the user touches lives in one data directory (see SDL_main:
// the internal or the external files directory, whichever holds the ROM):
//   *.nds          the ROM (the first one found is used)
//   args.txt       optional: replaces the default runner arguments, one per line
//   err.log        stderr/stdout of the run (Android drops stderr otherwise)
//   save / firmware state / layout.txt are written there too.
// From the APK assets (written by the build script):
//   game.toml      copied to the files directory on every start
//   env.txt        KEY=VALUE lines exported before the runner starts
#include <SDL3/SDL.h>
#include <SDL3/SDL_main.h>

#include <android/log.h>
#include <dirent.h>
#include <unistd.h>

#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <vector>

int nds_runner_main(int argc, char** argv);

namespace {

void logi(const char* fmt, const std::string& value) {
    __android_log_print(ANDROID_LOG_INFO, "ndsrecomp", fmt, value.c_str());
}

std::string load_asset(const char* name) {
    size_t size = 0;
    void* data = SDL_LoadFile(name, &size);  // relative path: APK assets
    if (!data) return {};
    std::string text(static_cast<const char*>(data), size);
    SDL_free(data);
    return text;
}

std::vector<std::string> split_lines(const std::string& text) {
    std::vector<std::string> lines;
    size_t start = 0;
    while (start <= text.size()) {
        size_t end = text.find('\n', start);
        if (end == std::string::npos) end = text.size();
        std::string line = text.substr(start, end - start);
        while (!line.empty() && (line.back() == '\r' || line.back() == ' '))
            line.pop_back();
        if (!line.empty() && line[0] != '#') lines.push_back(line);
        start = end + 1;
    }
    return lines;
}

std::string find_rom(const std::string& dir) {
    std::string found;
    if (DIR* d = opendir(dir.c_str())) {
        while (dirent* e = readdir(d)) {
            const std::string name = e->d_name;
            if (name.size() > 4 &&
                SDL_strcasecmp(name.c_str() + name.size() - 4, ".nds") == 0 &&
                (found.empty() || name < found))
                found = name;
        }
        closedir(d);
    }
    return found;
}

struct RunArgs {
    std::vector<std::string> args;
};

int run_runner(RunArgs& run) {
    std::vector<char*> argv;
    for (std::string& a : run.args) argv.push_back(a.data());
    argv.push_back(nullptr);
    return nds_runner_main(static_cast<int>(run.args.size()), argv.data());
}

}  // namespace

extern "C" int SDL_main(int /*argc*/, char* /*argv*/[]) {
    // The Back button / gesture would otherwise finish the Activity and lose
    // the running game; deliver it as a key the runner ignores instead.
    SDL_SetHint(SDL_HINT_ANDROID_TRAP_BACK_BUTTON, "1");
    // The runner window is resizable, which SDL takes as "any orientation";
    // every layout is wider than tall, so keep the device in landscape.
    SDL_SetHint(SDL_HINT_ORIENTATIONS, "LandscapeLeft LandscapeRight");
    // Data directory: the internal one (/data/data/<app-id>/files, reachable
    // from a PC with `adb shell run-as`) when it holds a ROM, else the
    // external one (reachable from file managers, and from adb on most
    // devices; some firmware, e.g. the AYN Odin, denies adb all shared
    // storage), else the internal one.
    const char* internal = SDL_GetAndroidInternalStoragePath();
    const char* external = SDL_GetAndroidExternalStoragePath();
    std::string dir;
    if (internal && !find_rom(internal).empty())
        dir = internal;
    else if (external && !find_rom(external).empty())
        dir = external;
    else if (internal)
        dir = internal;
    else if (external)
        dir = external;
    if (dir.empty()) {
        __android_log_print(ANDROID_LOG_ERROR, "ndsrecomp",
                            "no storage: %s", SDL_GetError());
        return 1;
    }
    logi("files dir: %s", dir);

    // Assets first (relative paths open from the APK), then move into the
    // files directory so every relative runner path lands there.
    const std::string toml = load_asset("game.toml");
    const std::string env = load_asset("env.txt");
    if (chdir(dir.c_str()) != 0) {
        logi("chdir failed: %s", dir);
        return 1;
    }
    std::freopen((dir + "/err.log").c_str(), "w", stderr);
    std::freopen((dir + "/out.log").c_str(), "w", stdout);
    setvbuf(stderr, nullptr, _IONBF, 0);
    if (!toml.empty()) {
        if (FILE* f = std::fopen("game.toml", "wb")) {
            std::fwrite(toml.data(), 1, toml.size(), f);
            std::fclose(f);
        }
    }
    for (const std::string& line : split_lines(env)) {
        const size_t eq = line.find('=');
        if (eq == std::string::npos) continue;
        setenv(line.substr(0, eq).c_str(), line.substr(eq + 1).c_str(), 1);
        std::fprintf(stderr, "[android] env %s\n", line.c_str());
    }

    RunArgs run;
    run.args.push_back("nds_runner");
    std::string custom;
    if (FILE* f = std::fopen("args.txt", "rb")) {
        char buf[4096];
        size_t n;
        while ((n = std::fread(buf, 1, sizeof(buf), f)) > 0) custom.append(buf, n);
        std::fclose(f);
    }
    if (!custom.empty()) {
        for (const std::string& a : split_lines(custom)) run.args.push_back(a);
    } else {
        const std::string rom = find_rom(dir);
        if (rom.empty()) {
            std::fprintf(stderr, "[android] no .nds in %s\n", dir.c_str());
            SDL_ShowSimpleMessageBox(SDL_MESSAGEBOX_ERROR, "ndsrecomp",
                ("No .nds ROM. Put one in\n" +
                 std::string(external ? external : "(no external storage)") +
                 "\nor (adb run-as)\n" + std::string(internal ? internal : ""))
                    .c_str(),
                nullptr);
            return 1;
        }
        for (const char* a : {"--rom"}) run.args.push_back(a);
        run.args.push_back(rom);
        for (const char* a : {"--freebios", "--generated-firmware", "--boot",
                              "direct", "--interactive",
                              "--firmware-state-path", "fw_state.bin",
                              "--save-path", "redstone.sav",
                              "--layout-state-path", "layout.txt",
                              "--fullscreen", "borderless"})
            run.args.push_back(a);
        if (!toml.empty()) {
            run.args.push_back("--config");
            run.args.push_back("game.toml");
        }
    }
    for (const std::string& a : run.args)
        std::fprintf(stderr, "[android] arg %s\n", a.c_str());

    const int rc = run_runner(run);
    std::fprintf(stderr, "[android] runner exited rc=%d\n", rc);
    return rc;
}
