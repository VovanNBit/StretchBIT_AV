// SPDX-License-Identifier: MIT
// Isolated SDK linkage probe; never opens or executes an analyzed program.
#include <windows.h>
#include <cstdio>
#include <rz_core.h>
#include <rz_ghidra.h>

static bool module_path(const char* label, const char* name) {
    HMODULE module = GetModuleHandleA(name);
    if (!module) return false;
    char path[32768];
    if (!GetModuleFileNameA(module, path, sizeof(path))) return false;
    std::printf("%s=%s\n", label, path);
    return true;
}

int main() {
    RzCore* core = rz_core_new();
    if (!core) return 1;
    auto volatile entry = &rz_ghidra_decompile_annotated_code;
    std::printf("entry=%p\n", reinterpret_cast<const void*>(entry));
    bool ok = module_path("core_module", "rz_core-0.9.dll") &&
              module_path("ghidra_module", "core_ghidra.dll");
    std::printf("sdk_core=%s\n", ok ? "ok" : "failed");
    rz_core_free(core);
    return ok ? 0 : 2;
}
