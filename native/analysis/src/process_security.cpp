// SPDX-License-Identifier: MIT
#include "value.hpp"
#include "process_security.hpp"
#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>

namespace sbit {
void security_check() {
    SetErrorMode(SEM_FAILCRITICALERRORS|SEM_NOGPFAULTERRORBOX|SEM_NOOPENFILEERRORBOX);
    if (!SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32))
        throw Error("Cannot restrict DLL search","security-error");
    HANDLE token=nullptr;
    if (!OpenProcessToken(GetCurrentProcess(),TOKEN_QUERY,&token)) throw Error("Cannot query token","security-error");
    struct Close {HANDLE h;~Close(){CloseHandle(h);}} guard{token};
    DWORD needed=0;
    TOKEN_ELEVATION elevation{};
    if (!GetTokenInformation(token,TokenElevation,&elevation,sizeof(elevation),&needed)||elevation.TokenIsElevated)
        throw Error("Elevated analysis worker is forbidden","security-error");
    GetTokenInformation(token,TokenUser,nullptr,0,&needed);std::vector<unsigned char> user(needed);
    if (!GetTokenInformation(token,TokenUser,user.data(),needed,&needed)||
        IsWellKnownSid(reinterpret_cast<TOKEN_USER*>(user.data())->User.Sid,WinLocalSystemSid))
        throw Error("SYSTEM analysis worker is forbidden","security-error");
    GetTokenInformation(token,TokenIntegrityLevel,nullptr,0,&needed);std::vector<unsigned char> level(needed);
    if (!GetTokenInformation(token,TokenIntegrityLevel,level.data(),needed,&needed))
        throw Error("Cannot query integrity level","security-error");
    auto sid=reinterpret_cast<TOKEN_MANDATORY_LABEL*>(level.data())->Label.Sid;
    DWORD rid=*GetSidSubAuthority(sid,*GetSidSubAuthorityCount(sid)-1);
    if (rid>SECURITY_MANDATORY_MEDIUM_RID) throw Error("High-integrity analysis worker is forbidden","security-error");
    BOOL assigned=FALSE;
    if (!IsProcessInJob(GetCurrentProcess(),nullptr,&assigned)||!assigned)
        throw Error("Analysis worker requires a supervising Job Object","security-error");
}
}
