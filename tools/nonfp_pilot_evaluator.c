/* Исходные контракты разрешены только оценщику; worker этот файл не получает. */
#include <windows.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "cJSON.h"
#define LZ4_STATIC_LINKING_ONLY
#include "lz4.h"

static unsigned comparisons, controls, failures;
typedef uint64_t (__cdecl *Adapter)(uintptr_t, uintptr_t, uintptr_t);
#define RUN(a,b,c) adapter((uintptr_t)(a),(uintptr_t)(b),(uintptr_t)(c))
#define CONTROL(x) do { ++controls; if (!(x)) ++failures; } while (0)
#define CHECK(x) do { ++comparisons; if (!(x)) ++failures; } while (0)

int main(int argc, char **argv) {
    HMODULE original, pseudo;
    const char *name;
    if (argc != 4) return 2;
    original = LoadLibraryA(argv[1]); pseudo = LoadLibraryA(argv[2]); name = argv[3];
    if (!original || !pseudo) return 3;
    Adapter adapter = (Adapter)GetProcAddress(pseudo, "compare_entry");
    if (!adapter) return 4;
    if (!strcmp(name, "cJSON_GetStringValue")) {
        typedef char *(CJSON_STDCALL *FnA)(const cJSON *);
        FnA a = (FnA)GetProcAddress(original, name);
        cJSON item; char value[] = "pilot";
        memset(&item, 0, sizeof(item)); item.valuestring = value;
        if (!a) return 4;
        CHECK((uintptr_t)a(NULL) == RUN(0,0,0));
        for (int type = 0; type < 1024; ++type) {
            item.type = type; CHECK((uintptr_t)a(&item) == RUN(&item,0,0));
            item.valuestring = NULL; CHECK((uintptr_t)a(&item) == RUN(&item,0,0)); item.valuestring = value;
        }
    } else if (!strcmp(name, "cJSON_GetArraySize")) {
        typedef int (CJSON_STDCALL *FnA)(const cJSON *);
        FnA a = (FnA)GetProcAddress(original, name);
        cJSON array, nodes[64]; memset(&array, 0, sizeof(array)); memset(nodes, 0, sizeof(nodes));
        if (!a) return 4;
        CHECK((uintptr_t)a(NULL) == RUN(0,0,0));
        for (int n = 0; n <= 64; ++n) {
            array.child = n ? nodes : NULL;
            for (int j = 0; j < n; ++j) nodes[j].next = j + 1 < n ? &nodes[j+1] : NULL;
            CHECK((uint64_t)a(&array) == RUN(&array,0,0)); CONTROL(a(&array) == n);
        }
    } else if (!strcmp(name, "LZ4_sizeofState")) {
        typedef int (__cdecl *Fn)(void);
        Fn a = (Fn)GetProcAddress(original, name);
        if (!a) return 4;
        CHECK((uint64_t)a() == RUN(0,0,0)); CONTROL(a() == sizeof(LZ4_stream_t));
    } else if (!strcmp(name, "LZ4_compressBound")) {
        typedef int (__cdecl *Fn)(int);
        Fn a = (Fn)GetProcAddress(original, name);
        int boundaries[] = {-2147483647-1,-1,0,1,254,255,256,LZ4_MAX_INPUT_SIZE,
                            LZ4_MAX_INPUT_SIZE+1,2147483647};
        if (!a) return 4;
        for (unsigned j = 0; j < sizeof(boundaries)/sizeof(boundaries[0]); ++j)
            CHECK((uint64_t)a(boundaries[j]) == RUN(boundaries[j],0,0));
        for (int j = 0; j < 10000; ++j) CHECK((uint64_t)a(j) == RUN(j,0,0));
    } else if (!strcmp(name, "LZ4_attach_dictionary")) {
        typedef void (__cdecl *FnA)(LZ4_stream_t *,const LZ4_stream_t *);
        FnA a = (FnA)GetProcAddress(original,name);
        LZ4_stream_t left,right,dict; char data[65536];
        int lengths[] = {0,1,7,8,64,65535,65536};
        uintptr_t third[] = {0,1,UINTPTR_MAX,INTPTR_MAX};
        if (!a) return 4;
        for (unsigned j=0;j<sizeof(data);++j) data[j]=(char)(j*31);
        for (unsigned mode=0;mode<2;++mode) for (unsigned i=0;i<7;++i)
        for (unsigned k=0;k<4;++k) {
            memset(&left,0,sizeof(left)); memset(&dict,0,sizeof(dict));
            LZ4_initStream(&left,sizeof(left)); LZ4_initStream(&dict,sizeof(dict));
            if (mode) LZ4_loadDictSlow(&dict,data,lengths[i]); else LZ4_loadDict(&dict,data,lengths[i]);
            left.internal_donotuse.currentOffset = k%3 * 65536;
            memcpy(&right,&left,sizeof(left));
            LZ4_stream_t saved;
            memcpy(&saved,&dict,sizeof(dict));
            for (unsigned j=0;j<4;++j) {
                LZ4_stream_t *d = j==1 || j==2 ? &dict : NULL;
                a(&left,d); CONTROL(!memcmp(&dict,&saved,sizeof(dict)));
                RUN(&right,d,third[k]);
                CHECK(!memcmp(&left,&right,sizeof(left)) && !memcmp(&dict,&saved,sizeof(dict)));
            }
        }
    } else return 5;
    printf("{\"comparisons\":%u,\"controls\":%u,\"failures\":%u}\n",comparisons,controls,failures);
    FreeLibrary(pseudo); FreeLibrary(original);
    return failures ? 1 : 0;
}
