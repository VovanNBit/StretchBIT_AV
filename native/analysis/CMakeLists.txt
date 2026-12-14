cmake_minimum_required(VERSION 3.28)
project(sbit_analysis LANGUAGES C CXX)
if(NOT WIN32)
  message(FATAL_ERROR "The first isolated worker supports Windows only")
endif()
set(CMAKE_CXX_STANDARD 23)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)
set(CMAKE_MSVC_RUNTIME_LIBRARY "MultiThreaded$<$<CONFIG:Debug>:Debug>")
add_library(sbit_expat STATIC third_party/expat/xmlparse.c third_party/expat/xmlrole.c
  third_party/expat/xmltok.c third_party/expat/xcs.c third_party/expat/random_rand_s.c)
target_include_directories(sbit_expat PUBLIC third_party/expat PRIVATE config)
target_compile_definitions(sbit_expat PUBLIC XML_STATIC)
add_library(sbit_zycore STATIC
  third_party/zycore/src/Allocator.c third_party/zycore/src/ArgParse.c
  third_party/zycore/src/Bitset.c third_party/zycore/src/Format.c third_party/zycore/src/List.c
  third_party/zycore/src/String.c third_party/zycore/src/Vector.c third_party/zycore/src/Zycore.c)
target_include_directories(sbit_zycore PUBLIC third_party/zycore/include)
target_compile_definitions(sbit_zycore PUBLIC ZYCORE_STATIC_BUILD PRIVATE _CRT_SECURE_NO_WARNINGS)
add_library(sbit_zydis STATIC third_party/zydis/src/MetaInfo.c third_party/zydis/src/Mnemonic.c
  third_party/zydis/src/Register.c third_party/zydis/src/Segment.c third_party/zydis/src/SharedData.c
  third_party/zydis/src/String.c third_party/zydis/src/Utils.c third_party/zydis/src/Zydis.c
  third_party/zydis/src/Decoder.c third_party/zydis/src/DecoderData.c)
target_include_directories(sbit_zydis PUBLIC third_party/zydis/include PRIVATE third_party/zydis/src)
target_compile_definitions(sbit_zydis PUBLIC ZYDIS_STATIC_BUILD ZYDIS_DISABLE_ENCODER
  ZYDIS_DISABLE_FORMATTER PRIVATE _CRT_SECURE_NO_WARNINGS)
target_link_libraries(sbit_zydis PUBLIC sbit_zycore)
add_library(sbit_capstone STATIC third_party/capstone/cs.c third_party/capstone/Mapping.c
  third_party/capstone/MCInst.c third_party/capstone/MCInstrDesc.c third_party/capstone/MCRegisterInfo.c
  third_party/capstone/SStream.c third_party/capstone/utils.c
  third_party/capstone/arch/X86/X86Disassembler.c third_party/capstone/arch/X86/X86DisassemblerDecoder.c
  third_party/capstone/arch/X86/X86IntelInstPrinter.c third_party/capstone/arch/X86/X86InstPrinterCommon.c
  third_party/capstone/arch/X86/X86Mapping.c third_party/capstone/arch/X86/X86Module.c)
target_include_directories(sbit_capstone PUBLIC third_party/capstone/include PRIVATE third_party/capstone)
target_compile_definitions(sbit_capstone PUBLIC CAPSTONE_STATIC PRIVATE CAPSTONE_HAS_X86
  CAPSTONE_USE_SYS_DYN_MEM CAPSTONE_X86_ATT_DISABLE _CRT_SECURE_NO_WARNINGS)
add_executable(analysis-worker src/value.cpp src/model.cpp src/normalize.cpp
  src/pcode.cpp src/correlate.cpp src/allocation_profile.cpp src/process_security.cpp
  src/decoder_observer.cpp src/semantic_analysis.cpp src/engine_refinement.cpp src/worker.cpp)
target_include_directories(analysis-worker PRIVATE include)
target_compile_options(analysis-worker PRIVATE /W4 /WX /utf-8 /permissive- /sdl /guard:cf)
target_link_options(analysis-worker PRIVATE /guard:cf /DYNAMICBASE /NXCOMPAT /Brepro)
target_link_libraries(analysis-worker PRIVATE sbit_expat sbit_zydis sbit_capstone bcrypt advapi32 psapi)
