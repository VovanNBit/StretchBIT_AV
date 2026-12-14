// SPDX-License-Identifier: MIT
#pragma once
#include "importer.hpp"
namespace sbit {
// Explicit opt-in; consumes existing byte observations, never opens a PE or mutates engines.
J observe_x86(Model& model,uint64_t address,const std::string& revision);
J decoder_versions();
}
