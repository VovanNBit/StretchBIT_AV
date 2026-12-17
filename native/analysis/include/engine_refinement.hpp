// SPDX-License-Identifier: MIT
#pragma once
#include "model.hpp"
namespace sbit {
J plan_engine_refinement(const Model& model,uint64_t address,const std::string& revision,const J& context);
J verify_engine_refinement(const Model& model,const J& plan,const std::string& revision);
J plan_nonfp_refinement(const Model& model,uint64_t address,const std::string& revision,const J& context);
J verify_nonfp_refinement(const Model& model,const J& plan,const std::string& revision);
}
