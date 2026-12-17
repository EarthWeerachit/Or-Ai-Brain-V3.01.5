#include "bc/policy.hpp"
#include <algorithm>
namespace bc {
Registry::Registry() {
  tools_.emplace("web_search", Tool{"web_search","web_search_20260318",ToolClass::Server,false});
  tools_.emplace("web_fetch", Tool{"web_fetch","web_fetch_20260318",ToolClass::Server,false});
  tools_.emplace("code_execution", Tool{"code_execution","code_execution_20260521",ToolClass::Server,false});
  tools_.emplace("advisor", Tool{"advisor","advisor_20260301",ToolClass::Server,true});
  tools_.emplace("tool_search_regex", Tool{"tool_search_regex","tool_search_tool_regex_20251119",ToolClass::Server,false});
  tools_.emplace("tool_search_bm25", Tool{"tool_search_bm25","tool_search_tool_bm25_20251119",ToolClass::Server,false});
  tools_.emplace("mcp_toolset", Tool{"mcp_toolset","mcp_toolset",ToolClass::Connector,true});
  tools_.emplace("memory", Tool{"memory","memory_20250818",ToolClass::Client,false});
  tools_.emplace("bash", Tool{"bash","bash_20250124",ToolClass::Client,false});
  tools_.emplace("text_editor", Tool{"text_editor","text_editor_20250728",ToolClass::Client,false});
  tools_.emplace("computer", Tool{"computer","computer_20251124",ToolClass::Client,true});
  // Exact model IDs are allowlisted; no tool compatibility is asserted yet.
  models_.emplace("claude-opus-4-6", Model{"claude-opus-4-6","claude-4",true,{}});
  models_.emplace("claude-sonnet-4-6", Model{"claude-sonnet-4-6","claude-4",true,{}});
}
const Model& Registry::model(const std::string& id) const {
  auto it=models_.find(id); if(it==models_.end() || !it->second.enabled) throw PolicyError("Model is unknown or disabled"); return it->second;
}
const Tool& Registry::tool(const std::string& name) const {
  auto it=tools_.find(name); if(it==tools_.end()) throw PolicyError("Tool is unknown"); return it->second;
}
void Registry::require_compatible(const std::string& model_id,const std::string& tool_name) const {
  const auto& m=model(model_id); const auto& t=tool(tool_name);
  if(t.beta) throw PolicyError("Beta tool is disabled by default");
  if(std::find(m.allowed_tools.begin(),m.allowed_tools.end(),tool_name)==m.allowed_tools.end()) throw PolicyError("Tool/model compatibility is not verified");
}
std::vector<std::string> Registry::enabled_tools(const std::string& model_id) const { (void)model(model_id); return {}; }
bool PermissionPolicy::allowed(Risk) const noexcept { return false; }
void PermissionPolicy::require(Risk risk,bool human_approved) const {
  if(!allowed(risk) && !human_approved) throw PolicyError("Default-deny: explicit authorization or human approval required");
  if(risk==Risk::Deploy || risk==Risk::ExternalAction || risk==Risk::Computer || risk==Risk::Mcp) {
    if(!human_approved) throw PolicyError("Human approval required for consequential operation");
  }
}
std::string to_string(ToolClass k) { switch(k){case ToolClass::Server:return "server";case ToolClass::Client:return "client";case ToolClass::Connector:return "connector";case ToolClass::Runtime:return "runtime";} return "unknown"; }
}
