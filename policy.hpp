#pragma once
#include <string>
#include <vector>
#include <unordered_map>
#include <stdexcept>

namespace bc {
enum class ToolClass { Server, Client, Connector, Runtime };
enum class Risk { Read, Write, Execute, Network, Computer, Mcp, Deploy, ExternalAction };
struct Tool { std::string name, version; ToolClass kind; bool beta; };
struct Model { std::string id, family; bool enabled; std::vector<std::string> allowed_tools; };

class PolicyError : public std::runtime_error { public: using std::runtime_error::runtime_error; };
class Registry {
 public:
  Registry();
  const Model& model(const std::string& id) const;
  const Tool& tool(const std::string& name) const;
  void require_compatible(const std::string& model_id, const std::string& tool_name) const;
  std::vector<std::string> enabled_tools(const std::string& model_id) const;
 private:
  std::unordered_map<std::string, Model> models_;
  std::unordered_map<std::string, Tool> tools_;
};

class PermissionPolicy {
 public:
  bool allowed(Risk risk) const noexcept;
  void require(Risk risk, bool human_approved = true) const;
};

std::string to_string(ToolClass kind);
}
