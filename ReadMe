# Builder Creator — Anthropic Multi Tools Package

**Document:** BC-ANTHROPIC-MULTI-TOOLS-001 · **Version:** 1.0.0  
**Implementation:** C++20 policy core + Python 3.11 Messages API transport  
**Baseline:** OR AI Brain V3.80.0 remains locked/read-only.

## Included
- C++20 registry and default-deny permission core.
- Python standard-library Messages API transport.
- Tool manifest with all 11 API tool families represented and disabled by default.
- Claude Code runtime kept in a separate namespace and disabled.
- Unit tests, CMake build, CI workflow, and security/release notes.

## Build and test
```bash
cmake -S cpp -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build --parallel
ctest --test-dir build --output-on-failure
PYTHONPATH=python python3 -m unittest discover -s python/tests -v
```

## API use
Set `ANTHROPIC_API_KEY` in the runtime environment. Select an exact model ID only after checking the current official Anthropic model catalogue and platform access. Example:
```python
from bc_anthropic import AnthropicClient, ApiConfig
client = AnthropicClient(ApiConfig(model="claude-sonnet-4-6"))
response = client.messages([{"role":"user", "content":"Hello"}])
```
The sample model string is an example only; availability must be checked at deployment time. No API call is made by tests.

## Explicit limitations
This is a runnable integration foundation, not a claim that every catalogue tool has been wired. Tool declarations are deliberately rejected until model-specific compatibility, handlers, permissions, and contract tests are reviewed. No MCP server, Claude Code runtime, computer-control handler, production endpoint, or live Anthropic credential is provisioned by this package. Claude 6 remains unconfirmed/disabled.
