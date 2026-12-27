"""Project explicit execution outcomes into MCP only after governance finishes."""

from typing import Any

from mcp.server import MCPServer
from mcp.server.mcpserver import Context
from mcp.types import CallToolResult

from firewall_aiops.governance.outcome import has_error, is_unknown


class OutcomeMCPServer(MCPServer):
    """Execute once; preserve raw CLI values, audit, undo and SDK conversion."""

    async def call_tool(self, name: str, arguments: dict[str, Any], context=None):
        if context is None:
            context = Context(mcp_server=self, subscriptions=self._subscriptions)
        raw = await self._tool_manager.call_tool(name, arguments, context, convert_result=False)
        tool = self._tool_manager.get_tool(name)
        result = tool.fn_metadata.convert_result(raw)
        if isinstance(result, CallToolResult) and (has_error(raw) or is_unknown(raw)):
            result = result.model_copy(update={"is_error": True})
        return result
