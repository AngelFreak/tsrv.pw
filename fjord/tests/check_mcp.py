"""End-to-end check using the local Fjord SSH service."""
import asyncio
from pathlib import Path
from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client

async def main():
    script = Path(__file__).resolve().parents[1] / "integrations/fjord_mcp.py"
    args = ["run", "--locked", "--script", str(script)]
    async with stdio_client(StdioServerParameters(command="uv", args=args)) as (read, write):
        async with ClientSession(read, write) as session:
            await session.initialize()
            tools = (await session.list_tools()).tools
            assert len(tools) == 4 and all(t.annotations.readOnlyHint for t in tools)
            for tool in tools:
                result = await session.call_tool(tool.name, {"site":"ølverden.dk"})
                assert not result.isError, result.content[0].text[:100]
                payload = result.structuredContent
                assert payload["connected"]
                assert all(k not in str(payload) for k in ("'ip':", "'agent':", "importtal.dk"))
                print(tool.name, "passed")
            assert (await session.call_tool("traffic_summary", {"site":"localhost"})).isError

asyncio.run(main())
