import asyncio
import os

import httpx2
from mcp import Client
from mcp.client.streamable_http import streamable_http_client

CALLS = [("lookup_order", "4417"), ("lookup_order", "4420"), ("cancel_order", "4420")]


async def main() -> None:
    headers = {"Authorization": f"Bearer {os.environ['ACCESS_TOKEN']}"}   # alice's token, from step 3
    async with httpx2.AsyncClient(headers=headers) as http:
        async with Client(streamable_http_client("http://localhost:9000/mcp", http_client=http)) as client:
            for tool, order_id in CALLS:
                result = await client.call_tool(tool, {"order_id": order_id})
                print(f"{tool} {order_id}:", result.content[0].text)


asyncio.run(main())
