"""Offline reference check against an owned test projection and the CLI."""
import asyncio
import hashlib
import json
from pathlib import Path
import subprocess
import sys

from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client


async def verify(exe, path):
    data = Path(path).read_bytes()
    view = hashlib.sha256(data).hexdigest()
    model = json.loads(data)
    scope = dict(view=view, snapshot=model["snapshot"])
    cli = subprocess.Popen([exe, path, "query", "--grant", view], stdin=subprocess.PIPE,
                           stdout=subprocess.PIPE, text=True, encoding="utf-8")
    server = StdioServerParameters(command=exe, args=[path, "mcp", "--grant", view])
    try:
        async with stdio_client(server) as streams, ClientSession(*streams) as session:
            version = (await session.initialize()).protocolVersion
            assert version == "2025-11-25"
            tools = (await session.list_tools()).tools

            async def query(name, args, cli_args=None):
                result = await session.call_tool(name, args)
                print(json.dumps(dict(name=name, arguments=cli_args or args)), file=cli.stdin, flush=True)
                expected = json.loads(cli.stdout.readline())
                if result.isError:
                    assert expected == {"error": result.content[0].text}
                    return expected
                page = result.structuredContent
                assert page == json.loads(result.content[0].text)
                for key in page.keys() | expected.keys():
                    if key not in ("expires_unix", "next_cursor"):
                        assert page[key] == expected[key], key
                assert bool(page["next_cursor"]) == bool(expected["next_cursor"])
                return page, expected["next_cursor"]

            meta, _ = await query("describe_view", {})
            assert sorted(meta["tools"]) == sorted(t.name for t in tools)
            assert len(tools) == 5
            rows, pages = [], 0
            args = dict(scope, limit=3)
            cli_args = args.copy()
            while True:
                page, cursor = await query("list_entities", args, cli_args)
                rows.extend(page["records"])
                pages += 1
                assert pages <= len(model["records"]) + 1
                if not cursor:
                    break
                args["cursor"] = page["next_cursor"]
                cli_args["cursor"] = cursor
            assert rows == model["records"]
            for r in rows:
                page, _ = await query("get_evidence", dict(scope, fact=r["id"]))
                assert page["records"] == [r]
                assert set(r["parents"]) <= {p["id"] for p in rows}
            await query("list_references", dict(scope, entity=rows[0]["id"], direction="out"))
            for mode in ("instruction", "pseudocode"):
                expected = [row for row in rows if row["kind"] == mode]
                args = dict(scope, representation=mode, limit=7)
                if mode == "pseudocode" and not expected:
                    assert await query("get_listing", args) == {"error": "UNSUPPORTED"}
                    continue
                listing, cli_args = [], args.copy()
                while True:
                    page, cursor = await query("get_listing", args, cli_args)
                    listing.extend(page["records"])
                    assert len(listing) <= len(expected)
                    if not cursor:
                        break
                    assert page["records"]
                    args["cursor"] = page["next_cursor"]
                    cli_args["cursor"] = cursor
                assert listing == expected
            for args in [dict(scope, fact="absent"), dict(scope, snapshot="other", fact=rows[0]["id"])]:
                assert await query("get_evidence", args) == {"error": "OUT_OF_SCOPE"}
            print(json.dumps(dict(client="python", protocol=version, pages=pages, records=len(rows), view=view)))
    finally:
        cli.stdin.close()
        assert cli.wait(timeout=5) == 0


if __name__ == "__main__":
    asyncio.run(verify(*sys.argv[1:]))
