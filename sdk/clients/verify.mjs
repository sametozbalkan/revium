// Offline integration test for the owned R4 examples only.
import {Client} from '@modelcontextprotocol/client';
import {StdioClientTransport} from '@modelcontextprotocol/client/stdio';
import {readFileSync} from 'node:fs';
import {createHash} from 'node:crypto';
import assert from 'node:assert/strict';

const [command, path] = process.argv.slice(2);
const data = readFileSync(path);
const view = createHash('sha256').update(data).digest('hex');
const {snapshot, records, revision} = JSON.parse(data);
const scope = {view, snapshot};
const client = new Client({name:'revium-sdk-check',version:'0.1.0'}, {
    versionNegotiation: {mode: {pin:'2026-07-28'}}
});
const transport = new StdioClientTransport({command, args:[path,'mcp','--grant',view]});
async function call(name, args, fails = false) {
    const reply = await client.callTool({name, arguments: args});
    assert.equal(Boolean(reply.isError), fails);
    if (fails) return reply.content[0].text;
    const page = reply.structuredContent;
    assert.equal(page.view, view);
    assert.equal(page.snapshot, snapshot);
    assert.equal(page.revision, revision);
    assert.deepEqual(JSON.parse(reply.content[0].text), page);
    return page;
}
try {
    await client.connect(transport);
    assert.equal(client.getNegotiatedProtocolVersion(), '2026-07-28');
    const {tools} = await client.listTools();
    const info = await call('describe_view', {});
    assert.deepEqual(tools.map(t => t.name).sort(), info.tools.sort());
    assert.equal(tools.length, 5);
    assert.equal(info.count, records.length);
    const rows = [];
    let cursor;
    let pages = 0;
    do {
        const p = await call('list_entities', {...scope,limit:3,...(cursor ? {cursor} : {})});
        cursor = p.next_cursor;
        if (++pages === 1 && cursor) {
            assert.equal(await call('list_entities',{...scope,limit:4,cursor},true),'INVALID_CURSOR');
        }
        rows.push(...p.records);
        assert.ok(pages <= records.length + 1);
    } while (cursor);
    assert.deepEqual(rows, records);
    for (const r of rows) {
        assert.deepEqual((await call('get_evidence',{...scope,fact:r.id})).records,[r]);
        for (const id of r.parents) assert.ok(rows.some(p => p.id === id));
    }
    const first = rows[0];
    const refs = await call('list_references',{...scope,entity:first.id,direction:'out'});
    assert.deepEqual(refs.records,rows.filter(r => r.kind === 'reference' && r.va === first.va));
    for (const representation of ['instruction','pseudocode']) {
        const expected = rows.filter(r => r.kind === representation);
        const partial = representation === 'pseudocode' && expected.length === 0;
        const args = {...scope, representation, limit:7};
        if (partial) {
            assert.equal(await call('get_listing', args, true), 'UNSUPPORTED');
            continue;
        }
        const listing = [];
        do {
            const page = await call('get_listing',args);
            listing.push(...page.records);
            args.cursor = page.next_cursor;
            assert.ok(!args.cursor || page.records.length > 0);
            assert.ok(listing.length <= expected.length);
        } while (args.cursor);
        assert.deepEqual(listing,expected);
    }
    assert.equal(await call('get_evidence',{...scope,fact:'unavailable'},true),'OUT_OF_SCOPE');
    assert.equal(await call('list_entities',{...scope,view:'other'},true),'OUT_OF_SCOPE');
    console.log(JSON.stringify({client:'node',protocol:client.getNegotiatedProtocolVersion(),pages,records:rows.length,view}));
} finally {
    await client.close();
}
