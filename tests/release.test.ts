import assert from "node:assert/strict";
import { test } from "node:test";
import { rorIndex } from "../updater/refresh.ts";

test("An unchanged ROR release needs no archive download and no publisher credentials", async () => {
  const calls:string[] = [];
  const checksum = "md5:"+"e".repeat(32);
  const time = Date.UTC(2026,1,1);
  const previous = {version:"b".repeat(64),fetched:"2026-01-02",count:100000,excluded:2,shards:{},etag:'"'+checksum+'"'};
  const data = await rorIndex(async (url, opts) => {
    calls.push(url);
    assert.equal(opts.redirect, "manual");
    assert.equal(new Headers(opts.headers).has("authorization"), false);
    if(calls.length===1)return new Response(null,{status:302,headers:{location:"/api/records/1234"}});
    return Response.json({id:1234,conceptrecid:"6347574",files:[{key:"v2.11-2026-01-01-ror-data.zip",checksum,size:3000000}],metadata:{publication_date:"2026-01-01"}});
  }, previous,time);
  assert.deepEqual(calls,["https://zenodo.org/api/records/6347574","https://zenodo.org/api/records/1234"]);
  assert.equal(data.uploads.size,0);
  assert.equal(data.snapshot.version,previous.version);
  assert.equal(data.snapshot.fetched,new Date(time).toISOString());
});

test("Zenodo release redirects must be numeric records on the same origin", async () => {
  for(const location of ["https://example.org/api/records/1234","/api/other/1234"]){
    let calls=0;
    await assert.rejects(rorIndex(async()=>{
      calls++;
      return new Response(null,{status:302,headers:{location}});
    },undefined,Date.now()),/Unknown catalog URL/);
    assert.equal(calls,1);
  }
});
