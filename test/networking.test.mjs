import assert from "node:assert/strict";
import tls from "node:tls";
import net from "node:net";
import { test } from "node:test";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { Agent, WebSocket } from "undici";
import { parseConfig } from "../dist/config.js";
import { createNetwork } from "../dist/networking.js";

async function rejectedSocket(createSocket) {
  await new Promise((resolve,reject) => {
    const timeout=setTimeout(()=>reject(new Error("synthetic_connector_not_reached")),2000);
    const socket=createSocket();
    socket.addEventListener("error",()=>{clearTimeout(timeout);resolve();},{once:true});
    socket.addEventListener("open",()=>{clearTimeout(timeout);reject(new Error("unexpected_connection"));},{once:true});
  });
}

test("Gateway carries each configured source through the installed Undici connector to TLS",async t=>{
  const attempts=[];
  t.mock.method(tls,"connect",options=>{attempts.push(options);throw new Error("synthetic_tls_boundary");});
  t.mock.method(net,"connect",()=>{throw new Error("unexpected_plain_tcp");});
  const url="wss://gateway.discord.gg/?v=10&encoding=json";
  for(const sourceAddress of["192.0.2.10","198.51.100.20"]) {
    const network=createNetwork("synthetic-token",["chatgpt.com"],sourceAddress);
    try {
      const before=attempts.length;
      await rejectedSocket(()=>network.socket(url));
      assert.equal(attempts.length,before+1);
      const options=attempts.at(-1);
      assert.equal(options.localAddress,sourceAddress);
      assert.equal(options.family,4);
      assert.equal(options.rejectUnauthorized,true);
      assert.equal(options.servername,"gateway.discord.gg");
      assert.equal(typeof options.lookup,"function");
    } finally {await network.close();}
  }
  // This reproduces the former option placement through the same real connector.
  const nestedOnly=new Agent({connect:{localAddress:"192.0.2.10",family:4,rejectUnauthorized:true}});
  try {
    const before=attempts.length;
    await rejectedSocket(()=>new WebSocket(url,{dispatcher:nestedOnly}));
    assert.equal(attempts.length,before+1);
    assert.equal(attempts.at(-1).localAddress,null);
  } finally {await nestedOnly.destroy();}
});

test("enabled configuration rejects absent, wildcard and invalid source addresses before adapter creation",()=>{
  const config={botUserId:"222222222222222222",applicationId:"888888888888888888",ownerUserId:"111111111111111111",ownerChannelId:"333333333333333333",
    botTokenFile:join(tmpdir(),"synthetic-bot"),encryptionKeyFile:join(tmpdir(),"synthetic-key"),stateDirectory:join(tmpdir(),"synthetic-state"),
    bindings:[{id:"owner",senderId:"111111111111111111",principal:"owner-client",bearerFile:join(tmpdir(),"synthetic-bearer"),
      authorizedUntil:new Date(Date.now()+3600000).toISOString(),callbackUrl:"https://chatgpt.com/callback/owner",audience:"owner-dm"}]};
  for(const sourceAddress of[undefined,"0.0.0.0","invalid-address","::1"])assert.throws(()=>parseConfig({...config,sourceAddress},true));
  assert.equal(parseConfig({...config,sourceAddress:"192.0.2.10"},true).sourceAddress,"192.0.2.10");
});
