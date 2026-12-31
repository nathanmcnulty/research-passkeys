// Offline UI contract test. Every request is intercepted. No sign-in or stored profile.
import { chromium } from "playwright-core";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
const browser = await chromium.launch({executablePath: process.env.CHROMIUM_PATH, headless:true});
const origin = "https://pilot.invalid";
const id = "1".repeat(32);
const account = "00000000-0000-4000-8000-000000000001";
const assets = {review:["review.html","text/html"],"review.css":["review.css","text/css"],"review.js":["review.js","text/javascript"]};
try {
  for (const width of [390,1280]) {
    const context = await browser.newContext({viewport:{width,height:844}});
    const page = await context.newPage();
    const req = {account,target:"Pilot",id,status:"pending",authorization:"none",expires:Math.floor(Date.now()/1000)+300};
    const worker = {account,node:"paseo-lxc",status:"enabled"};
    const cat = {account,recordId:id,revision:1,status:"active",keyStatus:"available",observedSignCount:0};
    let reject = 0, handled = false, reads = 0;
    const posts = [];
    await page.route("**/*",async route=>{
      const request = route.request();
      const path = new URL(request.url()).pathname.split("/").at(-1);
      if (assets[path]) {
        const [name, contentType] = assets[path];
        return route.fulfill({body:readFileSync(new URL("../function/"+name,import.meta.url)),contentType,
          headers:{"referrer-policy":"no-referrer","content-security-policy":"default-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'"}});
      }
      if (request.method() === "POST") {
        posts.push(request.headers());
        if (reject) return route.fulfill({status:reject,headers:handled?{"X-KVPP-Result":"handled"}:{},body:""});
        if (path==="decision") req.authorization = req.status = request.postDataJSON().decision;
        else if (path==="revoke") {
          assert.deepEqual(request.postDataJSON(),{confirm: account});
          worker.status="revoked";
        } else {cat.status="disabled"; cat.revision++;}
      } else reads++;
      return route.fulfill({json:path==="catalog"?cat:path===account||path==="revoke"?worker:req});
    });
    page.setDefaultTimeout(4000);
    const click=name=>page.getByRole("button",{name,exact:true}).click();
    const match=text=>page.getByText(text,{exact:false}).first().waitFor();
    await page.goto(origin+"/v1/review?id="+id);
    await click("Approve"); await click("Cancel"); await match("pending");
    assert.equal(posts.length,0);
    for (const [code,fromApp,message] of [[403,false,"before KVPP"],[403,true,"by KVPP"],
                                          [401,false,"session expired"],[409,true,"changed or expired"]]) {
      reject=code; handled=fromApp;
      await click("Approve"); await click("Confirm approve"); await match(message);
      await click("Refresh"); await match("pending");
    }
    reject=0;
    const previousReads=reads;
    await click("Approve"); await click("Confirm approve"); await match("Decision saved.");
    await match("approved");
    assert.equal(reads,previousReads);
    await click("Revoke"); await click("Confirm revoke"); await match("revoked");
    req.status="expired"; req.authorization="none";
    await click("Refresh"); await match("expired without a decision");
    assert.equal(await page.getByRole("button",{name:"Approve"}).count(),0);
    await page.goto(origin+"/v1/review?view=catalog");
    await click("Suspend"); await click("Confirm suspend"); await match("disabled");
    await page.goto(origin+"/v1/review?view=worker&account="+account);
    await match("paseo-lxc");
    const count=posts.length;
    await click("Revoke access"); await click("Cancel"); await match("enabled");
    assert.equal(posts.length,count);
    await click("Revoke access"); await click("Confirm revoke access"); await match("Worker access revoked.");
    assert.equal(posts.length,count+1);
    assert.equal(await page.getByRole("button",{name:"Revoke access"}).count(),0);
    await click("Refresh"); await match("revoked");
    for (const headers of posts) {
      assert.equal(headers.origin,origin);
      assert.equal(headers.referer,origin+"/");
    }
    assert.equal(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth),true);
    console.log(width, "review headers, confirmation, receipt, revocation, expiry, errors, catalog and worker revocation passed");
    await context.close();
  }
} finally { await browser.close(); }
