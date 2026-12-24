"""Record a sanitized HAR and UI timeline for an operator-controlled Edge tab."""
import argparse
import asyncio
import json
import re
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import parse_qsl, urlsplit

from playwright.async_api import async_playwright, Error

TARGETS = {
    "thehive": "https://sirpmain.your-domain.example.com/index.html#!/alerts",
    "hsp": "https://hsp.your-domain.example.com/operations/alerts",
}
PRIVATE = re.compile(r"auth|cookie|token|secret|passw|session|login|saml|oauth|otp|mfa|csrf|credential|api.?key|signature|bearer|assertion", re.I)
FIELDS = re.compile(r"[a-zA-Z_][a-zA-Z_.-]{0,55}")
METRICS = set("page pageindex pagesize perpage offset limit start size count total totalcount totalpages from to skip take range length recordsfiltered recordstotal".split())
ENUMS = set("open closed new resolved imported ignored active pending inprogress completed high low medium critical informational asc desc true false all createdat updatedat date severity status timestamp priority".split())
ROUTES = set(("api rest v1 v2 v3 v4 _search search alert alerts case cases backlog "
              "operations operation list count details detail status query filters filter "
              "pagination tasks task artifacts artifact observables observable logs log "
              "comments comment history timeline audit summary statistics stats dashboard "
              "customers customer tenant tenants tags tag labels users user assignees "
              "assignee groups group report reports sla notifications notification "
              "configuration config fields customfields types type category categories "
              "sources source severity priorities priority data options index.html "
              "organization organizations org roles permissions get find export "
              "alert-operations case-operations alert-management case-management").split())


def key_name(name):
    if PRIVATE.search(name) or not FIELDS.fullmatch(name):
        return "_masked"
    return name


def clean(value, key="", depth=0):
    if depth > 10:
        return "<depth-limit>"
    if isinstance(value, dict):
        return {key_name(k): clean(v, k, depth+1) for k, v in list(value.items())[:100]
                if key_name(k) != "_masked"}
    if isinstance(value, list):
        return {"_length": len(value), "_sample": [clean(v, key, depth+1) for v in value[:3]]}
    field = key.lower().replace("_", "").replace("-", "")
    if field in METRICS and re.fullmatch(r"\d{1,8}(-\d{1,8})?", str(value)):
        return value
    if field in {"sort", "order", "direction", "severity", "status", "state", "priority", "sortby", "sortorder"} and str(value).lower() in ENUMS:
        return value
    if value is None or isinstance(value, bool):
        return value
    return "<number>" if isinstance(value, (int, float)) else "<string>"


def route(path):
    return "/".join(part if not part or part.lower() in ROUTES else "_masked" for part in path.split("/"))


def timestamp(ms):
    return datetime.fromtimestamp(ms/1000, timezone.utc).isoformat()


# Fixed UI categories only. Never collect text input or arbitrary page content.
LISTENER = r"""
() => {
 if (window.__siemTimeline) return;
 window.__siemTimeline = true;
 const controls = ['alerts','cases','case','alert','next','previous','search','filter','filters',
 'clear all','apply','reset','open','closed','new','severity','status','customer','date',
 'low','medium','high','critical','details','overview','tasks','observables','history',
 'backlog','assigned to','refresh','all','type','source','priority','sort','load more'];
 function emit(event) {
   const node = event.target.closest('button,a,select,th,tr,[role=button],[role=tab],[role=option],[role=row]');
   if (!node || event.target.closest('input,textarea,[contenteditable=true]')) return;
   const label = (node.getAttribute('aria-label') || node.innerText || '').trim().toLowerCase();
   window.siemAction({at: Date.now(), kind:event.type, tag:node.tagName,
     control:controls.includes(label) ? label : 'other', row:node.closest('tr')?.rowIndex ?? -1});
 }
 document.addEventListener('click',emit,true);
 document.addEventListener('change',emit,true);
}
"""


async def capture(site, output):
    target = urlsplit(TARGETS[site])
    actions, entries, pending = [], [], set()
    log = {"version":"1.2","creator":{"name":"SIEM sanitized workflow","version":"2"},
           "_actions":actions, "entries":entries}
    output.parent.mkdir(parents=True, exist_ok=True)
    if output.exists():
        raise FileExistsError(output)

    async with async_playwright() as playwright:
        browser = await playwright.chromium.launch(channel="msedge", headless=False)
        context = await browser.new_context()
        page = await context.new_page()
        await page.goto(TARGETS[site], wait_until="commit")
        await asyncio.to_thread(input, "Finish MFA and open the board. Press Enter to start recording. ")
        started = datetime.now(timezone.utc).timestamp()*1000

        def allowed(url):
            u = urlsplit(url)
            return u.scheme == target.scheme and u.netloc == target.netloc and not PRIVATE.search(u.path)

        eligible = [candidate for candidate in context.pages if allowed(candidate.url)]
        if not eligible:
            raise RuntimeError("Open the SIEM board after MFA before pressing Enter.")
        page = next((candidate for candidate in reversed(eligible)
                     if "/alerts" in candidate.url.lower()), eligible[-1])
        print("Recording tab:", route(urlsplit(page.url).path),
              route(urlsplit(page.url).fragment.split("?")[0].lstrip("!")), flush=True)

        def action(source, item):
            if source["frame"] != page.main_frame or not allowed(page.url):
                return
            if item.get("kind") not in ("click","change") or not isinstance(item.get("at"), int):
                return
            if item.get("tag") not in ("A","BUTTON","TR","TH","SELECT","DIV","SPAN","LI","TD"):
                return
            if not re.fullmatch(r"[a-z ]{1,16}", str(item.get("control"))):
                return
            actions.append({"at":item["at"],"kind":item["kind"],"tag":item["tag"],
                            "control":item["control"],"row":item["row"] if isinstance(item.get("row"),int) else -1})

        def navigation(frame):
            if frame != page.main_frame or not allowed(frame.url):
                return
            url = urlsplit(frame.url)
            actions.append({"at":round(datetime.now(timezone.utc).timestamp()*1000),
                            "kind":"navigate","path":route(url.path),"view":route(url.fragment.split("?")[0].lstrip("!"))})

        async def record(req):
            if req.resource_type not in ("fetch","xhr") or not allowed(req.url):
                return
            timing = req.timing
            if timing["startTime"] < started:
                return
            url = urlsplit(req.url)
            if not url.path.startswith("/api/"):
                return
            response = await req.response()
            if not response:
                return
            query = [{"name":k,"value":str(clean(v,k))} for k,v in parse_qsl(url.query,keep_blank_values=True)
                     if key_name(k) != "_masked"]
            request = {"method":req.method,"url":"https://"+target.netloc+route(url.path),
                       "httpVersion":"","headers":[],"cookies":[],"queryString":query,"headersSize":-1,"bodySize":-1}
            if "json" in req.headers.get("content-type","").lower():
                try:
                    request["_jsonShape"] = clean(req.post_data_json)
                except (ValueError,Error):
                    request["_jsonUnavailable"] = True
            duration = max(0,timing["responseEnd"])
            content = {"size":0,"mimeType":""}
            result = {"status":response.status,"statusText":"","httpVersion":"","headers":[],
                      "cookies":[],"content":content,"redirectURL":"","headersSize":-1,"bodySize":-1}
            entries.append({"startedDateTime":timestamp(timing["startTime"]),"_at":timing["startTime"],
                            "time":duration,"request":request,"response":result,"cache":{},
                            "timings":{"send":0,"wait":duration,"receive":0}})
            mime = response.headers.get("content-type","").lower()
            if "json" in mime or mime.startswith("text/plain"):
                content["mimeType"]="application/json"
                try:
                    if int(response.headers.get("content-length","0")) <= 4000000:
                        content["_jsonShape"]=clean(await response.json())
                    else:
                        content["_oversize"]=True
                except (ValueError,Error):
                    content["_jsonUnavailable"]=True
            total=response.headers.get("x-total","")
            if total.isdigit() and len(total)<=8:
                result["_total"]=int(total)

        def queue(req):
            task=asyncio.create_task(record(req))
            pending.add(task)
            task.add_done_callback(pending.discard)

        await page.expose_binding("siemAction",action)
        await page.add_init_script("if(location.origin===" + json.dumps("https://"+target.netloc) + ") ("+LISTENER+")()")
        await page.evaluate(LISTENER)
        page.on("framenavigated",navigation)
        page.on("requestfinished",queue)
        print("RECORDING. Refresh the board, use filters, pagination and details. Close this tab when done.",flush=True)
        try:
            await page.wait_for_event("close",timeout=0)
        finally:
            if pending:
                await asyncio.gather(*pending,return_exceptions=True)
            actions.sort(key=lambda a:a["at"])
            entries.sort(key=lambda e:e["_at"])
            for entry in entries:
                at=entry.pop("_at")
                entry["_precedingAction"]=next((i for i in range(len(actions)-1,-1,-1)
                    if 0<=at-actions[i]["at"]<=5000),None)
            with output.open("x",encoding="utf-8") as stream:
                json.dump({"log":log},stream,indent=2)
            print(f"Saved {len(entries)} requests and {len(actions)} actions to {output}")


if __name__ == "__main__":
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("site",choices=TARGETS)
    parser.add_argument("output",type=Path)
    args=parser.parse_args()
    asyncio.run(capture(args.site,args.output))
