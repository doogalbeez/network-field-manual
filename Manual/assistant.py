"""Optional local OpenAI bridge. Python 3.10+, no dependencies."""
from getpass import getpass
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
import json
import os
import secrets
import sys
import webbrowser
from urllib.request import Request, urlopen
from urllib.error import HTTPError

def answer(question, key):
    payload = dict(model=os.getenv("OPENAI_MODEL", "gpt-6.1-terra"), store=False,
                   reasoning={"effort": "low"},
                   instructions=("Help a network administrator diagnose a symptom on authorized equipment. "
                                 "Give concise plain text, likely causes, read-only checks, what results "
                                 "mean, and one clarifying question. Avoid destructive actions, secrets "
                                 "and unsupported vendor assumptions. You have no live device access."),
                   input=question, max_output_tokens=4000)  # reasoning counts toward this
    req = Request("https://api.openai.com/v1/responses", data=json.dumps(payload).encode(),
                  headers={"Authorization": "Bearer "+key, "Content-Type": "application/json"})
    with urlopen(req, timeout=70) as response:
        result = json.load(response)
    return "\n".join(c["text"] for m in result.get("output", []) if m.get("type")=="message"
                     for c in m.get("content", []) if c.get("type")=="output_text")

def handler(key, page, token):
    client = Path(__file__).with_name("assistant-client.txt").read_text(encoding="utf-8")
    page = (page.replace("const fieldAssist=null;", "const fieldAssist="+client.strip()+";", 1)
                .replace("connect-src 'none'", "connect-src 'self'", 1))
    class Manual(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def send(self, status, body, mime="application/json"):
            data = (json.dumps(body) if isinstance(body, dict) else body).encode()
            self.send_response(status)
            self.send_header("Content-Type", mime+"; charset=utf-8")
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Frame-Options", "DENY")
            self.send_header("Referrer-Policy", "no-referrer")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def host(self):
            return "127.0.0.1:"+str(self.server.server_port)

        def do_GET(self):
            if self.path != "/" or self.headers.get("Host") != self.host():
                return self.send(404,{})
            self.send(200,page.replace("<head>",'<head><meta name="field-session" content="'+token+'">',1),"text/html")

        def do_POST(self):
            if (self.path != "/ask" or self.headers.get("Host") != self.host()
                or self.headers.get("Origin") != "http://"+self.host()
                or self.headers.get("X-Field-Session") != token
                or self.headers.get_content_type() != "application/json"):
                return self.send(403, {"error":"Reopen the local manual."})
            try:
                n=int(self.headers.get("Content-Length", "0"))
                if not 0<n<=12000:
                    raise ValueError
                question=json.loads(self.rfile.read(n))["question"]
                if not isinstance(question,str) or not 0<len(question.strip())<=1600:
                    raise ValueError
            except (ValueError,TypeError,KeyError):
                return self.send(400,{"error":"Enter a question up to 1600 characters."})
            try:
                result=answer(question,key)
                self.send(200,{"answer":result or "No answer. Try a shorter question."})
            except HTTPError as exc:
                self.send(502,{"error":f"OpenAI returned {exc.code}. Check API access, model and billing."})
            except (OSError,ValueError,KeyError,TypeError):
                self.send(502,{"error":"Could not retrieve a response. Check your connection."})
    return Manual

if __name__=="__main__":
    if not os.getenv("OPENAI_API_KEY") and not sys.stdin.isatty():
        raise SystemExit("Run in a terminal with hidden input.")
    key=os.getenv("OPENAI_API_KEY") or getpass("OpenAI API key for this session (hidden): ").strip()
    if not key:
        raise SystemExit("No key entered.")
    page=Path(__file__).with_name("index.html").read_text(encoding="utf-8-sig")
    with ThreadingHTTPServer(("127.0.0.1",0),handler(key,page,secrets.token_hex(32))) as server:
        url=f"http://127.0.0.1:{server.server_port}/#settings"
        print("Enable API help in Settings. Stop with Ctrl+C.",url)
        webbrowser.open(url)
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            pass
