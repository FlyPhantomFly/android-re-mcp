"""A real application/x-protobuf exchange through mitmdump (regular mode) to a local HTTP server; bodies serialized by
the protobuf library from the gap4 descriptor. usage: xproto_capture.py OUTDIR"""
import http.server, os, socket, subprocess, sys, threading, time, urllib.request
from google.protobuf import descriptor_pb2, descriptor_pool, message_factory
out = sys.argv[1]
fdp = descriptor_pb2.FileDescriptorProto.FromString(open(os.path.join(out, "gap4_descriptor.bin"), "rb").read())
pool = descriptor_pool.DescriptorPool(); pool.Add(fdp)
Req = message_factory.GetMessageClass(pool.FindMessageTypeByName("gap4.LookupRequest"))
Rep = message_factory.GetMessageClass(pool.FindMessageTypeByName("gap4.LookupReply"))
Point = message_factory.GetMessageClass(pool.FindMessageTypeByName("gap4.Point"))

class H(http.server.BaseHTTPRequestHandler):
    def do_POST(self):
        self.rfile.read(int(self.headers["Content-Length"]))
        body = Rep(ok=False, token=b"\x00\xff", score=-1.5, points=[Point(x=100000, y=-100000)]).SerializeToString()
        self.send_response(200); self.send_header("Content-Type", "application/x-protobuf")
        self.send_header("Content-Length", str(len(body))); self.end_headers(); self.wfile.write(body)
    def log_message(self, *a): pass

def free_port():
    s = socket.socket(); s.bind(("127.0.0.1", 0)); p = s.getsockname()[1]; s.close(); return p
srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), H); threading.Thread(target=srv.serve_forever, daemon=True).start()
pp = free_port(); cap = os.path.join(out, "xprotobuf_capture.mitm")
m = subprocess.Popen([os.path.expanduser("~/.venvs/android-re-mcp/bin/mitmdump"), "--listen-host", "127.0.0.1", "-p", str(pp), "-w", cap],
                     stdout=subprocess.DEVNULL, stderr=subprocess.STDOUT)
time.sleep(4)
body = Req(user="carol", limit=3, where=Point(x=0, y=-5), ratio=-2.0, tags=[7]).SerializeToString()
opener = urllib.request.build_opener(urllib.request.ProxyHandler({"http": f"http://127.0.0.1:{pp}"}))
r = opener.open(urllib.request.Request(f"http://127.0.0.1:{srv.server_port}/v1/lookup", data=body,
                                       headers={"Content-Type": "application/x-protobuf"}), timeout=10)
print(r.status, len(r.read()))
m.terminate(); m.wait(10); srv.shutdown()
