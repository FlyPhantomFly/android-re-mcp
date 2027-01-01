"""Real gRPC exchange for the GAP-4 fixtures: a grpcio server on 127.0.0.1, mitmdump in reverse mode in front of it,
a grpcio client calling through mitmdump. Message types are built at runtime from a FileDescriptorProto (no protoc).
usage: grpc_capture.py OUTDIR"""
import subprocess, sys, time, os, socket, json
from concurrent import futures
import grpc
from google.protobuf import descriptor_pb2, descriptor_pool, message_factory

out = sys.argv[1]
fdp = descriptor_pb2.FileDescriptorProto(name="gap4.proto", package="gap4", syntax="proto3")
inner = fdp.message_type.add(name="Point")
inner.field.add(name="x", number=1, type=descriptor_pb2.FieldDescriptorProto.TYPE_SINT32, label=1)
inner.field.add(name="y", number=2, type=descriptor_pb2.FieldDescriptorProto.TYPE_SINT32, label=1)
req = fdp.message_type.add(name="LookupRequest")
req.field.add(name="user", number=1, type=descriptor_pb2.FieldDescriptorProto.TYPE_STRING, label=1)
req.field.add(name="limit", number=2, type=descriptor_pb2.FieldDescriptorProto.TYPE_UINT32, label=1)
req.field.add(name="where", number=3, type=descriptor_pb2.FieldDescriptorProto.TYPE_MESSAGE, label=1, type_name=".gap4.Point")
req.field.add(name="ratio", number=4, type=descriptor_pb2.FieldDescriptorProto.TYPE_DOUBLE, label=1)
req.field.add(name="tags", number=5, type=descriptor_pb2.FieldDescriptorProto.TYPE_UINT32, label=3)  # packed in proto3
resp = fdp.message_type.add(name="LookupReply")
resp.field.add(name="ok", number=1, type=descriptor_pb2.FieldDescriptorProto.TYPE_BOOL, label=1)
resp.field.add(name="token", number=2, type=descriptor_pb2.FieldDescriptorProto.TYPE_BYTES, label=1)
resp.field.add(name="score", number=3, type=descriptor_pb2.FieldDescriptorProto.TYPE_FLOAT, label=1)
resp.field.add(name="points", number=4, type=descriptor_pb2.FieldDescriptorProto.TYPE_MESSAGE, label=3, type_name=".gap4.Point")
pool = descriptor_pool.DescriptorPool(); pool.Add(fdp)
Req = message_factory.GetMessageClass(pool.FindMessageTypeByName("gap4.LookupRequest"))
Rep = message_factory.GetMessageClass(pool.FindMessageTypeByName("gap4.LookupReply"))
Point = message_factory.GetMessageClass(pool.FindMessageTypeByName("gap4.Point"))
open(os.path.join(out, "gap4_descriptor.bin"), "wb").write(fdp.SerializeToString())

def lookup(request, context):
    return Rep(ok=True, token=bytes(range(0, 256, 17)), score=0.5, points=[Point(x=-3, y=4), Point(x=7, y=-8)])

def free_port():
    s = socket.socket(); s.bind(("127.0.0.1", 0)); p = s.getsockname()[1]; s.close(); return p

sp, pp = free_port(), free_port()
server = grpc.server(futures.ThreadPoolExecutor(2), options=[("grpc.so_reuseport", 0)])
handler = grpc.method_handlers_generic_handler("gap4.Lookup", {"Find": grpc.unary_unary_rpc_method_handler(
    lookup, request_deserializer=Req.FromString, response_serializer=Rep.SerializeToString)})
server.add_generic_rpc_handlers((handler,)); server.add_secure_port(f"127.0.0.1:{sp}", grpc.ssl_server_credentials([(open("srv.key","rb").read(), open("srv.crt","rb").read())])); server.start()
cap = os.path.join(out, "grpc_capture.mitm")
mitm = subprocess.Popen([os.path.expanduser("~/.venvs/android-re-mcp/bin/mitmdump"), "--mode", f"reverse:https://127.0.0.1:{sp}", "--set", "ssl_insecure=true",
                         "--listen-host", "127.0.0.1", "-p", str(pp), "-w", cap], stdout=subprocess.DEVNULL, stderr=subprocess.STDOUT)
time.sleep(4)
results = {}
for label, compression, user in (("plain", grpc.Compression.NoCompression, "alice@example.test"),
                                  ("gzip", grpc.Compression.Gzip, "bob@example.test " * 200)):
    creds = grpc.ssl_channel_credentials(open(os.path.expanduser("~/.mitmproxy/mitmproxy-ca-cert.pem"), "rb").read())
    with grpc.secure_channel(f"127.0.0.1:{pp}", creds, options=[("grpc.ssl_target_name_override", "localhost")]) as ch:
        call = ch.unary_unary("/gap4.Lookup/Find", request_serializer=Req.SerializeToString, response_deserializer=Rep.FromString)
        r = call(Req(user=user, limit=150, where=Point(x=-1, y=2), ratio=0.25, tags=[1, 2, 300]),
                 timeout=10, compression=compression)
        results[label] = {"ok": r.ok, "token": r.token.hex(), "score": r.score, "points": [(p.x, p.y) for p in r.points]}
mitm.terminate(); mitm.wait(10); server.stop(0)
print(json.dumps(results))
