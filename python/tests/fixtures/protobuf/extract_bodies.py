"""Write each captured body to <name>.bin and protobuf's own parse of it (MessageToDict with the gap4 descriptor) to
truth.json; also the gRPC trailers mitmproxy recorded. usage: extract_bodies.py (from this folder; needs mitmproxy and
protobuf)"""
import gzip, json, struct
from mitmproxy import io, http
from google.protobuf import descriptor_pb2, descriptor_pool, message_factory
from google.protobuf.json_format import MessageToDict
fdp = descriptor_pb2.FileDescriptorProto.FromString(open("gap4_descriptor.bin", "rb").read())
pool = descriptor_pool.DescriptorPool(); pool.Add(fdp)
cls = {s: message_factory.GetMessageClass(pool.FindMessageTypeByName(f"gap4.{n}"))
       for s, n in (("request", "LookupRequest"), ("response", "LookupReply"))}
truth, trailers = {}, {}
def flows(path):
    return [f for f in io.FlowReader(open(path, "rb")).stream() if isinstance(f, http.HTTPFlow)]
for i, f in enumerate(flows("grpc_capture.mitm")):
    label = ["grpc_plain", "grpc_gzip"][i]
    for side in ("request", "response"):
        msg = getattr(f, side); body = msg.raw_content
        open(f"{label}_{side}.bin", "wb").write(body)
        flag, n = body[0], struct.unpack(">I", body[1:5])[0]
        payload = gzip.decompress(body[5:5 + n]) if flag == 1 else body[5:5 + n]
        truth[f"{label}_{side}"] = {"frame_flag": flag, "grpc_encoding": msg.headers.get("grpc-encoding"),
                                    "message": MessageToDict(cls[side].FromString(payload), preserving_proto_field_name=True)}
    trailers[label] = dict(f.response.trailers.items()) if f.response.trailers else {}
f = flows("xprotobuf_capture.mitm")[0]
for side in ("request", "response"):
    body = getattr(f, side).raw_content
    open(f"xprotobuf_{side}.bin", "wb").write(body)
    truth[f"xprotobuf_{side}"] = {"message": MessageToDict(cls[side].FromString(body), preserving_proto_field_name=True)}
json.dump({"truth": truth, "grpc_trailers": trailers}, open("truth.json", "w"), indent=1, sort_keys=True)
print(json.dumps(trailers))
