# protobuf fixtures (GAP-4)

Made 2027-01-01 on the host: grpcio 1.85.1, protobuf 7.36.2, mitmproxy 12.3.2, Python 3.13.5, OpenSSL 4.0.3.

- `gap4_descriptor.bin`: the FileDescriptorProto `grpc_capture.py` builds at runtime (package gap4: Point{sint32 x=1, sint32 y=2}, LookupRequest{string user=1, uint32 limit=2, Point where=3, double ratio=4, repeated uint32 tags=5 (packed)}, LookupReply{bool ok=1, bytes token=2, float score=3, repeated Point points=4}); no protoc was involved.
- `grpc_capture.mitm`: `grpc_capture.py .` with a throwaway self-signed certificate made by `openssl req -x509 -newkey rsa:2048 -nodes -keyout srv.key -out srv.crt -days 2 -subj /CN=localhost -addext subjectAltName=DNS:localhost` (not kept): a grpcio TLS server on 127.0.0.1, `mitmdump --mode reverse:https://127.0.0.1:<port> --set ssl_insecure=true -w grpc_capture.mitm` in front of it, and a grpcio client trusting mitmproxy's CA making two /gap4.Lookup/Find calls: a small one (grpcio sent it uncompressed, frame flag 0) and one with a 3400-character user under Compression.Gzip (frame flag 1, `grpc-encoding: gzip`). Both answered ok.
- `xprotobuf_capture.mitm`: `xproto_capture.py .`: urllib POST of a serialized LookupRequest as application/x-protobuf through `mitmdump` (regular mode) to a local http.server that answers a serialized LookupReply.
- `*.bin` and `truth.json`: `extract_bodies.py` (run from this folder) cut each raw body out of the two captures with mitmproxy's FlowReader and wrote protobuf's own parse of it (json_format.MessageToDict with the descriptor above), plus the gRPC trailers mitmproxy recorded (grpc-status 0).
- gRPC-Web: no gRPC-Web server was available. The tests build the gRPC-Web body from the captured gRPC frame and the captured trailers, framed as the gRPC-Web protocol specifies (trailer frame flag 0x80, header lines), and its -text form with base64.

sha256:
```
dc32401e0f66f16e8e4dd05641d8a2e0b368511da9a5d72670d2087620e33dd8  grpc_capture.mitm
766999e17bbbe998351abc317935abbeb649282dcd024073349a869a61f0300c  xprotobuf_capture.mitm
59e8eca665dd1e0969d514c4fbd45f55efd6889c401aafc67572ea09ff1e0ada  gap4_descriptor.bin
941c1c7b82f269d30c6f18d74b7d9dd4df91e114e1cac0bb4ec141b8dd4c8e57  grpc_gzip_request.bin
a4d6b905167982c3af956ac9b4d020a94a4edc8eb56a812afbe7461b53f854dc  grpc_gzip_response.bin
44475f6fe85a55071d4f63f56a2b28a767afe63116d77ad0ce5ef1e3bb724eda  grpc_plain_request.bin
a4d6b905167982c3af956ac9b4d020a94a4edc8eb56a812afbe7461b53f854dc  grpc_plain_response.bin
de97456bb8d5abc243a886d68140f28a50b6848ebc4c0751fd7f295334c69778  xprotobuf_request.bin
0015287b8142ab0a265ec7886abcfe8856ebbd3cade0bc8dede0bdff03730aca  xprotobuf_response.bin
2b49372abcbde51faafeac52ad26bbe82cc8ef181d73ad7a6e1581afd71d22b3  truth.json
```
