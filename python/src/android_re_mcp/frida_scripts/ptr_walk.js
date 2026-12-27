// ptr_walk.js
// Follow a 64-bit pointer chain from an ASLR-safe module+offset (or an absolute
// address) and decode what the last pointer points at. One config message is one walk.
// After AndroidDecryptHub's memory_read_chain (MIT, Copyright (c) 2026 taisuii).
//
// Pure-native: ships as-is, no frida-java-bridge.
//
// Config: {type:'config', MODULE:'libfoo.so', OFFSET:'0x12340', OFFSETS:['0x10','0x8'], SIZE:64, STRIP_TAGS:'true'}
//   MODULE + OFFSET  start at the module's load base + OFFSET (re-resolved on every walk)
//   ADDR             or start at an absolute address, or 'libfoo.so+0x12340'
//   OFFSETS          up to 8 hops: read the pointer at (current + offset), then follow it
//   SIZE             bytes to read at the final address, 1..4096 (default 64)
//   STRIP_TAGS       'false' keeps the top byte; by default a TBI/MTE tag in bits 56..63 is
//                    dropped when the remaining value is a 48-bit user address
//
// Message contract:
//   {type:'ptr_walk', ok:true, start:{module, path, base, offset, address}|{address},
//    hops:[{hop, offset, read_address, raw, pointer, tag_stripped}], final_address,
//    requested, bytes_read, short_read, hex, ascii, u32, u64, u64_hex, cstring?}
//   {type:'ptr_walk', ok:false, code, error, stopped_at_hop?, start?, hops}
//   codes: BAD_CONFIG, MODULE_NOT_FOUND, INVALID_POINTER, READ_FAILED, NULL_POINTER

var MAX_HOPS = 8;
var MAX_SIZE = 4096;
var USER_MASK = (1n << 56n) - 1n;

function hex(v) {
    return (v < 0n ? "-0x" + (-v).toString(16) : "0x" + v.toString(16));
}

function parseOffset(value, label) {
    if (typeof value === "number") {
        if (!Number.isSafeInteger(value)) throw new Error(label + " must be an integer");
        return BigInt(value);
    }
    var text = String(value === undefined || value === null ? "" : value).trim();
    if (!text) throw new Error(label + " cannot be empty");
    var neg = text.charAt(0) === "-";
    var body = (neg || text.charAt(0) === "+") ? text.slice(1).trim() : text;
    var parsed = /^0x[0-9a-f]+$/i.test(body) || /^[0-9]+$/.test(body) ? BigInt(body) : null;
    if (parsed === null) throw new Error(label + " must be an integer or hex offset: " + value);
    return neg ? -parsed : parsed;
}

// A pointer as stored, and the address it means after dropping a TBI/MTE tag.
function untag(raw, strip) {
    var top = raw >> 56n;
    if (strip && raw !== 0n && top !== 0n && top !== 0xffn) {
        var low = raw & USER_MASK;
        if (low !== 0n && (low >> 48n) === 0n) return { pointer: low, stripped: true };
    }
    return { pointer: raw, stripped: false };
}

function u64le(bytes, at) {
    var v = 0n;
    for (var i = 7; i >= 0; i--) v = (v << 8n) | BigInt(bytes[at + i]);
    return v;
}

// cfg: the config message; mem: {module(name) -> {name, path, base: BigInt}|null, read(addr: BigInt, size) -> Uint8Array}.
// read throws on an unreadable address and may return fewer bytes than asked.
function walk(cfg, mem) {
    var hops = [];
    var start;
    var current;
    var size, offsets, strip;
    try {
        size = cfg.SIZE === undefined ? 64 : Number(cfg.SIZE);
        if (!Number.isSafeInteger(size) || size < 1 || size > MAX_SIZE) throw new Error("SIZE must be an integer between 1 and " + MAX_SIZE);
        var raw = cfg.OFFSETS === undefined || cfg.OFFSETS === null ? [] : cfg.OFFSETS;
        if (typeof raw === "string") raw = raw.split(",").filter(function (s) { return s.trim(); });
        if (!Array.isArray(raw)) throw new Error("OFFSETS must be a list");
        if (raw.length > MAX_HOPS) throw new Error("OFFSETS supports at most " + MAX_HOPS + " hops");
        offsets = raw.map(function (v, i) { return parseOffset(v, "OFFSETS[" + i + "]"); });
        strip = String(cfg.STRIP_TAGS === undefined ? "true" : cfg.STRIP_TAGS) !== "false";
        var addrText = cfg.ADDR === undefined || cfg.ADDR === null ? "" : String(cfg.ADDR).trim();
        var plus = addrText ? /^([^+\s]+)\s*\+\s*([+-]?(?:0x[0-9a-f]+|[0-9]+))$/i.exec(addrText) : null;
        if (plus || (cfg.MODULE && cfg.OFFSET !== undefined && cfg.OFFSET !== null)) {
            var name = plus ? plus[1] : String(cfg.MODULE);
            var rel = parseOffset(plus ? plus[2] : cfg.OFFSET, "OFFSET");
            var mod = mem.module(name);
            if (!mod) return { type: "ptr_walk", ok: false, code: "MODULE_NOT_FOUND", error: "module not loaded: " + name, hops: hops };
            current = mod.base + rel;
            if (current <= 0n) throw new Error("resolved address out of range: " + hex(current));
            start = { module: mod.name, path: mod.path, base: hex(mod.base), offset: hex(rel), address: hex(current) };
        } else if (addrText) {
            current = parseOffset(addrText, "ADDR");
            if (current <= 0n) throw new Error("ADDR must be positive: " + addrText);
            start = { address: hex(current) };
        } else {
            throw new Error("give MODULE and OFFSET, or ADDR");
        }
    } catch (e) {
        return { type: "ptr_walk", ok: false, code: "BAD_CONFIG", error: String(e.message || e), hops: hops };
    }

    function fail(code, error, extra) {
        var out = { type: "ptr_walk", ok: false, code: code, error: error, start: start, hops: hops };
        for (var k in extra) out[k] = extra[k];
        return out;
    }

    for (var i = 0; i < offsets.length; i++) {
        var at = current + offsets[i];
        if (at <= 0n) return fail("INVALID_POINTER", "hop " + i + " computed a non-positive address", { stopped_at_hop: i });
        var word;
        try {
            word = mem.read(at, 8);
        } catch (e) {
            return fail("READ_FAILED", "hop " + i + " read failed at " + hex(at) + ": " + String(e.message || e), { stopped_at_hop: i });
        }
        if (word.length < 8) return fail("READ_FAILED", "hop " + i + " at " + hex(at) + " returned " + word.length + " bytes", { stopped_at_hop: i });
        var rawPtr = u64le(word, 0);
        var t = untag(rawPtr, strip);
        hops.push({ hop: i, offset: hex(offsets[i]), read_address: hex(at), raw: hex(rawPtr), pointer: hex(t.pointer), tag_stripped: t.stripped });
        if (t.pointer === 0n) return fail("NULL_POINTER", "hop " + i + " at " + hex(at) + " holds NULL", { stopped_at_hop: i });
        current = t.pointer;
    }

    var buf;
    try {
        buf = mem.read(current, size);
    } catch (e) {
        return fail("READ_FAILED", "final read failed at " + hex(current) + ": " + String(e.message || e), { final_address: hex(current) });
    }
    var hx = [];
    var ascii = "";
    for (var k = 0; k < buf.length; k++) {
        hx.push(("0" + buf[k].toString(16)).slice(-2));
        ascii += buf[k] >= 32 && buf[k] < 127 ? String.fromCharCode(buf[k]) : ".";
    }
    var out = { type: "ptr_walk", ok: true, start: start, hops: hops, final_address: hex(current), requested: size,
                bytes_read: buf.length, short_read: buf.length < size, hex: hx.join(" "), ascii: ascii };
    if (buf.length >= 4) out.u32 = (buf[0] | (buf[1] << 8) | (buf[2] << 16) | (buf[3] << 24)) >>> 0;
    if (buf.length >= 8) {
        var v = u64le(buf, 0);
        out.u64 = v.toString(10);
        out.u64_hex = hex(v);
    }
    var end = 0;
    while (end < buf.length && end < 128 && buf[end] !== 0) end++;
    var printable = end > 0;
    for (var c = 0; c < end; c++) if (buf[c] < 32 || buf[c] >= 127) { printable = false; break; }
    if (printable) out.cstring = ascii.slice(0, end);
    return out;
}

// Frida glue: modules from the live map, reads that stop at the first unreadable page.
function fridaMemory() {
    return {
        module: function (name) {
            var m = null;
            try { m = Process.findModuleByName(name); } catch (e) {}
            if (!m) {
                var mods = Process.enumerateModules();
                for (var i = 0; i < mods.length; i++) if (mods[i].path === name) { m = mods[i]; break; }
            }
            return m ? { name: m.name, path: m.path, base: BigInt(m.base.toString()) } : null;
        },
        read: function (addr, size) {
            var p = ptr("0x" + addr.toString(16));
            try {
                return new Uint8Array(p.readByteArray(size));
            } catch (e) {
                // a window that runs into an unmapped page: keep the readable part
                var range = Process.findRangeByAddress(p);
                if (!range) throw e;
                var left = range.base.add(range.size).sub(p).toNumber();
                if (left <= 0 || left >= size) throw e;
                return new Uint8Array(p.readByteArray(left));
            }
        },
    };
}

function _onConfig(message) {
    var c = (message && (message.payload || message.args)) || message || {};
    try {
        send(walk(c, fridaMemory()));
    } catch (e) {
        send({ type: "ptr_walk", ok: false, code: "EXCEPTION", error: String(e) });
    }
    recv("config", _onConfig);
}
recv("config", _onConfig);
