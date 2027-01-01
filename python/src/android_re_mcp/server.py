"""
server.py — MCP server factory: registers all tools, resources, and prompts.

All handler implementations live in android_re_mcp/handlers/*.
Tool logic is intentionally thin here; this file only wires registration.

Dispatch is non-blocking (F-PY-4): sync handlers run on worker threads via
module-level _run_tool; handler classes that hold process/session state
flag themselves with _SERIALIZE and get a dedicated single-worker pool.
hermes_decode has its own handler/executor so long decompiles never share
DeviceHandler's device-tool queue.
"""

from __future__ import annotations

import asyncio
import atexit
import contextvars
import hmac
import inspect
import ipaddress
import json
import logging
import weakref
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Callable

import jsonschema
from mcp.server import NotificationOptions, Server, ServerRequestContext
from mcp.server.subscriptions import InMemorySubscriptionBus, ListenHandler, ToolsListChanged
from mcp.shared.exceptions import MCPError
from mcp.types import (
    INVALID_PARAMS,
    CallToolRequestParams,
    CallToolResult,
    DiscoverResult,
    GetPromptRequestParams,
    GetPromptResult,
    ListPromptsResult,
    ListResourcesResult,
    ListToolsResult,
    PaginatedRequestParams,
    Prompt,
    PromptArgument,
    PromptMessage,
    ReadResourceRequestParams,
    ReadResourceResult,
    RequestParams,
    Resource,
    TextContent,
    TextResourceContents,
    Tool,
    ToolAnnotations,
)
from mcp_types.version import MODERN_PROTOCOL_VERSIONS

from android_re_mcp import __version__, guard
from android_re_mcp.config import config_permission_warning, config_problem
from android_re_mcp.handlers.device import DeviceHandler, HermesHandler
from android_re_mcp.handlers.device_extra import DeviceExtraHandler
from android_re_mcp.handlers.dynamic import DynamicHandler
from android_re_mcp.handlers.frida_server import FridaServerHandler
from android_re_mcp.handlers.flutter import FlutterHandler
from android_re_mcp.handlers.memory import MemoryHandler
from android_re_mcp.handlers.native import NativeHandler
from android_re_mcp.handlers.network import NetworkHandler
from android_re_mcp.handlers.proxypin import ProxyPinHandler
from android_re_mcp.handlers.patcher import PatcherHandler
from android_re_mcp.handlers.apkeditor import ApkEditorHandler
from android_re_mcp.handlers.appdata import AppDataHandler
from android_re_mcp.handlers.crashlog import CrashLogHandler
from android_re_mcp.handlers.mapping import MappingHandler
from android_re_mcp.handlers.jni import JniHandler
from android_re_mcp.handlers.rasp import RaspHandler
from android_re_mcp.handlers.signing import SigningHandler
from android_re_mcp.handlers.apkdiff import ApkDiffHandler
from android_re_mcp.handlers.findings import FindingsHandler
from android_re_mcp.handlers.framework_strings import FrameworkStringsHandler
from android_re_mcp.handlers.runtime import RuntimeMonitorHandler
from android_re_mcp.handlers.supplychain import SupplyChainHandler
from android_re_mcp.handlers.content import ContentHandler
from android_re_mcp.handlers.crypto_evidence import CryptoEvidenceHandler
from android_re_mcp.handlers.sweep import SweepHandler
from android_re_mcp.handlers.apkops import ApkOpsHandler
from android_re_mcp.handlers.apiextractor import ApiExtractorHandler
from android_re_mcp.handlers.dex import DexHandler
from android_re_mcp.handlers.googleservices import GoogleServicesHandler
from android_re_mcp.handlers.sosec import SoSecHandler
from android_re_mcp.handlers.static import StaticHandler
from android_re_mcp.setup.check_tools import check_all_tools
from android_re_mcp.setup.install_tool import install_tool as _install_tool

logger = logging.getLogger(__name__)

KNOWLEDGE_DIR = Path(__file__).parent / "knowledge"

# ---------------------------------------------------------------------------
# Tool schema definitions
# ---------------------------------------------------------------------------

TOOL_SCHEMAS: list[dict] = [
    # ── Static analysis ────────────────────────────────────────────────────
    {
        "name": "apk_decompile",
        "description": "Decompile an APK using apktool (smali + resources).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "apk_path": {"type": "string", "description": "Absolute path to the APK"},
                "mode": {
                    "type": "string",
                    "enum": ["full", "resources_only", "smali_only"],
                    "default": "full",
                },
            },
            "required": ["apk_path"],
        },
        "annotations": {
            "readOnlyHint": False,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": False,
        },
    },
    {
        "name": "apk_decompile_java",
        "description": (
            "Decompile APK to Java source using jadx (engine: jadx). When "
            "jadx is unavailable the call degrades to apktool instead of "
            "failing: status stays ok with engine \"apktool\" and the out_dir "
            "holds smali, not Java source."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "apk_path": {"type": "string", "description": "Absolute path to the APK"},
            },
            "required": ["apk_path"],
        },
        "annotations": {
            "readOnlyHint": False,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": False,
        },
    },
    {
        "name": "apk_identify",
        "description": "Identify packers, obfuscators, and anti-tamper using apkid.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "apk_path": {"type": "string"},
            },
            "required": ["apk_path"],
        },
        "annotations": {
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": False,
        },
    },
    {
        "name": "apk_scan_secrets",
        "description": "Scan for hardcoded secrets and API keys using apkleaks.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "apk_path": {"type": "string"},
            },
            "required": ["apk_path"],
        },
        "annotations": {
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": False,
        },
    },
    {
        "name": "asset_scan",
        "description": (
            "Inventory the payload-shaped entries of an APK: everything under assets/ "
            "and res/raw/ and odd top-level files. Per entry: size, compression, "
            "Shannon entropy over the first 1 MiB of its content, the type from its "
            "magic (dex, cdex, ELF, zip, SQLite, archives, Hermes and Lua bytecode, "
            "media and fonts), and other formats' magics found inside it. Lists "
            "code_payloads, disguised entries (code or an archive behind a media, font "
            "or text extension) and likely_encrypted_payload (entropy > 7.9 bits/byte, "
            "over 64 KiB, no known magic; compressed media looks the same). Reads from "
            "the zip, never extracts."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "apk_path": {"type": "string"},
                "prefix": {"type": "string",
                           "description": "Only entries whose path starts with this (e.g. assets/)"},
            },
            "required": ["apk_path"],
        },
        "annotations": {
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": False,
        },
    },
    {
        "name": "apk_analyze_full",
        "description": (
            "Orchestrate all static tools: returns framework detected, "
            "protection tier, and top findings."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "apk_path": {"type": "string"},
            },
            "required": ["apk_path"],
        },
        "annotations": {
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": False,
        },
    },
    {
        "name": "apk_diff",
        "description": (
            "Diff two builds of the same app: identity/SDK levels, security "
            "flags, permission and exported-component deltas, native-library "
            "changes (sha256), optional secret deltas, archive inventory."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "old_path": {"type": "string", "description": "Absolute path to the older APK"},
                "new_path": {"type": "string", "description": "Absolute path to the newer APK"},
                "skip_secrets": {
                    "type": "boolean",
                    "description": "Skip the (slower) secret-scan diff; default false",
                },
            },
            "required": ["old_path", "new_path"],
        },
        "annotations": {
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": False,
        },
    },
    {
        "name": "android_api_extractor",
        "description": (
            "Extract API surface from smali: Retrofit HTTP annotations, "
            "const-string URLs (deduplicated, host-grouped) and OkHttp3 "
            "client-field declarations (detected fields, not URLs). "
            "Decompiles with apktool when given apk_path; or reads an "
            "existing smali_dir. output_format=txt or postman."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "apk_path": {"type": "string", "description": "Absolute path to the APK (decompiled with apktool)"},
                "smali_dir": {
                    "type": "string",
                    "description": "Absolute path to an existing apktool decompile (skips the apktool step)",
                },
                "output_format": {
                    "type": "string",
                    "enum": ["txt", "postman"],
                    "description": "Structured endpoint list, or a ready-to-import Postman v2.1 collection (default txt)",
                },
            },
        },
        "annotations": {
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": False,
        },
    },
    {
        "name": "android_google_services",
        "description": (
            "Extract Google/Firebase config from an APK: parses "
            "google-services.json when bundled, then either the ten known "
            "Google keys from res/values/strings.xml (with smali_dir) or a "
            "Google-pattern scan of resources.arsc."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "apk_path": {"type": "string", "description": "Absolute path to the APK"},
                "smali_dir": {
                    "type": "string",
                    "description": "Absolute path to an apktool decompile — enables structured strings.xml parsing instead of the resources.arsc scan",
                },
            },
            "required": ["apk_path"],
        },
        "annotations": {
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": False,
        },
    },
    {
        "name": "quark_scan",
        "description": (
            "Run quark-engine behaviour rules over an APK and return scored "
            "behaviour matches (e.g. 'send SMS', 'load dex from external "
            "source'). Needs the rule set downloaded once via `freshquark`."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "apk_path": {"type": "string"},
                "keywords": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": "Only run rules whose crime/label contains one of these (case-insensitive).",
                },
                "min_score": {
                    "type": "integer",
                    "minimum": 0,
                    "maximum": 5,
                    "description": "Skip rules whose base score is below this (0 = no filter).",
                },
                "max_results": {
                    "type": "integer",
                    "description": "Cap on returned behaviour matches (default 10).",
                },
                "rules_dir": {
                    "type": "string",
                    "description": "Optional directory of quark rule JSONs (default: freshquark's ~/.quark-engine/quark-rules).",
                },
            },
            "required": ["apk_path"],
        },
        "annotations": {
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": False,
        },
    },
    {
        "name": "manifest_parse",
        "description": "Parse AndroidManifest.xml — exported components, permissions, risk flags.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "apk_path": {"type": "string"},
                "categorize_permissions": {
                    "type": "boolean",
                    "description": "Also return a dangerous/normal permission split with per-permission reasons and a risk summary (npm permissions-checker port)",
                },
                "include_nsc": {
                    "type": "boolean",
                    "description": (
                        "Also read the declared network security config (the file the manifest's "
                        "reference resolves to): cleartext, user-CA trust, debug overrides, pin sets "
                        "and expired pins"
                    ),
                },
                "include_surface": {
                    "type": "boolean",
                    "description": (
                        "Also return the attack surface: deep links per component (intent filters with "
                        "their <data>, BROWSABLE, autoVerify), custom <permission>s, <queries>, sharedUserId, "
                        "testOnly, requestLegacyExternalStorage, launchMode and taskAffinity, "
                        "foregroundServiceType, <profileable android:shell> and directBootAware"
                    ),
                },
            },
            "required": ["apk_path"],
        },
        "annotations": {
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": False,
        },
    },
    {
        "name": "search_strings",
        "description": (
            "ripgrep search across a decompiled output directory. Matches "
            "are capped per call (ANDROID_RE_MCP_MAX_OUTPUT_LINES, default "
            "200) with the honest total preserved — narrow the pattern for "
            "full detail. In a binary file (a line holding NUL bytes) each "
            "occurrence is its own match: the NUL-delimited string around it "
            "and its byte offset."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "path": {"type": "string", "description": "Directory or file to search"},
                "pattern": {"type": "string", "description": "Search pattern (regex supported)"},
            },
            "required": ["path", "pattern"],
        },
        "annotations": {
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": False,
        },
    },
    # ── Dynamic instrumentation ────────────────────────────────────────────
    {
        "name": "frida_spawn",
        "description": "Spawn an app with Frida attached and inject a script.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "package": {"type": "string"},
                "script": {"type": "string", "description": "Frida JS script content"},
                "serial": {"type": "string", "description": "Device serial for the USB fallback, needed when more than one device is connected (a configured or stealth endpoint that answers is used first)"},
                "config": {
                    "type": "object",
                    "description": "Posted as {'type':'config',…} after load (scripts using recv('config')).",
                },
            },
            "required": ["package"],
        },
        "annotations": {
            "readOnlyHint": False,
            "destructiveHint": False,
            "idempotentHint": False,
            "openWorldHint": False,
        },
    },
    {
        "name": "frida_attach",
        "description": "Attach Frida to a running process.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "package": {"type": "string"},
                "script": {"type": "string", "description": "Optional script to load right after attach"},
                "serial": {"type": "string", "description": "Device serial for the USB fallback, needed when more than one device is connected (a configured or stealth endpoint that answers is used first)"},
                "config": {
                    "type": "object",
                    "description": "Posted as {'type':'config',…} after load (scripts using recv('config')).",
                },
            },
            "required": ["package"],
        },
        "annotations": {
            "readOnlyHint": False,
            "destructiveHint": False,
            "idempotentHint": False,
            "openWorldHint": False,
        },
    },
    {
        "name": "frida_inject",
        "description": "Inject a Frida JS script into the currently attached session.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "script": {"type": "string"},
                "config": {
                    "type": "object",
                    "description": "Posted as {'type':'config',…} after load (scripts using recv('config')).",
                },
            },
            "required": ["script"],
        },
        "annotations": {
            "readOnlyHint": False,
            "destructiveHint": False,
            "idempotentHint": False,
            "openWorldHint": False,
        },
    },
    {
        "name": "oracle",
        "description": (
            "Find which inputs move an attached app's Java method output. record calls class_name.method "
            "with args and keeps a template watching extract; replay re-calls it with patches; diff runs "
            "one replay per variant and names sensitive and insensitive input paths; stability repeats it "
            "to expose hidden state; list and drop manage templates. Calls run on their own thread and "
            "time out without stalling the session. byte[] is {'$bytesHex':'..'}, typed Object elements "
            "{'$long':n} and friends, other objects null. Templates end with the Frida session."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "action": {"type": "string", "enum": ["record", "replay", "diff", "stability", "list", "drop"]},
                "class_name": {"type": "string", "description": "record: the class."},
                "method": {"type": "string", "description": "record: the method."},
                "params": {"type": "string", "description": "record: overload, e.g. 'int,byte[]' ('' = none)."},
                "field": {"type": "string", "description": "record: static field holding an instance method's receiver."},
                "args": {"type": "array", "items": {"type": ["string", "number", "boolean", "object", "array", "null"]},
                         "description": "record: arguments as JSON."},
                "extract": {"type": "string", "description": "record: value to watch (default 'result', e.g. 'result[0].b5')."},
                "id": {"type": "integer", "description": "The template (drop without id drops all)."},
                "patches": {"type": "array", "maxItems": 64, "items": {"type": "object", "properties": {
                    "path": {"type": "string", "description": "Path into args, e.g. '[1][0].$bytesHex'."},
                    "value": {"type": ["string", "number", "boolean", "object", "array", "null"]}}, "required": ["path"]}},
                "variants": {"type": "array", "maxItems": 32, "items": {"type": "object", "properties": {
                    "label": {"type": "string"},
                    "patches": {"type": "array", "maxItems": 64, "items": {"type": "object"}, "description": "Like patches; one patch per variant counts."}}}},
                "repeat": {"type": "integer", "description": "stability: runs, 1-8 (default 3)."},
                "timeout_ms": {"type": "integer", "minimum": 100, "maximum": 120000, "description": "Per call (default 20000)."},
            },
            "required": ["action"],
        },
        "annotations": {
            "readOnlyHint": False,
            "destructiveHint": True,
            "idempotentHint": False,
            "openWorldHint": False,
        },
    },
    {
        "name": "java_inspect",
        "description": (
            "Look at Java state in the attached app: enum lists a class's constructors, methods, fields, "
            "superclass and interfaces; get reads a field and set writes one (final fields are refused; "
            "the reply has before and after); invoke calls a no-argument method. target_field and method "
            "act on class_name's statics, or with field on the object a static field holds. Values use the "
            "oracle tool's JSON forms. After AndroidDecryptHub's java_inspect."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "action": {"type": "string", "enum": ["enum", "get", "set", "invoke"]},
                "class_name": {"type": "string"},
                "field": {"type": "string", "description": "A static field of class_name whose object to act on."},
                "target_field": {"type": "string", "description": "get, set: the field to read or write."},
                "method": {"type": "string", "description": "invoke: a no-argument method."},
                "value": {"type": ["string", "number", "integer", "boolean", "object", "array", "null"], "description": "set: the new value (JSON)."},
                "timeout_ms": {"type": "integer", "minimum": 100, "maximum": 120000, "description": "invoke (default 20000)."},
            },
            "required": ["action", "class_name"],
        },
        "annotations": {
            "readOnlyHint": False,
            "destructiveHint": True,
            "idempotentHint": False,
            "openWorldHint": False,
        },
    },
    {
        "name": "module_dump",
        "description": (
            "Dump every mapping of one native library loaded in a running app, with a manifest "
            "(addresses, permissions, file offsets, what each region is), for so_reconstruct; anonymous_elf lists code a loader decrypted into anonymous memory, which address then dumps. method proc reads "
            "/proc/<pid>/mem as root without Frida, which apps that kill themselves under Frida "
            "do not see; method frida reads it through the attached session."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "package": {"type": "string"},
                "module": {"type": "string", "description": "Library file name, e.g. libfoo.so"},
                "address": {"type": "string", "description": "Instead of module: hex address in an image "
                            "loaded without a file (see anonymous_elf); method proc"},
                "method": {"type": "string", "enum": ["proc", "frida"], "default": "proc"},
                "max_mb": {"type": "integer", "minimum": 1, "maximum": 512, "default": 256},
                "serial": {"type": "string"},
            },
            "required": ["package"],
        },
        "annotations": {
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": False,
            "openWorldHint": False,
        },
    },
    {
        "name": "so_reconstruct",
        "description": (
            "Rebuild a loadable ELF from a module_dump manifest: each segment's bytes as they are in "
            "memory, so a library decrypted at runtime can be disassembled. File offsets equal virtual "
            "addresses and section headers are dropped; gaps lists bytes the dump lacked."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "manifest_path": {"type": "string"},
                "output_path": {"type": "string"},
            },
            "required": ["manifest_path"],
        },
        "annotations": {
            "readOnlyHint": False,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": False,
        },
    },
    {
        "name": "unpack_runtime",
        "description": (
            "Dump the dex files a packed app decrypts at runtime, in one call: spawns package with the "
            "dex_dump hooks (nothing written in the app's data folder), waits wait_seconds (default 20) "
            "while ART opens dex buffers, then keeps one copy per sha256 under the data dir, reads each "
            "with dexfile-cli (version, classes, methods) and flags packer carriers (no classes, or more "
            "than 1 MiB per class). Reports real_count, carrier_count, truncated dumps (max_dex_bytes, "
            "default 128 MiB) and the limits of the method. Needs a Frida server that can spawn (root). "
            "After AndroidDecryptHub's unpack. Run asset_scan first to see the encrypted "
            "payloads the APK ships."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "package": {"type": "string"},
                "serial": {"type": "string"},
                "wait_seconds": {"type": "integer", "minimum": 3, "maximum": 180},
                "max_dex_bytes": {"type": "integer", "minimum": 1048576, "maximum": 536870912},
            },
            "required": ["package"],
        },
        "annotations": {
            "readOnlyHint": False,
            "destructiveHint": False,
            "idempotentHint": False,
            "openWorldHint": False,
        },
    },
    {
        "name": "frida_read_output",
        "description": (
            "Drain buffered output from the active Frida session. Capped "
            "per call (ANDROID_RE_MCP_MAX_OUTPUT_LINES, default 200); "
            "excess stays buffered for the next call."
        ),
        "inputSchema": {"type": "object", "properties": {}},
        "annotations": {
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": False,
        },
    },
    {
        "name": "frida_detach",
        "description": "Detach the current Frida session.",
        "inputSchema": {"type": "object", "properties": {}},
        "annotations": {
            "readOnlyHint": False,
            "destructiveHint": False,
            "idempotentHint": False,
            "openWorldHint": False,
        },
    },
    {
        "name": "frida_status",
        "description": (
            "No-op read: frida version, connected devices, frida-server "
            "responsiveness, and the current session state (package, "
            "script loaded, queued messages). Chain 'status → decide "
            "attach vs spawn'."
        ),
        "inputSchema": {"type": "object", "properties": {
            "serial": {"type": "string", "description": "Device serial for the USB fallback, needed when more than one device is connected (a configured or stealth endpoint that answers is used first)"},
        }},
        "annotations": {
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": False,
        },
    },
    {
        "name": "objection_run",
        "description": "Run an objection command against a package.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "package": {"type": "string"},
                "command": {"type": "string"},
                "serial": {"type": "string", "description": "Device serial (objection -S), needed when more than one device is connected; a configured endpoint is used first"},
            },
            "required": ["package", "command"],
        },
        "annotations": {
            "readOnlyHint": False,
            "destructiveHint": False,
            "idempotentHint": False,
            "openWorldHint": False,
        },
    },
    # ── Frida script library ───────────────────────────────────────────────
    {
        "name": "frida_list_scripts",
        "description": (
            "List built-in Frida JS scripts. Optional category filter.\n"
            "Categories: ssl_pinning, root_detection, frida_detection, "
            "crypto, memory, hooks, storage, network, dump, ipc, webview, detection"
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "category": {
                    "type": "string",
                    "description": "Filter by category (optional)",
                },
            },
        },
        "annotations": {
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": False,
        },
    },
    {
        "name": "frida_get_script",
        "description": "Retrieve the JS source of a named built-in Frida script.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "name": {"type": "string", "description": "Script name from frida_list_scripts"},
            },
            "required": ["name"],
        },
        "annotations": {
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": False,
        },
    },
    {
        "name": "frida_run_script",
        "description": (
            "Spawn a package and inject a named built-in script in one call.\n"
            "Use frida_list_scripts first to find the script_name."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "package": {"type": "string"},
                "script_name": {"type": "string", "description": "Name from frida_list_scripts"},
                "serial": {"type": "string", "description": "Device serial for the USB fallback, needed when more than one device is connected (a configured or stealth endpoint that answers is used first)"},
                "config": {
                    "type": "object",
                    "description": "Posted as {'type':'config',…} after load (E-PY-6 protocol; shipped scripts re-scan on receipt).",
                },
            },
            "required": ["package", "script_name"],
        },
        "annotations": {
            "readOnlyHint": False,
            "destructiveHint": False,
            "idempotentHint": False,
            "openWorldHint": False,
        },
    },
    # ── Hluda / anti-detection spawn ──────────────────────────────────────
    {
        "name": "frida_spawn_hluda",
        "description": (
            "Spawn via hluda (StrongR-Frida) server which renames Frida internals,\n"
            "defeating port-scan and module-name RASP detection.\n"
            "Requires hluda frida-server pushed to device (use frida_server_push with hluda=true)."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "package": {"type": "string"},
                "script": {"type": "string", "description": "Frida JS script (optional)"},
                "serial": {"type": "string", "description": "Device serial for the USB fallback, needed when more than one device is connected (a configured or stealth endpoint that answers is used first)"},
                "port": {"type": "integer", "default": 27043, "description": "hluda listen port"},
                "config": {
                    "type": "object",
                    "description": "Posted to the script as a {'type':'config', ...} "
                                   "message right after load (E-PY-6); shipped scripts "
                                   "re-scan on receipt, scripts that never recv are "
                                   "unaffected. Optional.",
                },
            },
            "required": ["package"],
        },
        "annotations": {
            "readOnlyHint": False,
            "destructiveHint": False,
            "idempotentHint": False,
            "openWorldHint": False,
        },
    },
    {
        "name": "frida_server_push",
        "description": (
            "Find a local frida-server binary matching the installed frida-tools version\n"
            "and push it to the device via adb. Defaults to the stealth name/port\n"
            "(`msgsvc` on 31337, which the returned root start command uses); pass\n"
            "remote_path for a stock install. Supports the hluda variant."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "abi": {
                    "type": "string",
                    "enum": ["arm64", "arm", "x86_64", "x86", "arm64-v8a", "armeabi-v7a"],
                    "default": "arm64",
                },
                "hluda": {
                    "type": "boolean",
                    "default": False,
                    "description": "Look for hluda binary instead of stock frida-server",
                },
                "remote_path": {
                    "type": "string",
                    "description": "Device path (default: /data/local/tmp/msgsvc, or "
                                   "/data/local/tmp/hluda-server with hluda=true)",
                },
                "serial": {
                    "type": "string",
                    "description": "Target device serial (adb -s); required when several devices are attached",
                },
            },
        },
        "annotations": {
            "readOnlyHint": False,
            "destructiveHint": True,
            "idempotentHint": False,
            "openWorldHint": False,
        },
    },
    {
        "name": "frida_server",
        "description": (
            "Start, stop or check the device's frida-server. start runs the pushed server\n"
            "(default the stealth /data/local/tmp/msgsvc) as root bound to 127.0.0.1:<port>\n"
            "(default 31337), adds adb forward tcp:<port> only when none serves the port, waits\n"
            "until Frida answers, and reports the server and host frida versions. It refuses when\n"
            "something already listens on the port. stop kills only the pid start recorded (force\n"
            "stops the server found on the port) and removes only the forward start added. status\n"
            "changes nothing: listener, pid, versions, forwards."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "action": {
                    "type": "string",
                    "enum": ["start", "stop", "status"],
                    "default": "status",
                },
                "remote_path": {
                    "type": "string",
                    "description": "Server binary on the device (default /data/local/tmp/msgsvc, where frida_server_push puts it)",
                },
                "port": {
                    "type": "integer",
                    "minimum": 1024,
                    "maximum": 65535,
                    "default": 31337,
                    "description": "Device port the server binds on 127.0.0.1, forwarded to the same host port",
                },
                "force": {
                    "type": "boolean",
                    "default": False,
                    "description": "stop: stop the frida-server listening on the port even if this server did not start it",
                },
                "serial": {
                    "type": "string",
                    "description": "Target device serial (adb -s); required when several devices are attached",
                },
            },
        },
        "annotations": {
            "readOnlyHint": False,
            "destructiveHint": True,
            "idempotentHint": False,
            "openWorldHint": False,
        },
    },
    # ── Memory operations ─────────────────────────────────────────────────
    {
        "name": "frida_memdump",
        "description": (
            "Dump all rw- memory regions from the running process to disk.\n"
            "Requires an active Frida session (call frida_attach first)."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "package": {"type": "string", "description": "Package name (used for output folder)"},
                "output_dir": {"type": "string", "description": "Local path to dump to (optional)"},
                "max_range_mb": {
                    "type": "integer",
                    "default": 32,
                    "minimum": 1,
                    "maximum": 1024,
                    "description": "rw- ranges larger than this many MB are skipped — "
                                   "reading a multi-GB GPU/ashmem mapping into the target "
                                   "triggers the low-memory killer and drops the session "
                                   "(default 32; clamped to 1–1024, non-integer → 32)",
                },
            },
        },
        "annotations": {
            "readOnlyHint": False,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": False,
        },
    },
    {
        "name": "frida_find_bytes",
        "description": (
            "Search all rw- process memory for a UTF-8 string or hex byte pattern.\n"
            "Requires an active Frida session. Returns each match's address, protection and a 64-byte preview."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "search_string": {"type": "string", "description": "UTF-8 string to find"},
                "search_hex": {
                    "type": "string",
                    "description": "Hex bytes to find, e.g. 'deadbeef01020304'",
                },
                "max_results": {"type": "integer", "default": 20, "minimum": 1, "maximum": 100000},
            },
        },
        "annotations": {
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": False,
        },
    },
    # ── Native library analysis — Gap #1 + #8 ────────────────────────────
    {
        "name": "native_strings",
        "description": (
            "Extract printable strings from a .so file or all .so libs in an APK.\n"
            "Falls back to pure-Python extraction on Windows (no `strings` binary needed).\n"
            "Per-lib output is capped (ANDROID_RE_MCP_MAX_OUTPUT_LINES, default 200); "
            "total_strings stays honest and the hint names the narrowing knobs."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "so_path": {"type": "string", "description": "Path to a .so file"},
                "apk_path": {"type": "string", "description": "Path to APK (extracts all .so)"},
                "abi": {"type": "string", "default": "arm64-v8a"},
                "min_len": {"type": "integer", "default": 8, "minimum": 1, "maximum": 4096},
                "interesting_only": {"type": "boolean", "default": True,
                                     "description": "Filter to URLs, keys, long class names"},
            },
        },
        "annotations": {
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": False,
        },
    },
    {
        "name": "native_exports",
        "description": (
            "List exported symbols from a .so using readelf/nm.\n"
            "Falls back to pure ELF parser on Windows. Capped (ANDROID_RE_MCP_MAX_OUTPUT_LINES, default 200); total_exports stays the full count."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "so_path": {"type": "string"},
                "apk_path": {"type": "string"},
                "abi": {"type": "string", "default": "arm64-v8a"},
            },
        },
        "annotations": {
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": False,
        },
    },
    {
        "name": "native_disasm",
        "description": (
            "Disassemble a function or virtual address (VA) in a .so using radare2 (r2).\n"
            "Supports asm, graph, and pseudocode output modes (pseudocode uses the r2ghidra plugin, else radare2's simpler pdc)."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "so_path": {"type": "string"},
                "target": {"type": "string",
                           "description": "Symbol name or 0x<hex> virtual address (VA) to disassemble"},
                "n_instructions": {"type": "integer", "default": 32},
                "mode": {"type": "string", "enum": ["asm", "graph", "pseudocode"],
                         "default": "asm"},
            },
            "required": ["so_path", "target"],
        },
        "annotations": {
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": False,
        },
    },
    {
        "name": "il2cpp_dump",
        "description": (
            "Run Il2CppDumper on a Unity IL2CPP APK to recover class/method symbols.\n"
            "Extracts libil2cpp.so + global-metadata.dat then produces dump.cs + script.json. "
            "Needs a .NET 8 runtime. Default output folder: <apk folder>/il2cpp_out/<apk name>-<hash>; "
            "status ok means this run wrote a new dump.cs."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "apk_path": {"type": "string"},
                "abi": {"type": "string", "default": "arm64-v8a"},
                "output_dir": {"type": "string"},
            },
            "required": ["apk_path"],
        },
        "annotations": {
            "readOnlyHint": False,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": False,
        },
    },
    # ── Native ELF security & code search (E-PY-16) ───────────────────────
    {
        "name": "so_xrefs",
        "description": (
            "Find code references to an address in a .so file (or an APK's "
            "lib/<abi>) by a capstone scan: branch targets, x86_64 [rip+disp] "
            "operands, and arm64 adrp pages followed through add, add lsl #12 "
            "(also chained) and loads/stores within scan_ahead instructions "
            "(exact, or up to window bytes past the address with near: true); "
            "adrps of the page with no use in reach are listed in page_loads. Literal "
            "pools, GOT/PLT indirection and movz/movk-built constants are "
            "not followed; ARM32 is decoded in ARM mode only (no Thumb). Needs capstone ([native])."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "so_path": {"type": "string", "description": "Absolute path to a .so file"},
                "apk_path": {"type": "string", "description": "Absolute path to the APK (uses the largest lib/<abi>/*.so)"},
                "abi": {"type": "string", "default": "arm64-v8a"},
                "address": {"type": "string", "description": "Virtual address to look up (hex like 0x12340 or decimal)"},
                "scan_ahead": {
                    "type": "integer", "minimum": 1, "maximum": 16, "default": 4,
                    "description": "arm64: instructions after an adrp searched for the add/load/store that uses its page",
                },
                "window": {
                    "type": "integer", "minimum": 0, "maximum": 65536, "default": 0,
                    "description": "arm64: also report loads/stores landing up to this many bytes past the address (near: true); 0 is exact",
                },
            },
            "required": ["address"],
        },
        "annotations": {
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": False,
        },
    },
    {
        "name": "rop_gadgets",
        "description": (
            "Find ROP gadgets (runs ending in ret/bx/jmp-reg/call-reg) in a "
            ".so file or an APK's lib/<abi>, decoded with capstone. depth "
            "bounds the run (default 5, max 20), filter narrows by substring "
            "(the truncation hint names it). Needs capstone ([native])."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "so_path": {"type": "string", "description": "Absolute path to a .so file"},
                "apk_path": {"type": "string", "description": "Absolute path to the APK (uses the largest lib/<abi>/*.so)"},
                "abi": {"type": "string", "default": "arm64-v8a"},
                "depth": {"type": "integer", "default": 5, "description": "Max instructions before the terminator (1-20)"},
                "filter": {"type": "string", "description": "Only gadgets containing this substring (e.g. 'pop')"},
            },
        },
        "annotations": {
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": False,
        },
    },
    {
        "name": "elf_checksec",
        "description": (
            "checksec for an ELF binary: PIE, NX (PT_GNU_STACK), RELRO "
            "(PT_GNU_RELRO + BIND_NOW), stack canary and fortify symbols, "
            "RUNPATH/RPATH — pure Python, no capstone needed. page_size lists each "
            "PT_LOAD p_align and page_size_16k (64-bit libraries; 32-bit are exempt)."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "so_path": {"type": "string", "description": "Absolute path to a .so file"},
                "apk_path": {"type": "string", "description": "Absolute path to the APK (uses the largest lib/<abi>/*.so)"},
                "abi": {"type": "string", "default": "arm64-v8a"},
            },
        },
        "annotations": {
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": False,
        },
    },
    {
        "name": "native_initializers",
        "description": (
            "What a native library runs when it is loaded and unloaded, read from the "
            "dynamic segment as the loader reads it: DT_INIT, DT_PREINIT_ARRAY, "
            "DT_INIT_ARRAY, DT_FINI_ARRAY and DT_FINI, each entry as address, file "
            "offset and nearest symbol. Array slots that are zero on disk are resolved "
            "through the relocation that fills them (REL, RELA, RELR and Android's "
            "APS2 packed relocations), so packed loaders are read correctly. Also "
            "JNI_OnLoad/JNI_OnUnload presence and address. Pure Python."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "so_path": {"type": "string", "description": "Absolute path to a .so file"},
                "apk_path": {"type": "string", "description": "Absolute path to the APK (uses the largest lib/<abi>/*.so)"},
                "abi": {"type": "string", "default": "arm64-v8a"},
            },
        },
        "annotations": {
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": False,
        },
    },
    {
        "name": "native_crypto_constants",
        "description": (
            "Locate known crypto constant tables inside a .so (or an APK's "
            "lib/<abi>): AES s-box/inverse, SHA-256/SHA-512 IVs, SHA-1/MD5 "
            "magic, MD5 T-table, CRC-32 table, TEA/XTEA delta, Base64 "
            "alphabets, Blowfish P-array. Pure Python; hits carry file "
            "offset and virtual address when resolvable. variants=true adds "
            "a structural scan that says whether MD5, SHA-1, SHA-256 and AES "
            "are standard or perturbed and finds custom base64 alphabets."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "so_path": {"type": "string", "description": "Absolute path to a .so file"},
                "apk_path": {"type": "string", "description": "Absolute path to the APK (uses the largest lib/<abi>/*.so)"},
                "abi": {"type": "string", "default": "arm64-v8a"},
                "variants": {
                    "type": "boolean",
                    "default": False,
                    "description": "Add variants {families, alphabets, limits}: standard vs perturbed implementations and base64-shaped alphabets",
                },
            },
        },
        "annotations": {
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": False,
        },
    },
    {
        "name": "syscall_lookup",
        "description": (
            "arm64/x86_64 syscall number ↔ name table (bundled from Linux "
            "kernel headers). Pass number for the exact name, or name for a "
            "substring search. Pure Python, no capstone needed."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "arch": {"type": "string", "enum": ["arm64", "x86_64"], "default": "arm64"},
                "number": {"type": "integer", "description": "Exact lookup by syscall number"},
                "name": {"type": "string", "description": "Substring search by name (e.g. 'openat')"},
            },
        },
        "annotations": {
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": False,
        },
    },
    {
        "name": "native_detect_imports",
        "description": (
            "Which native libraries import what detection code leans on: ptrace, access/faccessat, "
            "__system_property_get/__system_property_read_callback and dlopen/android_dlopen_ext, read "
            "from each library's dynamic symbol table, with its DT_NEEDED list. so_path for one library, "
            "or apk_path for every lib/<abi>/*.so; libraries whose dynamic symbols cannot be read are "
            "listed in skipped_packed. Pure Python (pyelftools)."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "so_path": {"type": "string", "description": "Absolute path to a .so file"},
                "apk_path": {"type": "string", "description": "Absolute path to the APK (every lib/<abi>/*.so)"},
                "abi": {"type": "string", "default": "arm64-v8a"},
            },
        },
        "annotations": {
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": False,
        },
    },
    {
        "name": "native_svc_scan",
        "description": (
            "Find direct syscalls in an arm64 .so (or an APK's lib/arm64-v8a): every aligned "
            "svc #0 in executable segments, with file offset, VA and the syscall number and name "
            "when a movz x8/w8 sets it nearby. Direct syscalls bypass libc and GOT/PLT hooks. "
            "Pure Python; arm64 only."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "so_path": {"type": "string", "description": "Absolute path to a .so file"},
                "apk_path": {"type": "string", "description": "Absolute path to the APK (uses the largest lib/<abi>/*.so)"},
                "abi": {"type": "string", "default": "arm64-v8a"},
            },
        },
        "annotations": {
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": False,
        },
    },
    {
        "name": "native_map_address",
        "description": (
            "Map a virtual address ↔ file offset in a .so via its PT_LOAD "
            "segments (both directions, file-backed bytes only), with the covering segment's type/"
            "flags and whether the address sits in executable memory. "
            "BSS/zero-fill addresses (no file offset exists), past-EOF offsets and unmapped addresses "
            "are honest errors. Pure Python."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "so_path": {"type": "string"}, "apk_path": {"type": "string"},
                "abi": {"type": "string", "default": "arm64-v8a",
                        "description": "With apk_path, load from lib/<abi>/ (default arm64-v8a)"},
                "address": {"type": "string", "description": "Hex like 0x12340 or decimal"},
                "address_kind": {"type": "string", "enum": ["va", "file_offset"], "default": "va"},
            },
            "required": ["address"],
        },
        "annotations": {
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": False,
        },
    },
    {
        "name": "native_patch_string",
        "description": (
            "Patch a UTF-8 string inside a .so in place: every occurrence of "
            "expected_text is replaced, zero-padded to the original length "
            "(shorter only — the binary cannot shift); expected_text must "
            "exist or the call aborts with zero writes. Pairs with "
            "zip_update swap-back and apk_sign."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "so_path": {"type": "string"}, "apk_path": {"type": "string"},
                "abi": {"type": "string", "default": "arm64-v8a",
                        "description": "With apk_path, load from lib/<abi>/ (default arm64-v8a)"},
                "expected_text": {"type": "string", "description": "The exact current string"},
                "replacement_text": {"type": "string", "description": "≤ the expected length; zero-padded"},
                "padding_mode": {"type": "string", "enum": ["zero"], "default": "zero"},
                "output_path": {"type": "string", "description": "Default: in-place (.bak first)"},
            },
            "required": ["expected_text", "replacement_text"],
        },
        "annotations": {
            "readOnlyHint": False,
            "destructiveHint": True,
            "idempotentHint": True,
            "openWorldHint": False,
        },
    },
    {
        "name": "native_patch_instructions",
        "description": (
            "Assemble replacement instructions (keystone) into a .so at a "
            "virtual address: expected_hex must match the current bytes "
            "(stale-offset protection), the assembled code must fit the "
            "expected block (NOP-padded, arch-correct; address and block length "
            "must be instruction-aligned — 4-byte multiples for AArch64/ARM, "
            "even bytes for Thumb, refused otherwise). `thumb` forces Thumb or "
            "ARM mode on ARM32 libraries (default: Thumb at an odd address). "
            "keystone-engine is the optional [native] extra."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "so_path": {"type": "string"}, "apk_path": {"type": "string"},
                "abi": {"type": "string", "default": "arm64-v8a",
                        "description": "With apk_path, load from lib/<abi>/ (default arm64-v8a)"},
                "address": {"type": "string", "description": "Virtual address (hex); odd = Thumb on ARM32 unless thumb given"},
                "expected_hex": {"type": "string", "description": "The current bytes at that address (whole instruction multiples: 4 bytes for AArch64/ARM, 2-byte multiples for Thumb)"},
                "replacement_assembly": {"type": "string", "description": "Assembly for the arch, e.g. 'mov x0, #1'"},
                "thumb": {"type": "boolean", "description": "ARM32 mode: true = Thumb, false = ARM (default: Thumb when address is odd, else ARM)"},
                "padding_mode": {"type": "string", "enum": ["nop"], "default": "nop"},
                "output_path": {"type": "string", "description": "Default: in-place (.bak first)"},
            },
            "required": ["address", "expected_hex", "replacement_assembly"],
        },
        "annotations": {
            "readOnlyHint": False,
            "destructiveHint": True,
            "idempotentHint": True,
            "openWorldHint": False,
        },
    },
    # ── DEX surgery (E-PY-17, dexfile-cli) ────────────────────────────────
    {
        "name": "dex_info",
        "description": (
            "Read-only dex metadata: version, target API, class/method/string "
            "counts, map items, and shape (over 1 MiB per class, or no "
            "classes, is a packer's carrier, not code). Reads flat dex, dex 041 "
            "containers, and magic-scans wrapped cdex/dex inside vdex or "
            "packer-shuffled blobs. Needs dexfile-cli.jar (android-re-mcp --setup)."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "dex_path": {"type": "string", "description": "Absolute path to a dex/container/vdex file"},
                "classes": {"type": "boolean", "description": "Also list class names (capped)"},
                "limit": {"type": "integer", "default": 200},
                "api": {"type": "integer", "minimum": 1, "description": "Pin the target-API interpretation for the read ladder"},
                "era": {"type": "string", "enum": ["dalvik", "art"], "description": "Pin the runtime era on read"},
                "scan": {"type": "boolean", "default": False, "description": "Walk instruction bodies and report odex/era-ambiguity counts (forces a full read)"},
            },
            "required": ["dex_path"],
        },
        "annotations": {
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": False,
        },
    },
    {
        "name": "dex_extract",
        "description": (
            "Pull every .dex entry out of an APK (or copy/scan a dex/vdex) "
            "into an output dir; dex 041 containers are split per part. "
            "Needs dexfile-cli.jar."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "apk_path": {"type": "string", "description": "Absolute path to the APK"},
                "dex_path": {"type": "string", "description": "Or: a single dex/container file"},
                "output_dir": {"type": "string", "description": "Defaults under the data dir"},
                "api": {"type": "integer", "minimum": 1, "description": "Pin the target-API interpretation on read and write (container parts too)"},
                "era": {"type": "string", "enum": ["dalvik", "art"], "description": "Pin the runtime era on read and write"},
            },
        },
        "annotations": {
            "readOnlyHint": False,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": False,
        },
    },
    {
        "name": "dex_convert",
        "description": (
            "Convert between dex versions. Default target is smart: "
            "vdex/cdex inputs → 037 (introduced in API 24, covers the cdex "
            "era), flat dex → 035 for jadx; pass target_version to force "
            "another (e.g. 035 → 041 container); pass api to pin the "
            "target-API interpretation on read and write. Odex instructions "
            "are written verbatim unless era-ambiguous ones are present — "
            "then the write is refused (kind ambiguous_odex) instead of "
            "silently changing their meaning; results report "
            "an odex_instructions count. Round-trips re-serialize: semantic "
            "content survives, layout does not. cdex write is exposed only "
            "with allow_unloadable=true (a standalone/analysis artifact, not "
            "PathClassLoader-loadable on-device)."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "in_path": {"type": "string", "description": "Absolute path to dex/container/vdex"},
                "target_version": {
                    "type": "string",
                    "enum": ["035", "036", "037", "038", "039", "040", "041", "cdex001"],
                    "description": "Omit for the smart default (vdex/cdex → 037, flat dex → 035). "
                                   "cdex001 additionally requires allow_unloadable=true "
                                   "(standalone/analysis artifact, not on-device loadable).",
                },
                "output_path": {"type": "string"},
                "api": {"type": "integer",
                        "description": "Pin the target-API interpretation on read AND write "
                                       "(e.g. 14 for expanded 40sc-era content)"},
                "era": {"type": "string", "enum": ["dalvik", "art"], "description": "Pin the runtime era on read AND write"},
                "allow_ambiguous": {"type": "boolean", "default": False, "description": "Proceed past an ambiguous_odex refusal — prefer era pinning first"},
                "allow_unloadable": {
                    "type": "boolean", "default": False,
                    "description": "Opt-in for cdex001 write output",
                },
            },
            "required": ["in_path"],
        },
        "annotations": {
            "readOnlyHint": False,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": False,
        },
    },
    {
        "name": "dex_patch",
        "description": (
            "Surgical dex-model edits without decompiling the APK: "
            "replace-const-string, rename (class/method/field), "
            "retarget-invoke, flip-flags, replace-method-body (smali text: "
            "a bare body fragment that carries a .locals or .registers "
            "directive, or a full .method block — .end method optional), "
            "return-constant, add-method, add-class, delete-class. "
            "With apk_path every dex is patched together and only the changed "
            "ones are written to output_dir; the APK is not touched. dry_run "
            "reports what would match. With dex_path a .bak is written on the "
            "first in-place modify; per-op results report what matched. "
            "Then dex_swap → apk_sign."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "dex_path": {"type": "string", "description": "One dex file"},
                "apk_path": {"type": "string",
                             "description": "Or: the APK, so a rename also reaches the other dexes (dexfile-cli 0.8.0+)"},
                "ops": {
                    "type": "array",
                    "description": (
                        "JSON operations, e.g. {\"op\":\"replace-const-string\",\"old\":\"...\","
                        "\"new\":\"...\"} | {\"op\":\"rename\",\"target\":\"class\",\"class\":\"a.b.C\","
                        "\"new_name\":\"a.b.D\"} | {\"op\":\"retarget-invoke\",\"class\":\"a.b.C\","
                        "\"name\":\"foo\",\"to_class\":\"x.y.Z\"} | {\"op\":\"flip-flags\","
                        "\"class\":\"a.b.C\",\"set\":[\"STATIC\"]} | {\"op\":\"replace-method-body\","
                        "\"class\":\"a.b.C\",\"method\":\"m\",\"smali\":\"...\"}. dexfile-cli 0.8.0+ adds "
                        "{\"op\":\"return-constant\",\"class\":\"a.b.C\",\"method\":\"m\",\"value\":true} | "
                        "{\"op\":\"add-method\",\"class\":\"a.b.C\",\"smali\":\".method ...\"} | "
                        "{\"op\":\"add-class\",\"smali\":\".class ...\"} | "
                        "{\"op\":\"delete-class\",\"class\":\"a.b.C\"}, and an optional "
                        "\"descriptor\":\"(I)V\" to pick one overload"),
                    "items": {"type": "object"},
                },
                "output_path": {"type": "string", "description": "Default: in-place (.bak written first)"},
                "output_dir": {"type": "string",
                               "description": "With apk_path: where the changed dexes go; defaults under the data dir"},
                "dry_run": {"type": "boolean", "default": False,
                            "description": "Report matches and affected methods, write nothing (dexfile-cli 0.8.0+)"},
                "era": {"type": "string", "enum": ["dalvik", "art"], "description": "Pin the runtime era on read AND write"},
                "allow_ambiguous": {"type": "boolean", "default": False, "description": "Proceed past an ambiguous_odex refusal — prefer era pinning first"},
                "api": {"type": "integer", "description": "Pin the target-API interpretation on read AND write"},
            },
            "required": ["ops"],
        },
        "annotations": {
            "readOnlyHint": False,
            "destructiveHint": True,
            "idempotentHint": True,
            "openWorldHint": False,
        },
    },
    {
        "name": "dex_assemble",
        "description": (
            "Assemble ONE smali class into a dex (SmaliIO) — complements "
            "(not replaces) folder-level smali/baksmali. The smali text must "
            "carry .locals/.registers and .end method."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "smali_text": {"type": "string", "description": "A full single-class smali source"},
                "path": {"type": "string", "description": "Or: absolute path to a .smali file"},
                "output_path": {"type": "string"},
                "api": {"type": "integer", "description": "Pin the target-API on write (era-pinned instructions like throw-verification-error need it)"},
                "era": {"type": "string", "enum": ["dalvik", "art"], "description": "Pin the runtime era on write"},
            },
        },
        "annotations": {
            "readOnlyHint": False,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": False,
        },
    },
    {
        "name": "dex_split",
        "description": (
            "Shard a dex's classes across multiple dex files under the 64K "
            "reference limit (DexIO.balanceAll) — the injection path for "
            "apps at/near the limit. The balancer decides the shard count."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "dex_path": {"type": "string"},
                "output_dir": {"type": "string", "description": "Defaults under the data dir"},
                "api": {"type": "integer", "minimum": 1, "description": "Pin the target-API interpretation on read and write"},
                "era": {"type": "string", "enum": ["dalvik", "art"], "description": "Pin the runtime era on read AND write"},
                "allow_ambiguous": {"type": "boolean", "default": False, "description": "Proceed past an ambiguous_odex refusal — prefer era pinning first"},
            },
            "required": ["dex_path"],
        },
        "annotations": {
            "readOnlyHint": False,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": False,
        },
    },
    {
        "name": "dex_swap",
        "description": (
            "Swap a patched dex back into an APK copy, every other entry "
            "byte-identical (pure-Python zipfile rewrite — no jar needed). "
            "Match is by identical bytes first, then classes*.dex size, or "
            "pass entry_name. The first in-place swap writes an .apk.bak; "
            "sign with apk_sign afterwards."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "apk_path": {"type": "string"},
                "dex_path": {"type": "string", "description": "The patched dex file"},
                "entry_name": {"type": "string", "description": "Defaults to an auto-matched classes*.dex"},
                "output_apk": {"type": "string", "description": "Default: in-place (.apk.bak written first)"},
            },
            "required": ["apk_path", "dex_path"],
        },
        "annotations": {
            "readOnlyHint": False,
            "destructiveHint": True,
            "idempotentHint": True,
            "openWorldHint": False,
        },
    },
    {
        "name": "dex_read_class_outline",
        "description": (
            "Per-class dex outline without decompiling: super, interfaces, "
            "access flags, fields (name/type/flags), methods "
            "(name/descriptor/flags/registers). With apk_path every "
            "classes*.dex is searched. Needs dexfile-cli.jar."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "dex_path": {"type": "string", "description": "Absolute path to a dex file"},
                "apk_path": {"type": "string", "description": "Or: the APK (all classes*.dex searched)"},
                "class_name": {"type": "string", "description": "Dotted name, e.g. com.example.Foo"},
                "api": {"type": "integer", "minimum": 1, "description": "Pin the target-API interpretation for the read"},
                "era": {"type": "string", "enum": ["dalvik", "art"], "description": "Pin the runtime era on read"},
                "mapping_path": {"type": "string",
                                 "description": "Optional mapping.txt (R8/ProGuard): attaches the "
                                                "clearly-marked `mapping` block with the deobfuscated "
                                                "class identity (outline members keep raw names)"},
            },
            "required": ["class_name"],
        },
        "annotations": {
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": False,
        },
    },
    {
        "name": "dex_disassemble",
        "description": (
            "Smali of one class, or of one method with `method`, straight from "
            "a dex or an APK: no apktool tree needed. The text can go back "
            "through dex_patch (replace-method-body, add-class) or "
            "dex_assemble. Paged by line. Needs dexfile-cli 0.8.0 or newer."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "dex_path": {"type": "string", "description": "Absolute path to a dex file"},
                "apk_path": {"type": "string", "description": "Or: the APK (all classes*.dex searched)"},
                "class_name": {"type": "string", "description": "Dotted name, e.g. com.example.Foo"},
                "method": {"type": "string", "description": "Only the methods of this name"},
                "descriptor": {"type": "string", "description": "One overload of `method`, e.g. (I)V"},
                "offset_lines": {"type": "integer", "default": 0, "minimum": 0},
                "max_lines": {"type": "integer", "default": 400, "minimum": 1, "maximum": 2000},
                "api": {"type": "integer", "minimum": 1, "description": "Pin the target-API interpretation for the read"},
                "era": {"type": "string", "enum": ["dalvik", "art"], "description": "Pin the runtime era on read"},
            },
            "required": ["class_name"],
        },
        "annotations": {
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": False,
        },
    },
    {
        "name": "dex_xrefs",
        "description": (
            "Find the instructions that refer to a class, a method, a field or "
            "an exact string, across every dex of an APK: caller class and "
            "method, opcode, code offset. Matches the class the instruction "
            "names, so a call through a subclass needs the subclass. "
            "reflections=true instead lists the classes loaded by name "
            "(Class.forName, loadClass) from a constant string in the same "
            "method; computed names count as unresolved. args=true with "
            "class_name and method lists the constants reaching each call's "
            "arguments. Needs dexfile-cli 0.8.0 or newer (reflections 0.9.0, "
            "args a build with xrefs --args)."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "dex_path": {"type": "string", "description": "Absolute path to a dex file"},
                "apk_path": {"type": "string", "description": "Or: the APK (all classes*.dex searched)"},
                "class_name": {"type": "string",
                               "description": "Dotted name; alone it finds every use of the class or its members"},
                "method": {"type": "string", "description": "A method of class_name (<init> for constructors)"},
                "field": {"type": "string", "description": "Or: a field of class_name"},
                "descriptor": {"type": "string", "description": "One overload, e.g. (I)V, or the field's type"},
                "string": {"type": "string", "description": "Instead of class_name: the exact string"},
                "reflections": {"type": "boolean", "description": "Instead: classes loaded by name"},
                "args": {"type": "boolean",
                         "description": ("With class_name and method: the constants that reach each argument of "
                                         "each call, from the calling method alone (needs a dexfile-cli jar with "
                                         "xrefs --args)")},
                "limit": {"type": "integer", "default": 100, "minimum": 1, "maximum": 5000},
                "api": {"type": "integer", "minimum": 1, "description": "Pin the target-API interpretation for the read"},
                "era": {"type": "string", "enum": ["dalvik", "art"], "description": "Pin the runtime era on read"},
            },
        },
        "annotations": {
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": False,
        },
    },
    {
        "name": "dex_strings",
        "description": (
            "Strings in the dexes of an APK, filtered by regex. usage=true "
            "keeps only strings that code or a static field uses and names the "
            "methods. Needs dexfile-cli 0.8.0 or newer."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "dex_path": {"type": "string", "description": "Absolute path to a dex file"},
                "apk_path": {"type": "string", "description": "Or: the APK (all classes*.dex searched)"},
                "pattern": {"type": "string", "description": "Java regex, matched anywhere in the string"},
                "usage": {"type": "boolean", "default": False, "description": "Name the methods that use each string"},
                "limit": {"type": "integer", "default": 100, "minimum": 1, "maximum": 5000},
                "api": {"type": "integer", "minimum": 1, "description": "Pin the target-API interpretation for the read"},
                "era": {"type": "string", "enum": ["dalvik", "art"], "description": "Pin the runtime era on read"},
            },
        },
        "annotations": {
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": False,
        },
    },
    {
        "name": "dex_read_pseudocode",
        "description": (
            "Targeted Java pseudocode for one class via jadx "
            "--single-class (fast incremental cache under the data dir; "
            "reuses an existing cache). Line-window paging; `method` gives "
            "a brace-matched slice. On jadx failure use "
            "dex_read_class_outline for the smali-level structure."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "apk_path": {"type": "string"},
                "class_name": {"type": "string", "description": "Dotted name"},
                "method": {"type": "string", "description": "Slice one method"},
                "cache_dir": {"type": "string", "description": "Default: data dir /jadx-cache/<apk-stem>"},
                "offset_lines": {"type": "integer", "default": 0},
                "max_lines": {"type": "integer", "default": 400},
                "mapping_path": {"type": "string",
                                 "description": "Optional mapping.txt (R8/ProGuard): attaches the "
                                                "clearly-marked `mapping` block with the "
                                                "deobfuscated class/method identity — the code text "
                                                "keeps the raw names"},
                "descriptor": {"type": "string",
                               "description": "DEX prototype of `method` (e.g. (Ljava/lang/String;)V) — "
                                              "verifies the mapping match instead of trusting the name"},
            },
            "required": ["apk_path", "class_name"],
        },
        "annotations": {
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": False,
        },
    },
    {
        "name": "dex_repair",
        "description": (
            "Rewrite a flat dex's header so file_size, checksum, signature, "
            "header_size and the endian tag match its bytes; nothing else "
            "changes. For dumps whose header went stale. reads_back says whether "
            "the result reads; a dex missing method code still will not. Writes "
            "<name>.repaired.dex beside the input unless output_path is given."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "dex_path": {"type": "string"},
                "output_path": {"type": "string"},
            },
            "required": ["dex_path"],
        },
        "annotations": {
            "readOnlyHint": False,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": False,
        },
    },
    {
        "name": "dex_coverage",
        "description": (
            "Count which concrete methods still have code, for dumps from "
            "packers that strip method bodies: present, missing, zeroed, "
            "malformed, recovery_rate, and the methods without code. A body "
            "encrypted in place counts as present."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "dex_path": {"type": "string"},
                "apk_path": {"type": "string", "description": "Or: an APK"},
                "limit": {"type": "integer", "default": 100, "minimum": 1, "maximum": 5000},
                "api": {"type": "integer", "minimum": 1},
                "era": {"type": "string", "enum": ["dalvik", "art"]},
            },
        },
        "annotations": {
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": False,
        },
    },
    {
        "name": "dex_recover",
        "description": (
            "Fill methods a stripped dex lacks with their bodies from a later "
            "dump of the same dex, matched by class, name and descriptor. Flat "
            "DEX035-040 only. Reports recovered and unrecovered methods; ART "
            "refuses the result while any method still lacks code. Writes "
            "<name>.recovered.dex beside dex_path unless output_path is given."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "dex_path": {"type": "string", "description": "The stripped dex"},
                "restored_path": {"type": "string", "description": "A later dump with the bodies"},
                "output_path": {"type": "string"},
                "limit": {"type": "integer", "default": 100, "minimum": 1, "maximum": 5000},
                "api": {"type": "integer", "minimum": 1},
            },
            "required": ["dex_path", "restored_path"],
        },
        "annotations": {
            "readOnlyHint": False,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": False,
        },
    },
    {
        "name": "dex_validate",
        "description": (
            "Dex-level diagnostics — the analog of smali_diagnostics, from "
            "DexFile's ClassPath/analysis package over a self-contained "
            "classpath. Framework classes are outside it: references whose "
            "hierarchy leaves the dex are counted as references_unknown and "
            "never flagged. Finds duplicate classes, super-is-interface, "
            "member-reference resolution errors (NO_SUCH_METHOD/FIELD, "
            "ILLEGAL_ACCESS, INCOMPATIBLE_CLASS_CHANGE) and per-method "
            "analysis failures. max_issues caps the shown list; issues_total "
            "and truncated keep the count honest. header says whether size, "
            "checksum and signature match the bytes and map whether the section "
            "map passes Android's checks; a bad map makes ok false."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "dex_path": {"type": "string"},
                "apk_path": {"type": "string",
                             "description": "Or: the APK, all dexes as one classpath (dexfile-cli 0.8.0+)"},
                "max_issues": {"type": "integer", "default": 200},
                "api": {"type": "integer", "minimum": 1, "description": "Pin the target-API interpretation for the read ladder"},
                "era": {"type": "string", "enum": ["dalvik", "art"], "description": "Pin the runtime era for the read ladder"},
            },
        },
        "annotations": {
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": False,
        },
    },
    {
        "name": "dex_merge",
        "description": (
            "Merge multiple dex files into one output dex (reverse of "
            "dex_split): class lists concatenated, class-collision detection "
            "across inputs, era-consistent target (21+ → DEX035 by default). "
            "allow_cdex opts in to standalone cdex output (not "
            "PathClassLoader-loadable on-device). If a section exceeds the "
            "64K limit the merge fails naming it — split the inputs first and "
            "merge each shard."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "dex_paths": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": "At least two dex file paths",
                },
                "output_path": {"type": "string",
                                "description": "Default: <first-stem>.merged.dex next to the first input"},
                "api": {"type": "integer", "minimum": 1, "description": "Pin the target-API interpretation on read and write"},
                "allow_cdex": {"type": "boolean", "default": False,
                               "description": "Write standalone cdex (analysis artifact)"},
                "era": {"type": "string", "enum": ["dalvik", "art"], "description": "Pin the runtime era on read AND write"},
                "allow_ambiguous": {"type": "boolean", "default": False, "description": "Proceed past an ambiguous_odex refusal — prefer era pinning first"},
            },
            "required": ["dex_paths"],
        },
        "annotations": {
            "readOnlyHint": False,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": False,
        },
    },
    # ── APK/zip surgery & checks (MT-MCP adoption) ────────────────────────
    {
        "name": "apk_read_signature",
        "description": (
            "Read signing metadata from an APK: scheme matrix (v1/v2/v3/"
            "v3.1/v4/sourceStamp via apksigner when on PATH), signer "
            "digests, and certificate subject/issuer/serial/validity/keys "
            "via openssl on the META-INF certs. Unsigned → ok/verifies:false."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {"apk_path": {"type": "string"}},
            "required": ["apk_path"],
        },
        "annotations": {
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": False,
        },
    },
    {
        "name": "zip_test",
        "description": (
            "Full zip/APK integrity audit: CRC every entry, duplicate names, "
            "method histogram, encrypted entries, bad entries, trailing bytes "
            "after EOCD; APK extras (STORE-only dex alignment smell). New "
            "structure pass: archive_anomalies (APKEditor marker paths, "
            "backslashes, .. components, separator collisions), fake_encryption "
            "(bit 0 set but the data proves plain), local/central header "
            "mismatches, and structural_ok (strict; ok keeps its old meaning)."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {"zip_path": {"type": "string"}, "apk_path": {"type": "string"}},
        },
        "annotations": {
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": False,
        },
    },
    {
        "name": "zip_extract",
        "description": (
            "Extract named zip/APK entries: explicit entry→dest only, "
            "zip-slip refused, byte-faithful, per-entry results — one bad "
            "entry never fails the batch."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "zip_path": {"type": "string"}, "apk_path": {"type": "string"},
                "entries": {"type": "array", "items": {"type": "string"},
                            "description": "Entry names, e.g. ['AndroidManifest.xml', 'res/values/strings.xml']"},
                "output_dir": {"type": "string", "description": "Default: data dir /apkops/<stem>_extract"},
                "overwrite": {"type": "boolean", "default": False},
            },
        },
        "annotations": {
            "readOnlyHint": False,
            "destructiveHint": True,
            "idempotentHint": True,
            "openWorldHint": False,
        },
    },
    {
        "name": "zip_update",
        "description": (
            "Generalized zip surgery on an APK copy (generalizes dex_swap): "
            "ops add{entry_path,from_file|content}, replace{…}, "
            "patch{entry_path,byte_offset,expected_hex,replacement_hex}, "
            "rename{from,to}, delete{entry_path}. patch requires length "
            "equality + expected_hex match; every untouched entry is copied "
            "byte-identical (compression preserved); rename/delete of "
            "META-INF entries is guarded; status is warning when no op applied; optional expected_sha256 "
            "concurrency guard; in-place writes a .apk.bak first. Re-sign "
            "with apk_sign afterwards."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "zip_path": {"type": "string"}, "apk_path": {"type": "string"},
                "ops": {
                    "type": "array",
                    "items": {
                        "type": "object",
                        "properties": {
                            "from_file": {
                                "type": "string",
                                "description": "Absolute host path for add/replace; guard-checked",
                            },
                        },
                    },
                },
                "output_apk": {"type": "string", "description": "Default: in-place (.bak first)"},
                "expected_sha256": {"type": "string",
                                    "description": "Aborts unless the input still hashes to this"},
            },
            "required": ["ops"],
        },
        "annotations": {
            "readOnlyHint": False,
            "destructiveHint": True,
            "idempotentHint": True,
            "openWorldHint": False,
        },
    },
    {
        "name": "apk_build_check",
        "description": (
            "Pre-build linting before apk_rebuild_sign: manifest presence/"
            "parse, resource-compile check (aapt2 when found on PATH or in "
            "the SDK), dex sanity via dexfile-cli, duplicate/pending-edit "
            "detection (.bak scan), signing note. Also reports the zip "
            "structure warnings (FAKE_ZIP_ENCRYPTION, PATH_* anomalies) as "
            "warning codes. Blockers carry codes + fix hints."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "smali_dir": {"type": "string", "description": "An apktool decompile"},
                "apk_path": {"type": "string", "description": "Or: an APK"},
            },
        },
        "annotations": {
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": False,
        },
    },
    {
        "name": "resource_table_list",
        "description": (
            "Structured resources.arsc view: packages, types, entries "
            "(id + name), via aapt2 dump resources. Filter by "
            "type_name/package."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "apk_path": {"type": "string"},
                "type_name": {"type": "string", "description": "e.g. 'string', 'layout'"},
                "package": {"type": "string"},
                "limit": {"type": "integer", "default": 200},
            },
            "required": ["apk_path"],
        },
        "annotations": {
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": False,
        },
    },
    {
        "name": "resource_read",
        "description": (
            "Resolve concrete resource variants: ids (0x7f13010b) or "
            "type/name refs (string/app_name) → per-config values, with "
            "optional @ref chain following (resolve_depth)."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "apk_path": {"type": "string"},
                "ids": {"type": "array", "items": {"type": "string"},
                        "description": "e.g. ['0x7f13010b', 'string/app_name']"},
                "resolve_depth": {"type": "integer", "default": 1},
            },
            "required": ["ids"],
        },
        "annotations": {
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": False,
        },
    },
    {
        "name": "resource_xref",
        "description": (
            "Find where a resource id is used: hex grep of the id across an "
            "apktool decompile (smali + res xml). Name-form ids resolve via "
            "the APK's arsc first. Needs smali_dir (run apk_decompile)."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "apk_path": {"type": "string", "description": "For name-form id resolution"},
                "resource_id": {"type": "string", "description": "'0x7f13010b' or 'string/app_name'"},
                "smali_dir": {"type": "string", "description": "An apktool decompile"},
            },
            "required": ["resource_id", "smali_dir"],
        },
        "annotations": {
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": False,
        },
    },
    # ── APKEditor bridge — split-delivery merge (pinned jar, Apache-2.0) ───
    {
        "name": "apk_merge_splits",
        "description": (
            "Merge a split APK delivery (.apks/.xapk/.apkm or a directory of "
            "module APKs) into one standalone, UNSIGNED APK, so apk_decompile/"
            "apktool/androguard can consume it. Wraps the pinned APKEditor 'm' "
            "command. Always passes -clean-meta (the merged output otherwise "
            "inherits the base module's stale signing block and fails "
            "verification) and refuses marker-protected bundles before "
            "invoking the jar. Sign with apk_sign afterwards."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "input_path": {"type": "string",
                               "description": "Absolute path to a .apks/.xapk/.apkm file or a "
                                              "directory of module APKs"},
                "output_apk": {"type": "string",
                               "description": "Absolute path for the new APK; must not exist "
                                              "(output-only; there is no in-place mode)"},
                "extract_native_libs": {
                    "type": "string", "enum": ["manifest", "true", "false", "none"],
                    "default": "manifest",
                    "description": "Value for -extractNativeLibs; 'none' leaves the "
                                   "manifest attribute unchanged",
                },
                "validate_modules": {
                    "type": "boolean", "default": True,
                    "description": "Pass -validate-modules to reject base/split version "
                                   "code mismatches",
                },
                "validate_resources_dir": {
                    "type": "boolean", "default": False,
                    "description": "Pass -vrd to validate the merged resources directory",
                },
                "expected_sha256": {
                    "type": "string",
                    "description": "Optional SHA-256 of the input file; refuses on mismatch",
                },
            },
            "required": ["input_path", "output_apk"],
        },
        "annotations": {
            "readOnlyHint": False,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": False,
        },
    },
    # ── R8/ProGuard mapping application ───────────────────────────────────
    {
        "name": "mapping_lookup",
        "description": (
            "Resolve observed (obfuscated) R8/ProGuard symbols against a build's "
            "mapping.txt. A class needs one record for its raw name; a method "
            "must also match its DEX prototype (descriptor) and a field its DEX "
            "type — a name match whose descriptor does not verify is never "
            "reported as mapped. Statuses are facts: mapped, ambiguous "
            "(multiple-records / descriptor-mismatch / type-mismatch, with "
            "candidates, never a winner), unmapped. The mapping identity "
            "(sha256, header facts incl. pg_map_id) and a bounded malformed-line "
            "sample are always returned. Also attaches to "
            "dex_read_pseudocode / dex_read_class_outline via their "
            "mapping_path argument."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "mapping_path": {"type": "string",
                                 "description": "Absolute path to mapping.txt (R8: "
                                                "--pg-map-output; ships next to the release APK)"},
                "class_name": {"type": "string",
                               "description": "The obfuscated class name as seen in the DEX "
                                              "(e.g. a.b.c); omit for a parse summary only"},
                "method_name": {"type": "string",
                                "description": "Obfuscated method name within that class"},
                "descriptor": {"type": "string",
                               "description": "DEX prototype (e.g. (Ljava/lang/String;)V) — "
                                              "required to disambiguate overloads; a name-only "
                                              "match across overloads is ambiguous"},
                "field_name": {"type": "string",
                               "description": "Obfuscated field name within that class"},
                "field_type": {"type": "string",
                               "description": "DEX field type (e.g. Ljava/lang/String;) to "
                                              "verify a field match"},
                "max_candidates": {"type": "integer", "default": 8,
                                   "description": "Candidates shown for ambiguous results, "
                                                  "hard cap 32"},
            },
            "required": ["mapping_path"],
        },
        "annotations": {
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": False,
        },
    },
    # ── JNI binding discovery (static, native) ────────────────────────────
    {
        "name": "jni_bindings",
        "description": (
            "Link ACC_NATIVE declarations from the APK's root ART dex files (classes.dex, classes2.dex, …) to "
            "JNI candidates in the bundled ELF libraries: exported symbols "
            "whose names follow the JNI derivation rules (short form, and the "
            "__-suffixed long form for overloads) plus static "
            "JNINativeMethod-shaped pointer rows in the libraries' data "
            "sections. Pure static byte reading — the APK is never loaded "
            "into a decompiler and nothing is executed. matched means "
            "candidate presence was observed; it is never uniqueness, "
            "registration or invocation. A partial scan (an unexamined ABI, a "
            "library that failed to parse, a dex above the entry cap) turns "
            "absence into unknown, never unmatched, and the scan scope is "
            "part of every result. Table rows carry no class name: a unique "
            "(name, descriptor) pair in the complete inventory attributes the "
            "row, several classes stay ambiguous, unresolved pointers stay "
            "unknown."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "apk_path": {"type": "string",
                             "description": "Absolute path to the APK"},
                "abis": {"type": "array", "items": {"type": "string"},
                         "description": "ABIs to examine (e.g. [\"arm64-v8a\"]); omitted = all "
                                        "bundled libraries"},
                "library_paths": {"type": "array", "items": {"type": "string"},
                                  "description": "Exact logical APK paths (lib/<abi>/<name>.so) "
                                                 "to examine; omitted = all"},
                "class_name": {"type": "string",
                               "description": "Exact raw class name filter (dotted); never "
                                              "narrows the inventory used for table attribution"},
                "method_names": {"type": "array", "items": {"type": "string"},
                                 "description": "Raw method-name filters"},
                "descriptors": {"type": "array", "items": {"type": "string"},
                                "description": "Raw DEX prototype filters"},
            },
            "required": ["apk_path"],
        },
        "annotations": {
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": False,
        },
    },
    # ── Flutter / Dart — Gap #2 ────────────────────────────────────────────
    {
        "name": "flutter_version",
        "description": (
            "Detect Flutter engine version and Dart SDK version from libflutter.so.\n"
            "Searches engine commit hash and cross-references with known SDK versions "
            "(a sample of stable releases, not all of them). A commit that is not in the table "
            "comes back as unknown, with every 40-hex run found listed as engine_commit_candidates: "
            "since Flutter 3.29 the binary also carries a build stamp that is in no tag, and "
            "engine_commit may be that stamp rather than the engine commit. The Dart version, its "
            "channel and build date come from the Dart VM's version line. library_kind says what "
            "the file is: flutter_engine, dart_aot_snapshot (libapp.so) or dart_ffi_library (a plugin); "
            "engine facts are only read from the engine."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "apk_path": {"type": "string"},
                "so_path": {"type": "string", "description": "Direct path to libflutter.so"},
                "abi": {"type": "string", "default": "arm64-v8a"},
            },
        },
        "annotations": {
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": False,
        },
    },
    {
        "name": "dart_snapshot_info",
        "description": (
            "Report Dart snapshot structure: snapshot magic and where it sits, the _kDart*\n"
            "sections present, and whether the ELF header was wiped (Zimperium zShield\n"
            "pattern). Does not separate AOT from JIT. Run before blutter_extract."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "so_path": {"type": "string", "description": "Path to libapp.so"},
                "apk_path": {"type": "string"},
                "abi": {"type": "string", "default": "arm64-v8a"},
            },
        },
        "annotations": {
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": False,
        },
    },
    {
        "name": "blutter_extract",
        "description": (
            "Run Blutter on libapp.so to recover Dart class/method symbols.\n"
            "Writes asm/, pp.txt, objs.txt, ida_script/addNames.py and blutter_frida.js into the output folder; "
            "status ok means Blutter exited 0 and wrote new asm/ files in this run.\n"
            "Use dart_version arg to skip Blutter auto-detect if header is wiped."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "so_path": {"type": "string", "description": "Path to libapp.so"},
                "apk_path": {"type": "string"},
                "abi": {"type": "string", "default": "arm64-v8a"},
                "output_dir": {"type": "string"},
                "dart_version": {
                    "type": "string",
                    "description": (
                        "Blutter's dartvm tag, e.g. '3.4.2_android_arm64' (not a bare "
                        "SDK version) — runs Blutter without libflutter.so"
                    ),
                },
            },
        },
        "annotations": {
            "readOnlyHint": False,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": False,
        },
    },
    # ── APK patching — Gap #6 ─────────────────────────────────────────────
    {
        "name": "smali_patch",
        "description": (
            "Patch a smali class file in an apktool-decompiled directory.\n"
            "Supports regex or literal replace, optionally scoped to a specific method.\n"
            "Call apk_rebuild_sign after patching."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "smali_dir": {"type": "string", "description": "apktool output directory"},
                "class_name": {"type": "string",
                               "description": "Java class name e.g. 'com.example.Security'"},
                "search": {"type": "string", "description": "String or regex to find"},
                "replace": {"type": "string", "description": "Replacement string"},
                "use_regex": {"type": "boolean", "default": False},
                "method_name": {"type": "string",
                                "description": "Restrict edit to this method only (optional)"},
            },
            "required": ["smali_dir", "class_name", "search", "replace"],
        },
        "annotations": {
            "readOnlyHint": False,
            "destructiveHint": True,
            "idempotentHint": False,
            "openWorldHint": False,
        },
    },
    {
        "name": "inject_gadget",
        "description": (
            "Embed frida-gadget into an APK and rebuild+sign it — full 6-step workflow:\n"
            "decompile → copy SO → write config → inject System.loadLibrary → rebuild → sign.\n"
            "A split delivery (a directory of module APKs, or .apks/.xapk/.apkm) gets the gadget\n"
            "in its split_config.<abi>.apk and the loadLibrary call in the base, and every part\n"
            "is signed with one key into output_dir, ready for adb_install apk_paths. With\n"
            "extractNativeLibs=\"false\" the gadget is stored and page-aligned (4 KB)."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "apk_path": {"type": "string",
                             "description": "An APK, or a split delivery: a directory of module APKs (as adb_app_pull writes) or .apks/.xapk/.apkm"},
                "abi": {"type": "string",
                        "enum": ["arm64-v8a", "armeabi-v7a", "x86_64", "x86"],
                        "description": ("Gadget ABI. Default: the ABI of the APK's own native libraries "
                                        "(arm64-v8a first), else arm64-v8a")},
                "gadget_path": {"type": "string",
                                "description": "Path to frida-gadget .so (optional — auto-detect)"},
                "gadget_config": {"type": "string",
                                  "description": "Frida gadget config JSON (optional)"},
                "output_apk": {"type": "string"},
                "output_dir": {"type": "string",
                               "description": "Split delivery only: where the signed parts go (default <input>_gadget next to the input; must be new or empty)"},
            },
            "required": ["apk_path"],
        },
        "annotations": {
            "readOnlyHint": False,
            "destructiveHint": True,
            "idempotentHint": False,
            "openWorldHint": False,
        },
    },
    # ── Traffic reading — Gap #4 ──────────────────────────────────────────
    {
        "name": "mitm_read_flows",
        "description": (
            "Read captured mitmproxy flows as structured JSON.\n"
            "Optionally filter by URL substring or HTTP method. Protobuf, gRPC and gRPC-Web bodies also come "
            "decoded without a schema (request_decoded_protobuf / response_decoded_protobuf: field numbers, wire "
            "types, nested-message guesses)."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "capture_path": {"type": "string",
                                 "description": "Path to .mitm file (defaults to active session)"},
                "filter_url": {"type": "string"},
                "filter_method": {"type": "string", "description": "e.g. 'POST'"},
                "max_flows": {"type": "integer", "default": 50},
            },
        },
        "annotations": {
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": False,
        },
    },
    {
        "name": "mitm_export_har",
        "description": (
            "Export mitmproxy capture to HAR format.\n"
            "Open in Chrome DevTools, Burp Suite, or Fiddler. Protobuf and gRPC bodies keep their raw text and get "
            "the schemaless decode in the body's comment."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "capture_path": {"type": "string"},
                "output_path": {"type": "string"},
            },
        },
        "annotations": {
            "readOnlyHint": False,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": False,
        },
    },
    # ── Deep androguard — Gap #7 ──────────────────────────────────────────
    {
        "name": "analyze_code",
        "description": (
            "List methods with their callers and callees across all classes.\n"
            "Filter by class prefix and/or method name substring. Seconds with "
            "dexfile-cli 0.8.0 or newer; without it Androguard analyses the whole "
            "APK, which takes minutes and several GB on a large multi-dex app."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "apk_path": {"type": "string"},
                "class_filter": {"type": "string",
                                 "description": "Java class prefix e.g. 'com.example'"},
                "method_filter": {"type": "string"},
                "max_results": {"type": "integer", "default": 100},
            },
            "required": ["apk_path"],
        },
        "annotations": {
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": False,
        },
    },
    {
        "name": "find_crypto_usage",
        "description": (
            "Find all javax.crypto / java.security usages in the APK bytecode.\n"
            "Returns caller class+method and the crypto API referenced. Seconds with "
            "dexfile-cli 0.8.0 or newer; without it Androguard analyses the whole "
            "APK, which takes minutes and several GB on a large multi-dex app."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {"apk_path": {"type": "string"}},
            "required": ["apk_path"],
        },
        "annotations": {
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": False,
        },
    },
    {
        "name": "crypto_evidence",
        "description": (
            "Verify captured crypto bytes: for each observation {id, input (one byte field or a list of "
            "chunks), output, key?, params?: {add?, xor?}, algorithms?, role?, parameter_label?, pairing?} "
            "compute md5/sha1/sha256/sha512, hmac-*, xor, add-xor, hex-lower/upper, base64 or identity over "
            "the input and report matched, mismatched or unavailable. A byte field is {hex|b64|utf8, "
            "complete: true or expected_bytes, source: {kind: capture|hook-window|oracle|manual|derived, "
            "session?, call_id?, tid?, hook_id?, seq?, capture_id?, pid?}}. Input and output pair only on a "
            "shared session+call_id, one capture_id, the same session+tid+hook_id+seq, or pairing {basis: "
            "'analyst', note}; truncated, unpaired or missing bytes are unavailable, never a mismatch. Also "
            "groups observations by parameter fingerprint and links equal bytes between observations "
            "(content equality, not causality). action=algorithms lists the candidates. Host-only."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "action": {"type": "string", "enum": ["analyze", "algorithms"], "default": "analyze"},
                "observations": {
                    "type": "array",
                    "maxItems": 128,
                    "items": {"type": "object"},
                    "description": "1 to 128 paired observations, each with a unique id",
                },
                "candidates": {
                    "type": "array",
                    "items": {"type": "string", "enum": ["md5", "sha1", "sha256", "sha512", "hmac-md5", "hmac-sha1",
                                                         "hmac-sha256", "hmac-sha512", "xor", "add-xor", "hex-lower",
                                                         "hex-upper", "base64", "identity"]},
                    "description": "Default algorithms for observations without their own (else the digests, plus HMACs when a key is given)",
                },
                "loss": {
                    "type": "object",
                    "description": "Capture coverage as the capture reported it: {complete?, dropped?, store_loss?, note?}",
                },
            },
        },
        "annotations": {
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": False,
        },
    },
    {
        "name": "find_urls",
        "description": (
            "Extract all hardcoded URLs, hostnames, and API endpoints from APK bytecode\n"
            "and assets. Categorises into api_endpoints and auth_endpoints."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "apk_path": {"type": "string"},
                "include_assets": {"type": "boolean", "default": True},
            },
            "required": ["apk_path"],
        },
        "annotations": {
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": False,
        },
    },
    # ── RASP assessment ────────────────────────────────────────────────────
    {
        "name": "rasp_identify",
        "description": (
            "Identify RASP/packer protection in the APK (Guardsquare, Arxan, "
            "Promon, Zimperium, custom) and inventory its native libraries: "
            "per-ABI ELF listing, known packer/RASP/framework/SDK/runtime "
            "identification, stripped/packed section-table signals. asset_scan "
            "lists the payloads a packer keeps in assets/ (encrypted blobs, hidden dex and ELF)."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "apk_path": {"type": "string"},
            },
            "required": ["apk_path"],
        },
        "annotations": {
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": False,
        },
    },
    {
        "name": "rasp_bypass",
        "description": "Generate a Frida bypass script for an identified RASP protection.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "rasp_type": {
                    "type": "string",
                    "enum": ["guardsquare", "arxan", "promon", "zimperium", "custom"],
                },
                "protection": {
                    "type": "string",
                    "description": (
                        "Protection to bypass: root_detection, ssl_pinning, "
                        "frida_detection, integrity, emulator"
                    ),
                },
            },
            "required": ["rasp_type", "protection"],
        },
        "annotations": {
            "readOnlyHint": False,
            "destructiveHint": False,
            "idempotentHint": False,
            "openWorldHint": False,
        },
    },
    # ── Device control ─────────────────────────────────────────────────────
    {
        "name": "adb_devices",
        "description": (
            "List connected ADB devices. Every state is listed (device, "
            "offline, unauthorized, recovery, …) with `state` and the "
            "`adb devices -l` key=value details; serials keep their internal "
            "spaces (mDNS form). Read-only; mDNS auto-connect is a separate "
            "`adb_transport` action."
        ),
        "inputSchema": {"type": "object", "properties": {}},
        "annotations": {
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": False,
        },
    },
    {
        "name": "adb_transport",
        "description": (
            "Manage adb's transports, not device data. `action`: `connect` or "
            "`disconnect` an `address` (host or host:port, default port 5555; "
            "mDNS service names are left to adb; a host that never answers "
            "fails after 15 s), `mdns` (connect the wireless-debugging peers "
            "`adb mdns services` finds; a no-op while a device is attached), "
            "`to_wifi` (switch the USB device to TCP/IP on `port`, default "
            "5555, and connect to its Wi-Fi address) and `to_usb` (switch a "
            "host:port device back to USB). Errors: `adb_connect_failed`, "
            "`adb_disconnect_failed`, `adb_tcpip_failed`, `adb_switch_timeout`, "
            "`switch_not_applicable`, `no_wifi_address`. Switching drops "
            "connections briefly. `serial` picks the device for to_wifi/to_usb."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "action": {
                    "type": "string",
                    "enum": ["connect", "disconnect", "mdns", "to_wifi", "to_usb"],
                    "description": "Transport action (required)",
                },
                "address": {
                    "type": "string",
                    "description": "Host, host:port, or mDNS service name (connect/disconnect only)",
                },
                "port": {
                    "type": "integer",
                    "description": "TCP port for to_wifi (1-65535, default 5555)",
                },
                "serial": {"type": "string", "description": "Device serial (to_wifi/to_usb; optional)"},
            },
            "required": ["action"],
        },
        "annotations": {
            "readOnlyHint": False,
            "destructiveHint": False,
            "idempotentHint": False,
            "openWorldHint": True,
        },
    },
    {
        "name": "adb_shell",
        "description": (
            "Run a shell command on the connected device via ADB. The "
            "command is passed to adb as ONE argument (its own quoting "
            "survives), so the DEVICE's shell parses it: operators such as "
            "|, && and ; DO evaluate on the device, and `sh -c \"...\"` "
            "wrappers work. The host never runs a shell."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "command": {"type": "string"},
                "serial": {"type": "string", "description": "Device serial (optional)"},
            },
            "required": ["command"],
        },
        "annotations": {
            "readOnlyHint": False,
            "destructiveHint": False,
            "idempotentHint": False,
            "openWorldHint": False,
        },
    },
    {
        "name": "adb_install",
        "description": (
            "Install an APK (apk_path), or a split set in one go (apk_paths: the base and its\n"
            "splits, adb install-multiple). A failure returns adb's code as reason, e.g.\n"
            "INSTALL_FAILED_UPDATE_INCOMPATIBLE (another signer is installed: adb_uninstall first)\n"
            "or INSTALL_FAILED_MISSING_SPLIT (the base needs its splits)."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "apk_path": {"type": "string", "description": "One APK (give this or apk_paths)"},
                "apk_paths": {"type": "array", "items": {"type": "string"}, "minItems": 1, "maxItems": 64,
                              "description": "A split set: base.apk and its split APKs, installed together with install-multiple"},
                "replace": {"type": "boolean", "default": True, "description": "-r: replace an installed copy"},
                "allow_test": {"type": "boolean", "default": True, "description": "-t: allow testOnly APKs"},
                "downgrade": {"type": "boolean", "default": False, "description": "-d: allow a lower versionCode"},
                "grant_all": {"type": "boolean", "default": False, "description": "-g: grant every runtime permission the manifest asks for"},
                "serial": {"type": "string"},
            },
        },
        "annotations": {
            "readOnlyHint": False,
            "destructiveHint": True,
            "idempotentHint": False,
            "openWorldHint": False,
        },
    },
    {
        "name": "adb_uninstall",
        "description": (
            "Uninstall a package (cmd package uninstall). keep_data keeps its data (the package stays\n"
            "listed by pm list packages -u until a full uninstall). A system package is refused\n"
            "unless user is given: then it is removed for that user only and the system image keeps it."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "package": {"type": "string"},
                "keep_data": {"type": "boolean", "default": False, "description": "-k: keep the data and cache directories"},
                "user": {"type": "integer", "minimum": 0, "maximum": 1000000,
                         "description": "--user: remove for this Android user only; required for a system package"},
                "serial": {"type": "string"},
            },
            "required": ["package"],
        },
        "annotations": {
            "readOnlyHint": False,
            "destructiveHint": True,
            "idempotentHint": False,
            "openWorldHint": False,
        },
    },
    {
        "name": "adb_pull",
        "description": "Pull a file from the device to local disk.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "remote": {"type": "string"},
                "local": {"type": "string"},
                "serial": {"type": "string"},
            },
            "required": ["remote", "local"],
        },
        "annotations": {
            "readOnlyHint": False,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": False,
        },
    },
    {
        "name": "adb_push",
        "description": "Push a local file to the device.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "local": {"type": "string"},
                "remote": {"type": "string"},
                "serial": {"type": "string"},
            },
            "required": ["local", "remote"],
        },
        "annotations": {
            "readOnlyHint": False,
            "destructiveHint": True,
            "idempotentHint": False,
            "openWorldHint": False,
        },
    },
    {
        "name": "adb_logcat_start",
        "description": "Start capturing logcat output in a background thread.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "filter": {
                    "type": "string",
                    "description": "Logcat filter string, e.g. 'package:I *:S'",
                    "default": "*:V",
                },
                "serial": {"type": "string"},
            },
        },
        "annotations": {
            "readOnlyHint": False,
            "destructiveHint": False,
            "idempotentHint": False,
            "openWorldHint": False,
        },
    },
    {
        "name": "adb_logcat_read",
        "description": (
            "Read buffered logcat lines. A per-call request is clamped to "
            "the server-wide output cap (ANDROID_RE_MCP_MAX_OUTPUT_LINES, "
            "default 200); the report counts what stays buffered."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "lines": {"type": "integer", "default": 100},
            },
        },
        "annotations": {
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": False,
        },
    },
    {
        "name": "adb_logcat_stop",
        "description": (
            "Stop logcat capture and return the final buffer, capped at "
            "ANDROID_RE_MCP_MAX_OUTPUT_LINES (default 200); the dropped "
            "remainder is counted honestly (it is unrecoverable after stop)."
        ),
        "inputSchema": {"type": "object", "properties": {}},
        "annotations": {
            "readOnlyHint": False,
            "destructiveHint": False,
            "idempotentHint": False,
            "openWorldHint": False,
        },
    },
    {
        "name": "hermes_decode",
        "description": "Decode a React Native Hermes bytecode bundle (.hbc): hermes-decomp (Rust, HBC 40-99) to readable JS first, then hbc-decompiler (pip hermes-dec), hbctool disasm as fallback. Optional function (one Hermes function ID) or modules (Metro module IDs/ranges like '100-150,200') restricts decoding to that target; they are mutually exclusive, require hermes-decomp, and never run the whole-bundle fallbacks. A bundle that is plain JavaScript (an app without Hermes) is reported as such, not decoded.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "apk_path": {"type": "string", "description": "Extracts bundle from APK if provided"},
                "bundle_path": {"type": "string", "description": "Path to the .bundle or .hbc file direct"},
                "output_dir": {"type": "string"},
                "function": {"type": "integer", "description": "Decompile only this Hermes function ID via hermes-decomp (mutually exclusive with modules)"},
                "modules": {"type": "string", "description": "Decompile only these Metro module IDs/ranges, e.g. '100-150,200', via hermes-decomp (mutually exclusive with function)"},
            },
        },
        "annotations": {
            "readOnlyHint": False,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": False,
        },
    },
    {
        "name": "scrcpy_start",
        "description": "Start scrcpy to mirror the device UI and optionally record.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "serial": {"type": "string"},
                "bitrate": {"type": "integer", "default": 4},
                "max_fps": {"type": "integer", "default": 30},
                "record_file": {"type": "string", "description": "Path to save .mp4 recording"},
                "no_display": {"type": "boolean", "default": False},
            },
        },
        "annotations": {
            "readOnlyHint": False,
            "destructiveHint": False,
            "idempotentHint": False,
            "openWorldHint": False,
        },
    },
    {
        "name": "adb_ui_dump",
        "description": (
            "Dump the current device UI via uiautomator as a compact `report`: "
            "one line per interesting element (class, text, desc, id, hint, "
            "bounds, flag tokens), grouped per window, up to 150 per window, "
            "plus `package`, `element_count` and `windows`. For structured "
            "element dicts use ui_tap_selector with dry_run (ui group). "
            "Uses the resident UI Automator service when [ui] resident_service "
            "is enabled (falling back to one-shot uiautomator dump)."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "serial": {"type": "string", "description": "Optional device serial"},
            },
        },
        "annotations": {
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": False,
        },
    },
    {
        "name": "scrcpy_screenshot",
        "description": (
            "Capture a UI screenshot from the device (returns local PNG "
            "path). The PNG signature is located anywhere in adb's output, "
            "its header is validated before writing, and the file is "
            "written atomically (a .partial sibling replaced into place, "
            "mode bits preserved). `display_id` captures a specific "
            "display; when omitted on a multi-display device the first ON "
            "display is auto-selected (`cmd display get-displays`, with a "
            "`dumpsys display` fallback) and every parse failure degrades to "
            "a plain capture with a note instead of failing. `serial` "
            "selects the device (optional)."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "serial": {"type": "string"},
                "output_path": {"type": "string", "description": "Optional custom local path"},
                "display_id": {
                    "type": "integer",
                    "description": "Capture this display: Android's id (0 is the built-in screen) or a SurfaceFlinger id; omitted auto-selects the first ON display on multi-display devices",
                },
            },
        },
        "annotations": {
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": False,
        },
    },
    {
        "name": "ui_tap",
        "description": (
            "Tap pixel coordinates via adb `input tap` (x/y from adb_ui_dump "
            "bounds). Does not wait for the UI to settle; `serial` selects the device (optional)."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "x": {"type": "integer", "description": "X pixel coordinate (0-100000)"},
                "y": {"type": "integer", "description": "Y pixel coordinate (0-100000)"},
                "serial": {"type": "string", "description": "Device serial (optional)"},
            },
            "required": ["x", "y"],
        },
        "annotations": {
            "readOnlyHint": False,
            "destructiveHint": False,
            "idempotentHint": False,
            "openWorldHint": False,
        },
    },
    {
        "name": "ui_swipe",
        "description": (
            "Swipe from (x1,y1) to (x2,y2) via adb `input swipe`; `duration_ms` "
            "defaults to 300 (1-60000). Does not wait for the UI to settle; "
            "`serial` selects the device (optional)."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "x1": {"type": "integer", "description": "Start X coordinate"},
                "y1": {"type": "integer", "description": "Start Y coordinate"},
                "x2": {"type": "integer", "description": "End X coordinate"},
                "y2": {"type": "integer", "description": "End Y coordinate"},
                "duration_ms": {"type": "integer", "default": 300, "description": "Swipe duration in ms"},
                "serial": {"type": "string", "description": "Device serial (optional)"},
            },
            "required": ["x1", "y1", "x2", "y2"],
        },
        "annotations": {
            "readOnlyHint": False,
            "destructiveHint": False,
            "idempotentHint": False,
            "openWorldHint": False,
        },
    },
    {
        "name": "ui_text",
        "description": (
            "Type text into the focused field. ASCII goes through `input text` "
            "(shell-quoted, spaces as %s; a literal `%s` that cannot be typed "
            "exactly is `percent_s_unrepresentable`). A newline types Enter and "
            "a tab types Tab (CRLF is one Enter); other control characters are "
            "refused (`invalid_argument`). Accented Latin that a dead key "
            "composes (é ñ ü ...) is typed as mark+base. Other non-ASCII needs "
            "ADBKeyboard (https://github.com/senzhk/ADBKeyBoard, "
            "com.android.adbkeyboard/.AdbIME): it is enabled and selected if "
            "needed, the text goes in broadcasts of at most 500 code points, "
            "and the previous IME is restored (a failed restore is a non-fatal "
            "`warning`); a failure part-way is `partial_text` with `typed_chars`. Without ADBKeyboard it tries `cmd clipboard set` plus "
            "paste, which overwrites the clipboard; if neither works the result "
            "is `non_ascii_no_fallback` with a `remedy`. `clear: true` empties "
            "the field first (Ctrl+A then DEL, or delete pairs on old Android), "
            "and `text` may then be empty to only clear; the clear runs only "
            "once the text is known to be typeable. `serial` selects the device "
            "(optional)."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "text": {
                    "type": "string",
                    "description": "Text to type; newlines type Enter, tabs type Tab; may be empty with clear",
                },
                "clear": {
                    "type": "boolean",
                    "description": "Clear the focused field before typing (default false)",
                },
                "serial": {"type": "string", "description": "Device serial (optional)"},
            },
            "required": ["text"],
        },
        "annotations": {
            "readOnlyHint": False,
            "destructiveHint": False,
            "idempotentHint": False,
            "openWorldHint": False,
        },
    },
    {
        "name": "ui_tap_selector",
        "description": (
            "Tap the one element matching a selector: `text` (text or desc), "
            "`desc`, `resource_id` (full or short) and `class_name` (full or "
            "short), at least one, ANDed; `exact: false` = case-insensitive "
            "substring; `visible_only` keeps elements whose bounds reach the "
            "screen. Strict: no match is `ui_element_not_found`, several are "
            "`ui_element_ambiguous` with up to 5 candidates, a zero-area match "
            "is `ui_element_bounds_invalid`, and `tappable: false` warns when "
            "the centre lands on another element. `dry_run: true` taps nothing "
            "and returns every match as `matches` (element dicts plus "
            "`tappable` and `name`), capped by `max_results` (1-200, default "
            "50). `serial` selects the device (optional)."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "text": {"type": "string", "description": "Exact text or content-desc to match (or substring with exact=false)"},
                "desc": {"type": "string", "description": "Exact content-desc to match (ANDed with the other criteria)"},
                "resource_id": {"type": "string", "description": "Full or short resource-id to match"},
                "class_name": {"type": "string", "description": "View class (android.widget.Button or Button)"},
                "exact": {"type": "boolean", "description": "Exact equality (default true); false = case-insensitive substring"},
                "dry_run": {"type": "boolean", "description": "Report matches without tapping (default false)"},
                "max_results": {"type": "integer", "description": "Dry-run report cap (1-200, default 50)"},
                "visible_only": {"type": "boolean", "description": "Only elements whose bounds intersect the screen (default false)"},
                "serial": {"type": "string", "description": "Device serial (optional)"},
            },
        },
        "annotations": {
            "readOnlyHint": False,
            "destructiveHint": False,
            "idempotentHint": False,
            "openWorldHint": False,
        },
    },
    {
        "name": "ui_key",
        "description": (
            "Send a key event via adb `input keyevent`; `key` is an Android KeyEvent "
            "name (KEYCODE_ENTER or ENTER) or a numeric keycode. Unknown names are refused "
            "(input keyevent silently ignores them), and so are numbers outside 1-341. "
            "`serial` selects the device (optional)."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "key": {"type": "string", "description": "Android KeyEvent name (KEYCODE_HOME or HOME) or a numeric keycode"},
                "serial": {"type": "string", "description": "Device serial (optional)"},
            },
            "required": ["key"],
        },
        "annotations": {
            "readOnlyHint": False,
            "destructiveHint": False,
            "idempotentHint": False,
            "openWorldHint": False,
        },
    },
    {
        "name": "ui_tap_text",
        "description": (
            "Dump the UI via uiautomator, find elements whose text or content-desc "
            "exactly equals `text`, and tap the centre of bounds; `nth` picks the "
            "match (default 0) and an out-of-range index is an error. "
            "`serial` selects the device (optional)."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "text": {"type": "string", "description": "Exact text or content-desc to tap"},
                "nth": {"type": "integer", "default": 0, "description": "Match index (0-based)"},
                "serial": {"type": "string", "description": "Device serial (optional)"},
            },
            "required": ["text"],
        },
        "annotations": {
            "readOnlyHint": False,
            "destructiveHint": False,
            "idempotentHint": False,
            "openWorldHint": False,
        },
    },
    {
        "name": "ui_tap_id",
        "description": (
            "Dump the UI via uiautomator, find elements whose resource-id "
            "equals `resource_id` — the full id or its short form after the "
            "last `/` — and tap the centre of bounds; a zero-area match is "
            "refused (`ui_element_bounds_invalid`) and when the tap centre "
            "reaches neither the element nor one of its children the ok "
            "result carries a non-fatal `tappable: false`. `nth` picks the "
            "match (default 0) and an out-of-range index is an error. "
            "`serial` selects the device (optional)."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "resource_id": {"type": "string", "description": "Exact resource-id to tap"},
                "nth": {"type": "integer", "default": 0, "description": "Match index (0-based)"},
                "serial": {"type": "string", "description": "Device serial (optional)"},
            },
            "required": ["resource_id"],
        },
        "annotations": {
            "readOnlyHint": False,
            "destructiveHint": False,
            "idempotentHint": False,
            "openWorldHint": False,
        },
    },
    {
        "name": "ui_wait_for",
        "description": (
            "Poll the UI dump until an element matches the criteria, then "
            "return it; at least one of `text`/`resource_id`/`desc`/"
            "`class_name` is required. `text` alone keeps the legacy "
            "text-or-content-desc meaning; every other criterion is a "
            "separate AND clause (`resource_id` matches the full id or its "
            "short form; `class_name` takes the full view class or the "
            "short form); `nth` (0-1000, default 0) selects among matches. "
            "`timeout_s` defaults to 10 (max 120) and is a hard deadline "
            "for the whole call: no dump starts once it is reached, each "
            "dump gets only the remaining time as its timeout, and an "
            "overrunning dump is killed immediately with device-side "
            "uiautomator cleanup. Cancellation kills the running dump and "
            "cleans up before returning. Failures are tool results with "
            "isError and structuredContent {status, reason}: "
            "`timeout_dump_killed` for a killed dump, `timeout_condition` "
            "for deadline expiry. Uses the resident UI Automator service "
            "first when [ui] resident_service is enabled (one-shot dump "
            "fallback on startup/service failure). `interval_ms` defaults "
            "to 500 (50-10000). `serial` selects the device (optional)."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "text": {"type": "string", "description": "Exact text or content-desc to wait for"},
                "resource_id": {"type": "string", "description": "Full or short resource-id to wait for"},
                "desc": {"type": "string", "description": "Exact content-desc to wait for (ANDed)"},
                "class_name": {"type": "string", "description": "View class to wait for (full or short form, ANDed)"},
                "nth": {"type": "integer", "description": "Match index (0-1000, default 0)"},
                "timeout_s": {"type": "number", "default": 10, "description": "Timeout in seconds (0-120)"},
                "interval_ms": {"type": "integer", "default": 500, "description": "Poll interval in ms (50-10000)"},
                "serial": {"type": "string", "description": "Device serial (optional)"},
            },
        },
        "annotations": {
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": False,
        },
    },
    {
        "name": "ui_wait_idle",
        "description": (
            "Wait until the screen stops changing: dumps every `interval_ms` "
            "(100-2000, default 250) until two in a row are at least "
            "`match_percentage` similar (0-100, default 100; lower it on "
            "screens with a clock or animation). `timeout_s` (1-30) is required "
            "and a hard deadline; expiry is `timeout_idle` with "
            "`last_similarity` and `checks`. Returns `idle`, `similarity`, "
            "`checks` and `elapsed_s`. Useful after a launch or a tap. `serial` "
            "selects the device (optional)."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "timeout_s": {"type": "number", "description": "Hard deadline in seconds (1-30, required)"},
                "match_percentage": {"type": "integer", "description": "Similarity two consecutive dumps must reach (0-100, default 100)"},
                "interval_ms": {"type": "integer", "description": "Poll interval in ms (100-2000, default 250)"},
                "serial": {"type": "string", "description": "Device serial (optional)"},
            },
            "required": ["timeout_s"],
        },
        "annotations": {
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": False,
        },
    },
    {
        "name": "adb_send_intent",
        "description": (
            "Send an intent with `am start`/`am broadcast`/`am start-service` "
            "(`type` activity|broadcast|service). Needs at least one of "
            "`action`, `data` (a URI; its scheme is lowercased), `component` "
            "(package/class) and `package`; `mime_type` is optional. `extras` "
            "takes scalars or string arrays with the am type inferred; "
            "`extras_types` maps key to string|int|long|float|double|boolean to "
            "override it (the value must fit). `flags` are Intent.FLAG_* names "
            "(unknown names are refused); activities always get "
            "FLAG_ACTIVITY_NEW_TASK. Errors: `am_permission_denied` (with the "
            "required permission) or `am_failed` with am's output. To open a "
            "URL or deep link: type=activity, "
            "action=android.intent.action.VIEW, data=<uri>. `serial` selects "
            "the device (optional)."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "type": {
                    "type": "string",
                    "enum": ["activity", "broadcast", "service"],
                    "description": "Intent kind (required)",
                },
                "action": {"type": "string", "description": "Intent action, e.g. android.intent.action.VIEW"},
                "data": {"type": "string", "description": "Data URI (scheme required; the scheme is lowercased)"},
                "component": {"type": "string", "description": "Component as package/class, e.g. com.example/.MainActivity"},
                "package": {"type": "string", "description": "Package restriction (-p)"},
                "mime_type": {"type": "string", "description": "MIME type (-t)"},
                "extras": {
                    "type": "object",
                    "description": "Extra values: scalars or arrays of strings; am type inferred or set by extras_types",
                },
                "extras_types": {
                    "type": "object",
                    "description": "key → string|int|long|float|double|boolean, overriding inference",
                },
                "flags": {
                    "type": "array",
                    "items": {
                        "type": "string",
                        "enum": [
                            "FLAG_ACTIVITY_BROUGHT_TO_FRONT", "FLAG_ACTIVITY_CLEAR_TOP",
                            "FLAG_ACTIVITY_CLEAR_WHEN_TASK_RESET", "FLAG_ACTIVITY_EXCLUDE_FROM_RECENTS",
                            "FLAG_ACTIVITY_FORWARD_RESULT", "FLAG_ACTIVITY_LAUNCHED_FROM_HISTORY",
                            "FLAG_ACTIVITY_MULTIPLE_TASK", "FLAG_ACTIVITY_NEW_DOCUMENT",
                            "FLAG_ACTIVITY_NEW_TASK", "FLAG_ACTIVITY_NO_ANIMATION",
                            "FLAG_ACTIVITY_NO_HISTORY", "FLAG_ACTIVITY_NO_USER_ACTION",
                            "FLAG_ACTIVITY_PREVIOUS_IS_TOP", "FLAG_ACTIVITY_REORDER_TO_FRONT",
                            "FLAG_ACTIVITY_RESET_TASK_IF_NEEDED", "FLAG_ACTIVITY_SINGLE_TOP",
                            "FLAG_ACTIVITY_TASK_ON_HOME", "FLAG_DEBUG_LOG_RESOLUTION",
                            "FLAG_FROM_BACKGROUND", "FLAG_GRANT_READ_URI_PERMISSION",
                            "FLAG_GRANT_WRITE_URI_PERMISSION", "FLAG_GRANT_PERSISTABLE_URI_PERMISSION",
                            "FLAG_GRANT_PREFIX_URI_PERMISSION", "FLAG_RECEIVER_REGISTERED_ONLY",
                            "FLAG_RECEIVER_REPLACE_PENDING", "FLAG_RECEIVER_FOREGROUND",
                            "FLAG_RECEIVER_NO_ABORT", "FLAG_RECEIVER_EXCLUDE_BACKGROUND",
                            "FLAG_RECEIVER_INCLUDE_BACKGROUND", "FLAG_RECEIVER_VISIBLE_TO_INSTANT_APPS",
                            "FLAG_RECEIVER_OFFLOAD",
                        ],
                    },
                    "description": "Intent.FLAG_* names (one of the enum values; activities also get FLAG_ACTIVITY_NEW_TASK)",
                },
                "serial": {"type": "string", "description": "Device serial (optional)"},
            },
            "required": ["type"],
        },
        "annotations": {
            "readOnlyHint": False,
            "destructiveHint": False,
            "idempotentHint": False,
            "openWorldHint": False,
        },
    },
    {
        "name": "adb_app_launch",
        "description": (
            "Launch an app: resolve its launcher via `cmd package "
            "resolve-activity --brief -c android.intent.category.LAUNCHER` "
            "and start that component with `am start -n`; when resolution "
            "fails, fall back to `monkey -p <pkg> -c "
            "android.intent.category.LAUNCHER 1`; both failing is "
            "`no_launch_activity` with the raw output. Optional `locale` "
            "(BCP47 list such as 'de-DE' or 'en-US,fr'; anything else is "
            "refused) is applied first via `cmd locale "
            "set-app-locales` (Android 13+; a failure is a non-fatal "
            "warning). `serial` selects the device (optional)."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "package": {"type": "string", "description": "Package to launch"},
                "locale": {"type": "string", "description": "BCP47 locale list applied before launching (Android 13+)"},
                "serial": {"type": "string", "description": "Device serial (optional)"},
            },
            "required": ["package"],
        },
        "annotations": {
            "readOnlyHint": False,
            "destructiveHint": False,
            "idempotentHint": False,
            "openWorldHint": False,
        },
    },
    {
        "name": "adb_app_stop",
        "description": (
            "`am force-stop <package>` — kills every process and clears "
            "saved state (stronger than a background kill; intended for "
            "RE state resets). `serial` selects the device (optional)."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "package": {"type": "string"},
                "serial": {"type": "string", "description": "Device serial (optional)"},
            },
            "required": ["package"],
        },
        "annotations": {
            "readOnlyHint": False,
            "destructiveHint": True,
            "idempotentHint": True,
            "openWorldHint": False,
        },
    },
    {
        "name": "adb_app_pull",
        "description": (
            "Pull an installed app off the device: every APK `pm path` lists (base and "
            "splits) into `<output_dir>/<package>/<versionCode>/` (default output_dir: "
            "the data folder's `apps/`), with size and sha256 each, plus the version from "
            "dumpsys. No root needed. Refuses a folder that already holds a pull "
            "(`output_exists`); a failed pull leaves nothing behind. `merge: true` also "
            "writes `<package>-merged.apk` there with APKEditor (unsigned; a single-APK app "
            "has nothing to merge). `serial` selects the device (optional)."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "package": {"type": "string"},
                "output_dir": {"type": "string", "description": "Host folder (default: data folder apps/)"},
                "merge": {"type": "boolean", "description": "Also merge the splits into one APK (default false)"},
                "serial": {"type": "string", "description": "Device serial (optional)"},
            },
            "required": ["package"],
        },
        "annotations": {
            "readOnlyHint": False,
            "destructiveHint": False,
            "idempotentHint": False,
            "openWorldHint": False,
        },
    },
    {
        "name": "adb_crash_log",
        "description": (
            "Recent crashes, newest first, from the logcat crash buffer and dropbox "
            "(Java and native; no root) and /data/tombstones (native; root): process, "
            "pid, time, the exception or signal/cause/abort message, and up to 20 frames; "
            "each native tombstone frame also gets a `frames_detail` entry (`index`, hex `pc`, "
            "and `pc_candidates` — raw first, then ARM64 56/48/40/39-bit PAC/TBI-stripped "
            "candidates for symbol lookup; empty for pc 0; `frames` strings are unchanged); "
            "each Java `Caused by:` comes apart in `causes` with its own frames. A native "
            "crash seen only in logcat has no frames, and its process name may be cut to "
            "the last 15 characters (`process_truncated`). "
            "`package` filters (subprocesses too), `sources` picks logcat/dropbox/"
            "tombstones, `limit` 1-20 (default 5). `mapping_path` retraces Java frames "
            "through an R8/ProGuard mapping.txt (inlined frames included) and warns when "
            "the trace's r8-map-id differs. `serial` selects the device (optional)."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "package": {"type": "string", "description": "Only this app's crashes (optional)"},
                "sources": {"type": "array", "items": {"type": "string", "enum": ["logcat", "dropbox", "tombstones"]}},
                "limit": {"type": "integer", "minimum": 1, "maximum": 20},
                "mapping_path": {"type": "string", "description": "mapping.txt to retrace Java frames (optional)"},
                "serial": {"type": "string", "description": "Device serial (optional)"},
            },
        },
        "annotations": {
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": False,
        },
    },
    {
        "name": "adb_app_data",
        "description": (
            "Snapshot an app's private data folder (/data/data/<package>) through su, or "
            "run-as for a debuggable app, into `<output_dir>/<package>/data-<time>/` "
            "(default output_dir: the data folder's `apps/`; owner-only), and summarize it: "
            "shared_prefs entries, each SQLite database's tables with columns, row counts "
            "and 3 sample rows, and the largest files. cache/ and code_cache/ are left out "
            "unless `include_cache`; a folder above `max_mb` (default 256, measured with its "
            "cache) is refused (`too_large`). Links and special files are not copied; tar's warnings "
            "(a socket, a file that vanished) come back as `device_warnings`. `serial` selects the "
            "device (optional)."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "package": {"type": "string"},
                "output_dir": {"type": "string", "description": "Host folder (default: data folder apps/)"},
                "include_cache": {"type": "boolean"},
                "max_mb": {"type": "integer", "minimum": 1, "maximum": 4096},
                "serial": {"type": "string", "description": "Device serial (optional)"},
            },
            "required": ["package"],
        },
        "annotations": {
            "readOnlyHint": False,
            "destructiveHint": False,
            "idempotentHint": False,
            "openWorldHint": False,
        },
    },
    {
        "name": "adb_app_clear",
        "description": (
            "`pm clear <package>` — wipes the app's data (settings, "
            "databases, files), stops its processes and clears granted "
            "runtime permissions. This changes device state. Success "
            "requires `Success` in pm's output; anything else is "
            "`pm_failed` with the raw output. `serial` selects the device "
            "(optional)."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "package": {"type": "string"},
                "serial": {"type": "string", "description": "Device serial (optional)"},
            },
            "required": ["package"],
        },
        "annotations": {
            "readOnlyHint": False,
            "destructiveHint": True,
            "idempotentHint": True,
            "openWorldHint": False,
        },
    },
    {
        "name": "adb_app_foreground",
        "description": (
            "The foreground app and activity, read-only: prefers "
            "`dumpsys activity activities`'s `topResumedActivity`/"
            "`mResumedActivity` record and falls back to `dumpsys window`'s "
            "`mCurrentFocus` (then `activity_source` is `window_focus`). "
            "`serial` selects the device (optional)."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "serial": {"type": "string", "description": "Device serial (optional)"},
            },
        },
        "annotations": {
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": False,
        },
    },
    {
        "name": "ui_scroll_to",
        "description": (
            "Scroll until an element matching the selector is on screen. "
            "Criteria `text` (text or desc), `desc`, `resource_id` (full or "
            "short) and `class_name` (full or short) AND together, at least one "
            "required; `exact: false` = case-insensitive substring. `direction` "
            "names where the content moves: `down` reveals content below (the "
            "finger swipes up), `up` content above, `left`/`right` likewise. "
            "Swipes run inside the nearest scrollable ancestor of a match, else "
            "the deepest scrollable node. It stops with `container_exhausted` "
            "when the container stops changing, `ui_element_not_found` after "
            "`max_scrolls` (1-10, default 5), `no_scrollable_container`, or "
            "`timeout_condition` at `timeout_s` (1-30, default 20). Returns the "
            "element, `bounds`, `name` and `scrolls`. `serial` selects the "
            "device (optional)."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "text": {"type": "string", "description": "Exact text or content-desc to scroll to"},
                "desc": {"type": "string", "description": "Exact content-desc (ANDed)"},
                "resource_id": {"type": "string", "description": "Full or short resource-id (ANDed)"},
                "class_name": {"type": "string", "description": "View class, full or short form (ANDed)"},
                "exact": {"type": "boolean", "description": "Exact equality (default true); false = case-insensitive substring"},
                "direction": {"type": "string", "enum": ["up", "down", "left", "right"], "description": "Where the content should move (required)"},
                "max_scrolls": {"type": "integer", "description": "Maximum swipes (1-10, default 5)"},
                "timeout_s": {"type": "number", "description": "Hard deadline in seconds (1-30, default 20)"},
                "serial": {"type": "string", "description": "Device serial (optional)"},
            },
            "required": ["direction"],
        },
        "annotations": {
            "readOnlyHint": False,
            "destructiveHint": False,
            "idempotentHint": False,
            "openWorldHint": False,
        },
    },
    {
        "name": "adb_shell_start",
        "description": (
            "Run a long shell command in the background (tcpdump, logcat, top). "
            "`command` is one argv element parsed by the device shell, as in "
            "adb_shell. Returns a `process_id` for adb_shell_output and "
            "adb_shell_kill. The job is killed at `timeout_minutes` (1-120, "
            "default 30) or when the server stops; at most 8 run at once "
            "(`shell_slot_limit`). Each job keeps the first and last 512 KiB of "
            "output and counts what it drops between them. There is no command "
            "filter: hide the tool with ANDROID_RE_MCP_DISABLE_TOOLS if needed. "
            "`serial` selects the device (optional)."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "command": {"type": "string", "description": "Device shell command (one argv element)"},
                "timeout_minutes": {"type": "number", "description": "Hard timeout in minutes (1-120, default 30)"},
                "serial": {"type": "string", "description": "Device serial (optional)"},
            },
            "required": ["command"],
        },
        "annotations": {
            "readOnlyHint": False,
            "destructiveHint": False,
            "idempotentHint": False,
            "openWorldHint": False,
        },
    },
    {
        "name": "adb_shell_output",
        "description": (
            "Read a background shell job's output, or list the jobs when "
            "`process_id` is omitted (`state` running|exited|killed|timed_out, "
            "`exit_code`, `failure`; the last 8 finished jobs are kept). A read "
            "starts at byte `offset` (default 0) and returns at most 64 KiB "
            "(ANDROID_RE_MCP_MAX_SHELL_READ_KIB) as UTF-8, never splitting a "
            "character (bytes that are not UTF-8 appear as U+FFFD); continue "
            "from `next_offset` while `has_more_output` is true. "
            "`output_offset` is where the read really started when `offset` "
            "fell in the dropped middle, and `output_dropped_bytes` counts the "
            "dropped bytes. `wait_seconds` (0-30) waits for new output. "
            "Finished jobs add `done`, `exit_code` and `failure`."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "process_id": {"type": "integer", "description": "Job id from adb_shell_start; omit to list the jobs"},
                "offset": {"type": "integer", "description": "Absolute byte offset to read from (default 0)"},
                "wait_seconds": {"type": "number", "description": "Wait for new output (0-30, default 0)"},
            },
        },
        "annotations": {
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": False,
        },
    },
    {
        "name": "adb_shell_kill",
        "description": (
            "Kill a running background shell job: SIGKILL to its process "
            "group (the job was spawned with start_new_session). Killing "
            "an already-finished job reports its final state instead. "
            "`process_id` comes from adb_shell_start."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "process_id": {"type": "integer", "description": "Job id from adb_shell_start"},
            },
            "required": ["process_id"],
        },
        "annotations": {
            "readOnlyHint": False,
            "destructiveHint": False,
            "idempotentHint": False,
            "openWorldHint": False,
        },
    },
    # ── Network ────────────────────────────────────────────────────────────
    {
        "name": "mitm_start",
        "description": (
            "Start mitmdump. mode regular (default): a proxy on 127.0.0.1:port; point the device's proxy or an "
            "adb reverse at it. mode wireguard: mitmproxy's WireGuard server on UDP wireguard_port (default "
            "51820); returns the client config for the WireGuard app, so every app's traffic goes through the "
            "proxy, proxy-unaware Flutter and Cronet apps included (the phone must reach the host over UDP). "
            "mode transparent (device-extra group, needs package and root): su iptables send that app's TCP "
            "80/443 to an adb reverse of the proxy port and drop its IPv6 and QUIC so it falls back; every rule "
            "is listed and mitm_stop removes exactly those. ignore_hosts or allow_hosts (regex lists) let "
            "pinned hosts pass untouched; modify_headers and modify_body take mitmproxy rewrite patterns "
            "(/flow-filter/name/value) for tampering tests."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "port": {"type": "integer", "default": 8080},
                "mode": {"type": "string", "enum": ["regular", "wireguard", "transparent"], "default": "regular"},
                "wireguard_port": {"type": "integer", "default": 51820},
                "ignore_hosts": {"type": "array", "items": {"type": "string"},
                                 "description": "Regexes of hosts whose TLS passes through untouched"},
                "allow_hosts": {"type": "array", "items": {"type": "string"},
                                "description": "Regexes of the only hosts intercepted (not with ignore_hosts)"},
                "modify_headers": {"type": "array", "items": {"type": "string"},
                                   "description": "mitmproxy modify_headers patterns, e.g. /~q/User-Agent/test"},
                "modify_body": {"type": "array", "items": {"type": "string"},
                                "description": "mitmproxy modify_body patterns, e.g. /~s/false/true"},
            },
        },
        "annotations": {
            "readOnlyHint": False,
            "destructiveHint": False,
            "idempotentHint": False,
            "openWorldHint": False,
        },
    },
    {
        "name": "mitm_replay",
        "description": (
            "Resend one captured HTTP flow from this host with mitmdump's client replay and save the result as a "
            "new capture: pick it by index (from mitm_read_flows) or flow_id, optionally edit method, url, "
            "headers and query (name → value, null removes) and body. Returns the replayed request and its "
            "response. The device is not involved; the request goes out from the host."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "capture_path": {"type": "string", "description": "Defaults to the running capture"},
                "index": {"type": "integer", "description": "Position among the capture's HTTP flows"},
                "flow_id": {"type": "string"},
                "edits": {
                    "type": "object",
                    "properties": {
                        "method": {"type": "string"},
                        "url": {"type": "string"},
                        "headers": {"type": "object", "additionalProperties": {"type": ["string", "null"]}},
                        "query": {"type": "object", "additionalProperties": {"type": ["string", "null"]}},
                        "body": {"type": "string"},
                    },
                    "additionalProperties": False,
                },
                "timeout": {"type": "integer", "default": 60},
            },
        },
        "annotations": {
            "readOnlyHint": False,
            "destructiveHint": False,
            "idempotentHint": False,
            "openWorldHint": True,
        },
    },
    {
        "name": "mitm_stop",
        "description": "Stop mitmproxy and return the capture file path.",
        "inputSchema": {"type": "object", "properties": {}},
        "annotations": {
            "readOnlyHint": False,
            "destructiveHint": False,
            "idempotentHint": False,
            "openWorldHint": False,
        },
    },
    {
        "name": "ssl_kill_switch",
        "description": "Inject ssl-kill-switch2 Frida script to bypass SSL pinning.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "package": {"type": "string"},
                "serial": {"type": "string", "description": "Device serial for the USB fallback, needed when more than one device is connected (a configured or stealth endpoint that answers is used first)"},
            },
            "required": ["package"],
        },
        "annotations": {
            "readOnlyHint": False,
            "destructiveHint": False,
            "idempotentHint": False,
            "openWorldHint": False,
        },
    },
    {
        "name": "mitm_install_ca",
        "description": (
            "Stage a PEM CA certificate into the KernelSU system-CA module on the "
            "device (the module merges it into the system trust store at boot, "
            "additively). Refuses a missing module, an unparseable PEM and "
            "private-key locations instead of guessing. Needs openssl on the "
            "host and root on the device; a reboot activates the cert."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "pem_path": {"type": "string",
                             "description": "Host PEM certificate to stage; defaults to "
                                            "~/.mitmproxy/mitmproxy-ca-cert.pem of the server HOME. "
                                            "Private-key locations are refused."},
                "module_dir": {"type": "string",
                               "description": "Absolute device directory of the installed "
                                              "system-CA module; refuses when module.prop is "
                                              "absent (default /data/adb/modules/mitm-ca-system)"},
                "serial": {"type": "string", "description": "Device serial (adb -s)"},
                "reboot": {"type": "boolean",
                           "description": "Only when intended: reboot after staging, wait for "
                                          "boot and verify the cert is in the merged apex store "
                                          "(default false: report reboot_required instead)"},
            },
        },
        "annotations": {
            "readOnlyHint": False,
            "destructiveHint": True,
            "idempotentHint": False,
            "openWorldHint": False,
        },
    },
    {
        "name": "traffic_diagnose",
        "description": (
            "Read-only check of why device traffic would not reach the proxy: the "
            "global http_proxy setting, what receives it (adb reverse to a host "
            "listener, or an on-device proxy app found in /proc/net/tcp), the CA "
            "in the system store (byte-compared, so a stale CA with the same "
            "subject fails), and a VPN that could bypass the proxy. Returns "
            "pass/warn/fail/skip per check, a verdict and next_steps; changes "
            "nothing. Does not detect certificate pinning."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "port": {"type": "integer",
                         "description": "Host port the proxy listens on; defaults to this "
                                        "server's running mitmdump, else unchecked (8080 in fixes)"},
                "pem_path": {"type": "string",
                             "description": "Host PEM CA to look for in the system store; defaults "
                                            "to ~/.mitmproxy/mitmproxy-ca-cert.pem of the server HOME "
                                            "(skipped when absent). Private-key locations are refused."},
                "serial": {"type": "string", "description": "Device serial (adb -s)"},
            },
        },
        "annotations": {
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": False,
        },
    },
    # ── ProxyPin bridge (on-device capture app, MCP over loopback HTTP) ───
    {
        "name": "proxypin_connect",
        "description": (
            "Reach the ProxyPin app's built-in MCP server on the device: adb "
            "forward + bearer token (config [proxypin] token, else read off the "
            "device with root). Starts the app via monkey when the endpoint is "
            "down unless start_app is false. Reports the server info, live tool "
            "count, app version against the pinned build (mismatch is a warning, "
            "not a refusal) and the token source."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "start_app": {"type": "boolean",
                              "description": "launch com.network.proxy via monkey when the MCP "
                                             "endpoint is unreachable (default true)"},
                "port": {"type": "integer", "description": "MCP port, default 9127 "
                                                           "(config.toml [proxypin] port)"},
                "serial": {"type": "string", "description": "Device serial (adb -s)"},
            },
        },
        "annotations": {
            "readOnlyHint": False,
            "destructiveHint": False,
            "idempotentHint": False,
            "openWorldHint": False,
        },
    },
    {
        "name": "proxypin_status",
        "description": (
            "ProxyPin capture state without starting anything: MCP endpoint up "
            "or down (with the reason and a hint when down), the app's running "
            "state and version against the pin, and get_proxy_status when "
            "reachable (recording, proxy port, SSL interception, buffered flows)."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "port": {"type": "integer", "description": "MCP port, default 9127"},
                "serial": {"type": "string", "description": "Device serial (adb -s)"},
            },
        },
        "annotations": {
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": False,
        },
    },
    {
        "name": "proxypin_tools",
        "description": (
            "List ProxyPin's live MCP tools: name, first description line and "
            "required arguments, capped server-wide. Invoke them with proxypin_call."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "start_app": {"type": "boolean",
                              "description": "launch the app when the MCP endpoint is down "
                                             "(default true)"},
                "port": {"type": "integer", "description": "MCP port, default 9127"},
                "serial": {"type": "string", "description": "Device serial (adb -s)"},
            },
        },
        "annotations": {
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": False,
        },
    },
    {
        "name": "proxypin_call",
        "description": (
            "Call any ProxyPin MCP tool by name with an arguments object. The "
            "name is validated against the live tools/list (one refresh before "
            "refusing) and the arguments against that tool's schema (required "
            "keys and basic types are checked, refusing instead of forwarding "
            "a malformed call). Text blocks are capped at max_chars with an "
            "honest truncation marker; isError is passed through."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "tool": {"type": "string", "description": "ProxyPin tool name, e.g. list_flows"},
                "arguments": {"type": ["object", "null"],
                              "description": "arguments for that tool (validated against its "
                                             "live schema; null behaves as {}) — the MCP layer "
                                             "must accept null so the handler can normalize it"},
                "max_chars": {"type": "integer", "description": "cap per returned text block, "
                                                                "default 20000, hard cap 200000"},
                "start_app": {"type": "boolean",
                              "description": "launch the app when the MCP endpoint is down "
                                             "(default true)"},
                "port": {"type": "integer", "description": "MCP port, default 9127"},
                "serial": {"type": "string", "description": "Device serial (adb -s)"},
            },
            "required": ["tool"],
        },
        "annotations": {
            "readOnlyHint": False,
            "destructiveHint": False,
            "idempotentHint": False,
            "openWorldHint": False,
        },
    },
    # ── Signing ────────────────────────────────────────────────────────────
    {
        "name": "apk_sign",
        "description": (
            "Sign an APK with uber-apk-signer using config.toml [signing] settings. apk_paths signs\n"
            "a split set (base and splits) with the same key, re-signing parts that are already\n"
            "signed; one failure fails the call and names the file."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "apk_path": {"type": "string", "description": "One APK (give this or apk_paths)"},
                "apk_paths": {"type": "array", "items": {"type": "string"}, "minItems": 1, "maxItems": 64,
                              "description": "A split set to sign with one key"},
            },
        },
        "annotations": {
            "readOnlyHint": False,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": False,
        },
    },
    {
        "name": "apk_rebuild_sign",
        "description": "Rebuild smali directory into APK then sign it.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "smali_dir": {"type": "string", "description": "apktool output directory"},
            },
            "required": ["smali_dir"],
        },
        "annotations": {
            "readOnlyHint": False,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": False,
        },
    },
    # ── Memory ─────────────────────────────────────────────────────────────
    {
        "name": "memory_read",
        "description": "Read the per-target session memory file.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "package": {"type": "string"},
            },
            "required": ["package"],
        },
        "annotations": {
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": False,
        },
    },
    {
        "name": "memory_write",
        "description": "Write updated content to the per-target session memory file.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "package": {"type": "string"},
                "content": {"type": "string"},
            },
            "required": ["package", "content"],
        },
        "annotations": {
            "readOnlyHint": False,
            "destructiveHint": False,
            "idempotentHint": False,
            "openWorldHint": False,
        },
    },
    # ── Vulnerability sweep, findings, runtime & supply chain ──────────────
    {
        "name": "vuln_sweep",
        "description": (
            "Deterministic OWASP MAS vulnerability sweep: fast static checks (manifest flags, "
            "exported components, cleartext/NSC trust and pins, backup, secrets fused across "
            "apkleaks and framework/native strings, cleartext URLs, weak-crypto string indicators, "
            "native PIE/canary hardening, APK signature, dangerous permissions, supply-chain "
            "inventory) and an optional deep tier (quark behaviour rules + crypto API "
            "usage). Returns per-stage statuses, a per-control coverage matrix with reasons, "
            "finding leads mapped to MASVS/MASWE/MASTG IDs, and explicit limitations; record=true "
            "merges findings into the per-package findings store."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "apk_path": {"type": "string", "description": "Absolute path to the APK"},
                "tier": {
                    "type": "string",
                    "enum": ["fast", "deep"],
                    "default": "fast",
                    "description": "fast runs static checks and string/native stages; deep adds quark-engine and find_crypto_usage",
                },
                "sbom_path": {
                    "type": "string",
                    "description": "Optional CycloneDX JSON SBOM path; enables dependency vulnerability checks and provenance validation",
                },
                "record": {
                    "type": "boolean",
                    "default": False,
                    "description": "When true, merge the sweep findings into the per-package findings store",
                },
            },
            "required": ["apk_path"],
        },
        "annotations": {
            "readOnlyHint": False,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": False,
        },
    },
    {
        "name": "framework_strings",
        "description": (
            "Extract and pattern-scan strings across non-Java and native app layers: DEX string "
            "tables, APK assets (JS/Hermes bundles, configs), Flutter libapp.so/libflutter.so, "
            "Unity IL2CPP global-metadata.dat, native libraries, and an optional decoded output "
            "directory. Flags URLs, cleartext HTTP URLs, secret patterns, weak-crypto string "
            "indicators and an optional custom regex, with source/layer provenance and honest "
            "caps; extraction is heuristic printable-string scanning."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "apk_path": {"type": "string", "description": "Absolute path to the APK"},
                "abi": {
                    "type": "string",
                    "description": "ABI to scan for Flutter/native libraries (arm64-v8a, armeabi-v7a, x86_64, x86); default arm64-v8a, or the APK's own ABI when it has no arm64-v8a",
                },
                "min_len": {
                    "type": "integer",
                    "default": 6,
                    "description": "Minimum extracted string length (1-128, default 6)",
                },
                "decoded_dir": {
                    "type": "string",
                    "description": "Optional directory of decoded artifacts (hermes_decode output, Blutter dumps, il2cpp_dump output) to scan as text",
                },
                "pattern": {
                    "type": "string",
                    "description": "Optional Python regex to match across extracted strings",
                },
            },
            "required": ["apk_path"],
        },
        "annotations": {
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": False,
        },
    },
    {
        "name": "findings_add",
        "description": (
            "Add one structured finding to the per-package findings store (atomic JSON under the "
            "server data directory). Re-adding the same fingerprint merges fields/evidence and "
            "returns duplicate=true. Findings carry MASVS/MASWE/MASTG IDs, severity, confidence, "
            "status (lead/confirmed/dismissed) and evidence records."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "package": {"type": "string", "description": "Android package name"},
                "title": {"type": "string", "description": "Short finding title"},
                "masvs": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": "MASVS control IDs, e.g. MASVS-STORAGE-1",
                },
                "maswe": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": "MASWE weakness IDs, e.g. MASWE-0004",
                },
                "mastg_tests": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": "MASTG test/technique IDs, e.g. MASTG-TEST-0212",
                },
                "severity": {
                    "type": "string",
                    "enum": ["info", "low", "medium", "high", "critical"],
                    "default": "medium",
                },
                "confidence": {
                    "type": "string",
                    "enum": ["low", "medium", "high"],
                    "default": "medium",
                },
                "status": {
                    "type": "string",
                    "enum": ["lead", "confirmed", "dismissed"],
                    "default": "lead",
                },
                "description": {"type": "string"},
                "impact": {"type": "string"},
                "recommendation": {"type": "string"},
                "evidence": {
                    "type": "array",
                    "items": {
                        "type": "object",
                        "properties": {
                            "tool": {"type": "string"},
                            "artifact": {"type": "string"},
                            "artifact_sha256": {"type": "string"},
                            "location": {"type": "string"},
                            "snippet": {"type": "string"},
                            "provenance": {
                                "type": "string",
                                "enum": ["static_observed", "device_observed", "inferred", "unknown"],
                            },
                        },
                    },
                    "description": "Evidence objects (tool, artifact, artifact_sha256, location, snippet, provenance)",
                },
            },
            "required": ["package", "title"],
        },
        "annotations": {
            "readOnlyHint": False,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": False,
        },
    },
    {
        "name": "findings_list",
        "description": "List structured findings for a package, with optional status/severity filters, counts and an honest limit/truncation marker.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "package": {"type": "string", "description": "Android package name"},
                "status": {
                    "type": "string",
                    "enum": ["lead", "confirmed", "dismissed"],
                    "description": "Filter by status",
                },
                "severity": {
                    "type": "string",
                    "enum": ["info", "low", "medium", "high", "critical"],
                    "description": "Filter by severity",
                },
                "limit": {
                    "type": "integer",
                    "default": 200,
                    "description": "Maximum findings returned (1-1000, default 200)",
                },
            },
            "required": ["package"],
        },
        "annotations": {
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": False,
        },
    },
    {
        "name": "findings_update",
        "description": (
            "Update a stored finding by finding_id: status, severity, confidence, description, "
            "impact, recommendation and/or append evidence entries; timestamps and fingerprint "
            "are refreshed."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "package": {"type": "string", "description": "Android package name"},
                "finding_id": {"type": "string", "description": "Finding id from findings_add/list, e.g. F-0123456789ab"},
                "status": {"type": "string", "enum": ["lead", "confirmed", "dismissed"]},
                "severity": {"type": "string", "enum": ["info", "low", "medium", "high", "critical"]},
                "confidence": {"type": "string", "enum": ["low", "medium", "high"]},
                "description": {"type": "string"},
                "impact": {"type": "string"},
                "recommendation": {"type": "string"},
                "evidence": {
                    "type": "array",
                    "items": {
                        "type": "object",
                        "properties": {
                            "tool": {"type": "string"},
                            "artifact": {"type": "string"},
                            "artifact_sha256": {"type": "string"},
                            "location": {"type": "string"},
                            "snippet": {"type": "string"},
                            "provenance": {
                                "type": "string",
                                "enum": ["static_observed", "device_observed", "inferred", "unknown"],
                            },
                        },
                    },
                    "description": "Additional evidence objects to append",
                },
            },
            "required": ["package", "finding_id"],
        },
        "annotations": {
            "readOnlyHint": False,
            "destructiveHint": True,
            "idempotentHint": True,
            "openWorldHint": False,
        },
    },
    {
        "name": "findings_report",
        "description": (
            "Export a package's stored findings as native JSON, SARIF 2.1.0 (with the OWASP MASVS "
            "taxonomy and per-rule properties), Markdown, or CycloneDX 1.6 JSON. Dismissed "
            "findings are excluded unless include_dismissed=true; output_path writes the report "
            "to a .json/.sarif/.md file."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "package": {"type": "string", "description": "Android package name"},
                "format": {
                    "type": "string",
                    "enum": ["json", "sarif", "markdown", "cyclonedx"],
                    "default": "json",
                    "description": "Report format (default json)",
                },
                "output_path": {
                    "type": "string",
                    "description": "Optional absolute output file path (.json, .sarif or .md); the report is also returned inline",
                },
                "include_dismissed": {
                    "type": "boolean",
                    "default": False,
                    "description": "Include findings with status dismissed in the report",
                },
            },
            "required": ["package"],
        },
        "annotations": {
            "readOnlyHint": False,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": False,
        },
    },
    {
        "name": "runtime_monitor",
        "description": (
            "Supervised one-shot runtime confirmation: snapshots adb device state, optionally "
            "captures logcat with a filter, spawns the package with a built-in Frida monitor "
            "script for duration_s, forwards config, drains normalized messages/logcat "
            "observations and always detaches/stops. State-changing (spawns the app); output is "
            "labelled device-observed evidence."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "package": {"type": "string", "description": "Android package name"},
                "script_name": {
                    "type": "string",
                    "description": "Built-in Frida script name from frida_list_scripts (e.g. storage_monitor, crypto_monitor, network_monitor, method_tracer)",
                },
                "duration_s": {
                    "type": "number",
                    "default": 10,
                    "description": "Bounded monitor window in seconds (0.1-300, default 10)",
                },
                "config": {
                    "type": "object",
                    "description": "Optional config object posted to the Frida script as {'type':'config', ...}",
                },
                "serial": {"type": "string", "description": "Device serial (adb -s) for the state snapshot and logcat; Frida uses the configured or stealth endpoint when one answers, else this USB device (output.frida.device names it)"},
                "logcat_filter": {
                    "type": "string",
                    "description": "Optional single-line adb logcat filter (e.g. *:V) to capture during the run",
                },
            },
            "required": ["package", "script_name"],
        },
        "annotations": {
            "readOnlyHint": False,
            "destructiveHint": False,
            "idempotentHint": False,
            "openWorldHint": False,
        },
    },
    {
        "name": "supply_chain_audit",
        "description": (
            "Supply-chain inventory without overclaiming: hashes native libraries, infers "
            "bundled SDK/framework markers from APK entries and DEX strings, and optionally "
            "validates a CycloneDX JSON SBOM (components, vulnerabilities, metadata/provenance "
            "checks against the APK identity). No CVE database is queried; vulnerabilities are "
            "reported only when the supplied SBOM carries them."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "apk_path": {"type": "string", "description": "Absolute path to the APK"},
                "sbom_path": {
                    "type": "string",
                    "description": "Optional CycloneDX JSON SBOM file path",
                },
            },
            "required": ["apk_path"],
        },
        "annotations": {
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": False,
        },
    },
    {
        "name": "content_query",
        "description": (
            "Query a content provider on the device (`content query`, as the adb shell user): "
            "`uri` content://authority/path, `projection` column names, `where` and `sort` "
            "SQL fragments the provider may or may not accept, `limit` rows returned (1-500, "
            "default 50). Rows come back as column maps (NULL becomes null; pass `projection` "
            "so a value holding ', name=' is not split). Refusals carry a reason: "
            "permission_denied (not exported or permission-protected), provider_not_found, "
            "query_failed. Shell holds permissions an app lacks, so rows read here do not "
            "prove a third-party app can read them. `serial` selects the device (optional)."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "uri": {"type": "string", "description": "content://authority[/path]"},
                "projection": {"type": "array", "items": {"type": "string"}, "maxItems": 64},
                "where": {"type": "string", "description": "Selection, e.g. name='x' (optional)"},
                "sort": {"type": "string", "description": "Sort order, e.g. _id DESC (optional)"},
                "limit": {"type": "integer", "minimum": 1, "maximum": 500},
                "serial": {"type": "string", "description": "Device serial (optional)"},
            },
            "required": ["uri"],
        },
        "annotations": {
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": False,
        },
    },
    # ── Setup ──────────────────────────────────────────────────────────────
    {
        "name": "check_tools",
        "description": "Check availability of all required tools; returns structured JSON.",
        "inputSchema": {"type": "object", "properties": {}},
        "annotations": {
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": False,
        },
    },
    {
        "name": "install_tool",
        "description": "Attempt to install a missing tool.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "tool_name": {"type": "string"},
            },
            "required": ["tool_name"],
        },
        "annotations": {
            "readOnlyHint": False,
            "destructiveHint": True,
            "idempotentHint": False,
            "openWorldHint": True,
        },
    },
    # ── device-extra group (opt-in: ANDROID_RE_MCP_TOOL_GROUPS=device-extra) ──
    {
        "name": "ui_scroll",
        "description": (
            "Scroll from the screen centre: `direction` names where the content "
            "moves (down reveals what is below: the finger swipes up). `amount` "
            "small/medium/large travels 25/50/75% of the screen; `variance_pct` "
            "(0-20, default 5) jitters it. For a target use ui_scroll_to."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "direction": {"type": "string", "enum": ["up", "down", "left", "right"]},
                "amount": {"type": "string", "enum": ["small", "medium", "large"], "default": "medium"},
                "variance_pct": {"type": "integer", "default": 5},
                "serial": {"type": "string", "description": "Device serial (optional)"},
            },
            "required": ["direction"],
        },
        "annotations": {
            "readOnlyHint": False,
            "destructiveHint": False,
            "idempotentHint": False,
            "openWorldHint": False,
        },
    },
    {
        "name": "ui_long_press",
        "description": "Long-press (x, y) for `duration_ms` (1-60000, default 1000) via a same-point `input swipe`.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "x": {"type": "integer"}, "y": {"type": "integer"},
                "duration_ms": {"type": "integer", "default": 1000},
                "serial": {"type": "string", "description": "Device serial (optional)"},
            },
            "required": ["x", "y"],
        },
        "annotations": {
            "readOnlyHint": False,
            "destructiveHint": False,
            "idempotentHint": False,
            "openWorldHint": False,
        },
    },
    {
        "name": "ui_double_tap",
        "description": "Double-tap (x, y): two taps 100 ms apart, started in one device shell.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "x": {"type": "integer"}, "y": {"type": "integer"},
                "serial": {"type": "string", "description": "Device serial (optional)"},
            },
            "required": ["x", "y"],
        },
        "annotations": {
            "readOnlyHint": False,
            "destructiveHint": False,
            "idempotentHint": False,
            "openWorldHint": False,
        },
    },
    {
        "name": "ui_drag",
        "description": (
            "Drag from (x1,y1) to (x2,y2) with `input draganddrop` (a long press, "
            "then the move; Android 8+); `duration_ms` 1-60000, default 500; "
            "`hold_ms` 0-1000 adds a same-point press at the start first."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "x1": {"type": "integer"}, "y1": {"type": "integer"},
                "x2": {"type": "integer"}, "y2": {"type": "integer"},
                "duration_ms": {"type": "integer", "default": 500},
                "hold_ms": {"type": "integer", "default": 0},
                "serial": {"type": "string", "description": "Device serial (optional)"},
            },
            "required": ["x1", "y1", "x2", "y2"],
        },
        "annotations": {
            "readOnlyHint": False,
            "destructiveHint": False,
            "idempotentHint": False,
            "openWorldHint": False,
        },
    },
    {
        "name": "adb_open_uri",
        "description": (
            "Open a URI with a VIEW intent (adb_send_intent's VIEW recipe). Only "
            "http/https by default; `allow_any_scheme` permits deep links, tel:, "
            "content:// and app schemes. The scheme is lower-cased."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "uri": {"type": "string"},
                "package": {"type": "string", "description": "Restrict to this app"},
                "mime_type": {"type": "string"},
                "allow_any_scheme": {"type": "boolean", "default": False},
                "serial": {"type": "string", "description": "Device serial (optional)"},
            },
            "required": ["uri"],
        },
        "annotations": {
            "readOnlyHint": False,
            "destructiveHint": False,
            "idempotentHint": False,
            "openWorldHint": False,
        },
    },
    {
        "name": "adb_apps",
        "description": (
            "List installed packages (`pm list packages`): `filter` all/user/system. "
            "With `name_query` (substring of the package id) and at most "
            "`max_details` matches (0-200, default 50), adds version_name/version_code."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "filter": {"type": "string", "enum": ["all", "user", "system"], "default": "all"},
                "name_query": {"type": "string"},
                "max_details": {"type": "integer", "default": 50},
                "serial": {"type": "string", "description": "Device serial (optional)"},
            },
        },
        "annotations": {
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": False,
        },
    },
    {
        "name": "ui_open_panel",
        "description": "Open the notification shade or quick settings, or collapse them (`cmd statusbar`).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "panel": {"type": "string", "enum": ["notifications", "quick_settings", "collapse"]},
                "serial": {"type": "string", "description": "Device serial (optional)"},
            },
            "required": ["panel"],
        },
        "annotations": {
            "readOnlyHint": False,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": False,
        },
    },
    {
        "name": "ui_dismiss_keyboard",
        "description": "Hide the soft keyboard: sends BACK only when dumpsys input_method shows it (BACK would otherwise navigate).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "serial": {"type": "string", "description": "Device serial (optional)"},
            },
        },
        "annotations": {
            "readOnlyHint": False,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": False,
        },
    },
    {
        "name": "adb_power",
        "description": (
            "Wake or sleep the screen (KEYCODE_WAKEUP/SLEEP). Wake also dismisses a "
            "keyguard that needs no credentials (never enters any) and reports "
            "keyguard none/dismissed/locked; waking can expose an insecure lock screen."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "action": {"type": "string", "enum": ["wake", "sleep"]},
                "serial": {"type": "string", "description": "Device serial (optional)"},
            },
            "required": ["action"],
        },
        "annotations": {
            "readOnlyHint": False,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": False,
        },
    },
    {
        "name": "ui_batch",
        "description": (
            "Run up to 20 UI steps in one call: each step is {tool, args} with "
            "tool one of ui_tap, ui_swipe, ui_text, ui_key, ui_tap_text, ui_tap_id, "
            "ui_tap_selector, ui_wait_for, ui_wait_idle, ui_scroll_to, ui_find, ui_scroll, "
            "ui_long_press, ui_double_tap, ui_drag, ui_dismiss_keyboard, or delay "
            "{milliseconds 1-10000}. Every step's arguments are checked against "
            "that tool's closed schema and the guard before any runs; "
            "`stop_on_error` (default true) stops at the first failure; "
            "`final_dump` appends a dump report; `serial` fills each step."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "steps": {
                    "type": "array",
                    "items": {
                        "type": "object",
                        "properties": {
                            "tool": {
                                "type": "string",
                                "enum": [
                                    "ui_tap", "ui_swipe", "ui_text", "ui_key", "ui_tap_text", "ui_tap_id",
                                    "ui_tap_selector", "ui_wait_for", "ui_wait_idle", "ui_scroll_to", "ui_find",
                                    "ui_scroll", "ui_long_press", "ui_double_tap", "ui_drag",
                                    "ui_dismiss_keyboard", "delay",
                                ],
                            },
                            "args": {"type": "object"},
                        },
                        "required": ["tool"],
                        "additionalProperties": False,
                    },
                },
                "stop_on_error": {"type": "boolean", "default": True},
                "final_dump": {"type": "boolean", "default": False},
                "serial": {"type": "string", "description": "Device serial (optional)"},
            },
            "required": ["steps"],
        },
        "annotations": {
            "readOnlyHint": False,
            "destructiveHint": True,
            "idempotentHint": False,
            "openWorldHint": False,
        },
    },
    {
        "name": "ui_screenshot_annotated",
        "description": (
            "Screenshot with a numbered red box on each on-screen element of a "
            "fresh dump (up to 80), plus `marks` [{i, label, center}] in device "
            "coordinates. `max_size` (320-4096) scales the PNG down; "
            "`output_path` (.png) is optional. Needs Pillow."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "output_path": {"type": "string", "description": "Local .png path (optional)"},
                "max_size": {"type": "integer", "description": "Longest image side in pixels"},
                "serial": {"type": "string", "description": "Device serial (optional)"},
            },
        },
        "annotations": {
            "readOnlyHint": False,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": False,
        },
    },
    {
        "name": "ui_node_screenshot",
        "description": (
            "Crop a fresh screenshot to the one element matching text/desc/"
            "resource_id/class_name (ANDed; `exact` default true), visible part "
            "only, scaled to at most 700 px; or crop `bounds` ([l,t][r,b]) without a dump. "
            "`output_path` .jpg (quality 80, the default) or .png. Needs Pillow."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "text": {"type": "string"},
                "desc": {"type": "string"},
                "resource_id": {"type": "string"},
                "class_name": {"type": "string"},
                "exact": {"type": "boolean", "default": True},
                "bounds": {"type": "string", "description": "[left,top][right,bottom] instead of a selector"},
                "output_path": {"type": "string", "description": "Local .jpg or .png path (optional)"},
                "serial": {"type": "string", "description": "Device serial (optional)"},
            },
        },
        "annotations": {
            "readOnlyHint": False,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": False,
        },
    },
    {
        "name": "ui_node_action",
        "description": (
            "Act on the one node matching text/desc/resource_id/class_name "
            "(ANDed, resolved fresh across windows) via performAction: click, "
            "long_click (a refusing node falls back to its clickable ancestor), "
            "focus, scroll_forward, scroll_backward, set_text (`value`) or custom "
            "(`label`, as ui_node_info lists). `performed` is the app's answer; "
            "verify with a dump. Needs [ui] resident_service."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "text": {"type": "string"},
                "desc": {"type": "string"},
                "resource_id": {"type": "string", "description": "Full or short id"},
                "class_name": {"type": "string"},
                "exact": {"type": "boolean", "default": True},
                "action": {"type": "string", "enum": ["click", "long_click", "focus", "scroll_forward",
                                                     "scroll_backward", "set_text", "custom"]},
                "value": {"type": "string", "description": "Text for set_text"},
                "label": {"type": "string", "description": "Custom action label"},
                "serial": {"type": "string", "description": "Device serial (optional)"},
            },
            "required": ["action"],
        },
        "annotations": {
            "readOnlyHint": False,
            "destructiveHint": False,
            "idempotentHint": False,
            "openWorldHint": False,
        },
    },
    {
        "name": "ui_node_info",
        "description": (
            "Full details of the one node matching text/desc/resource_id/class_name: "
            "untruncated text, desc, hint, flags and its actions, custom labels "
            "included. Needs [ui] resident_service."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "text": {"type": "string"},
                "desc": {"type": "string"},
                "resource_id": {"type": "string", "description": "Full or short id"},
                "class_name": {"type": "string"},
                "exact": {"type": "boolean", "default": True},
                "serial": {"type": "string", "description": "Device serial (optional)"},
            },
        },
        "annotations": {
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": False,
        },
    },
    {
        "name": "ui_find",
        "description": (
            "List every element matching text/desc/resource_id (full or short)/"
            "class_name (ANDed; `exact` default true, false = case-insensitive "
            "contains), read-only: element fields plus `tappable` and `name`. "
            "`visible_only` keeps on-screen ones; `max_results` 1-200 (default 50). "
            "No match is an empty list. Same matching as ui_tap_selector dry_run."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "text": {"type": "string"},
                "desc": {"type": "string"},
                "resource_id": {"type": "string"},
                "class_name": {"type": "string"},
                "exact": {"type": "boolean", "default": True},
                "visible_only": {"type": "boolean", "default": False},
                "max_results": {"type": "integer", "default": 50},
                "serial": {"type": "string", "description": "Device serial (optional)"},
            },
        },
        "annotations": {
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": False,
        },
    },
    {
        "name": "adb_connect",
        "description": (
            "`adb connect` to `address` (host, host:port; port 5555 when omitted), "
            "with the output checked (adb exits 0 on failure). An mDNS "
            "wireless-debugging serial is reported as already managed. Same as "
            "adb_transport connect."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {"address": {"type": "string", "description": "host, host:port or mDNS serial"}},
            "required": ["address"],
        },
        "annotations": {'readOnlyHint': False, 'destructiveHint': False, 'idempotentHint': False, 'openWorldHint': True},
    },
    {
        "name": "adb_disconnect",
        "description": (
            "`adb disconnect` `address`; a peer that is already gone is not an "
            "error. Same as adb_transport disconnect."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {"address": {"type": "string", "description": "host, host:port or mDNS serial"}},
            "required": ["address"],
        },
        "annotations": {'readOnlyHint': False, 'destructiveHint': False, 'idempotentHint': False, 'openWorldHint': True},
    },
    {
        "name": "adb_mdns_connect",
        "description": (
            "With no device attached, connect every wireless-debugging peer "
            "`adb mdns services` finds and list the devices again; per-peer "
            "failures are reported, never fatal. Same as adb_transport mdns."
        ),
        "inputSchema": {"type": "object", "properties": {}},
        "annotations": {'readOnlyHint': False, 'destructiveHint': False, 'idempotentHint': False, 'openWorldHint': True},
    },
    {
        "name": "adb_switch_transport",
        "description": (
            "Move the device between USB and Wi-Fi adb: `to` wifi (USB device "
            "only; reads its Wi-Fi IPv4, `adb tcpip` on `port`, default 5555, "
            "then connects) or usb (from a host:port serial; mDNS serials are "
            "refused). Drops the current connection. Same as adb_transport "
            "to_wifi/to_usb."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "to": {"type": "string", "enum": ["wifi", "usb"]},
                "port": {"type": "integer", "default": 5555},
                "serial": {"type": "string", "description": "Device serial (optional)"},
            },
            "required": ["to"],
        },
        "annotations": {'readOnlyHint': False, 'destructiveHint': False, 'idempotentHint': False, 'openWorldHint': True},
    },
    {
        "name": "tool_groups",
        "description": (
            "List the opt-in tool groups (ui, vuln, device-extra), or switch them "
            "for the running server when the user asks: `action` list (default), "
            "enable, disable, set or reset (back to config), `groups` names or "
            "['all']. The client is told to refresh its tool list."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "action": {"type": "string", "enum": ["list", "enable", "disable", "set", "reset"],
                           "default": "list"},
                "groups": {"type": "array", "items": {"type": "string"}},
            },
        },
        "annotations": {
            "readOnlyHint": False,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": False,
        },
    },
]

# ---------------------------------------------------------------------------
# Resource definitions
# ---------------------------------------------------------------------------

RESOURCE_DEFS = [
    (
        "knowledge://detection-patterns",
        "detection-patterns.md",
        "Root, Frida, emulator, and integrity detection patterns + bypass counters",
    ),
    (
        "knowledge://bypass-playbooks",
        "bypass-playbooks.md",
        "SSL pinning, root, Frida, and RASP bypass escalation ladders",
    ),
    (
        "knowledge://framework-fingerprints",
        "framework-fingerprints.md",
        "Identify React Native, Flutter, Unity, Xamarin from APK artefacts",
    ),
    (
        "knowledge://crypto-patterns",
        "crypto-patterns.md",
        "Hardcoded keys, weak IV, and insecure cipher patterns",
    ),
    (
        "knowledge://common-mistakes",
        "common-mistakes.md",
        "Common mistakes made by junior pentesters on Android assessments",
    ),
    (
        "knowledge://vuln-sweep",
        "vuln-sweep.md",
        "OWASP MAS vulnerability-sweep checklist (MASVS v2.1.0, MASWE v1.0.0, MASTG v2.0.0) mapped to android-re-mcp tools",
    ),
    (
        "knowledge://evidence-hygiene",
        "evidence-hygiene.md",
        "Reasoning rules that keep a correct observation from becoming a wrong conclusion: byte sensitivity, execution controls, exhaustive counts, module offsets, loss",
    ),
    (
        "knowledge://unpacking",
        "unpacking.md",
        "Packed apps: rasp_identify, unpack_runtime, dex_repair, dex_coverage, dex_recover, and module_dump + so_reconstruct for native loaders, with worked cases",
    ),
    (
        "knowledge://native-re",
        "native-re.md",
        "Native libraries: inventory, JNI linking, detection imports and direct syscalls, crypto constants, xrefs, disassembly, runtime confirmation and patching",
    ),
    (
        "knowledge://repackaging",
        "repackaging.md",
        "Patch, rebuild, re-sign and install a modified build, split deliveries, and the signature and installer checks a re-signed app runs",
    ),
]

# ---------------------------------------------------------------------------
# Prompt definitions
# ---------------------------------------------------------------------------

PROMPT_DEFS = [
    (
        "master-workflow",
        "MANDATORY: Master reasoning framework and step-by-step methodology for AI agents",
        "master-agent-workflow.md",
    ),
    (
        "first-look",
        "Ordered checklist for any new APK before running tools",
        "first-look.md",
    ),
    (
        "vuln-sweep",
        "OWASP MAS vulnerability sweep (MASVS controls, MASWE weaknesses, MASTG v2 tests) mapped to the static and device tools",
        "vuln-sweep.md",
    ),
    (
        "rasp-assess",
        "Full RASP assessment protocol step by step",
        "rasp-assess.md",
    ),
    (
        "bypass-ssl",
        "SSL pinning bypass escalation protocol",
        "bypass-ssl.md",
    ),
    (
        "bypass-root",
        "Root detection bypass escalation protocol",
        "bypass-root.md",
    ),
    (
        "bypass-frida",
        "Frida detection bypass escalation protocol",
        "bypass-frida.md",
    ),
    (
        "stuck",
        "Protocol for when a bypass attempt fails and you are blocked",
        "stuck.md",
    ),
    (
        "unpacking",
        "Unpacking protocol for packed apps: runtime dex dumps, header repair, method coverage and recovery, native loader dumps",
        "unpacking.md",
    ),
    (
        "native-re",
        "Native library reverse-engineering protocol: JNI links, detection code, crypto, xrefs, runtime confirmation",
        "native-re.md",
    ),
    (
        "repackaging",
        "Repackaging protocol: patch, re-sign, install, and defeat the signature checks a re-signed app runs",
        "repackaging.md",
    ),
]

# Optional arguments every prompt takes. A pack names them as {{apk_path}} and {{package}}; without a
# value the placeholder reads <apk_path>, and a value the pack has no placeholder for goes in a
# "Target" line above the text.
PROMPT_ARGUMENTS = (
    ("apk_path", "Absolute path of the APK under assessment (optional)"),
    ("package", "Package name of the target app (optional)"),
)
_PROMPT_ARGUMENT_MAX = 1024


def render_pack(text: str, values: dict | None = None) -> str:
    """Fill a knowledge pack's {{apk_path}}/{{package}} placeholders from prompt arguments."""
    values = values or {}
    target: list[str] = []
    for name, _desc in PROMPT_ARGUMENTS:
        raw = values.get(name)
        # one line, bounded: a prompt argument is caller text, not markdown structure
        value = " ".join(str(raw).split())[:_PROMPT_ARGUMENT_MAX] if raw else ""
        token = "{{" + name + "}}"
        if token in text:
            text = text.replace(token, value or f"<{name}>")
        elif value:
            target.append(f"{name}: `{value}`")
    if target:
        text = "Target — " + ", ".join(target) + "\n\n" + text
    return text


# ---------------------------------------------------------------------------
# Server factory
# ---------------------------------------------------------------------------


# Diagnostic fields from tool results that also belong in structuredContent
# when a tool returns a structured failure (in addition to status and reason).
_STRUCTURED_RESULT_KEYS = (
    "attempted",
    "adbkeyboard_available",
    "clipboard_available",
    "clipboard_probe_error",
    "remedy",
    # ui_tap_selector's ambiguity candidates and the shell-slot list.
    "candidates",
    "match_count",
    "running",
    "scrolls",
)


async def _run_tool(
    name: str,
    arguments: dict,
    dispatch: dict[str, Callable[..., object]],
    serial_pools: dict[int, ThreadPoolExecutor],
) -> CallToolResult:
    """Resolve and execute one tool call without blocking the event loop.

    * guard refusals → isError CallToolResult (never raised)
    * async handlers are awaited directly
    * sync handlers of stateless classes run on the default executor
      (``asyncio.to_thread``) — concurrent calls overlap freely
    * sync handlers of classes flagged ``_SERIALIZE`` (Dynamic/Network/
      Device/Hermes: they own a Frida session, mitm process, logcat reader or
      shared decompile output) run on a per-instance single-worker pool, so a
      second call queues instead of racing the first on shared state — same
      observable ordering as the old synchronous dispatch, minus the block.
      HermesHandler is a separate instance, so decompiles serialize with each
      other but never with DeviceHandler's adb/logcat/UI calls.
    """
    try:
        args = guard.validate(name, arguments)
    except guard.GuardError as exc:
        message = f"refused: {exc} (reason=guard_refused)"
        return CallToolResult(
            content=[TextContent(type="text", text=json.dumps(
                {"status": "error", "tool": name, "error": message,
                 "reason": "guard_refused"}, indent=2))],
            is_error=True,
            structured_content={"status": "error", "reason": "guard_refused"},
        )

    handler = dispatch.get(name)
    is_error = False
    structured: dict[str, object] | None = None
    if handler is None:
        is_error = True
        structured = {"status": "error", "reason": "unknown_tool"}
        result = {
            "status": "error",
            "tool": name,
            "reason": "unknown_tool",
            "error": f"Unknown tool: {name} (reason=unknown_tool)",
        }
    else:
        try:
            if inspect.iscoroutinefunction(handler):
                result = await handler(args)
            else:
                bound_self = getattr(handler, "__self__", None)
                if getattr(bound_self, "_SERIALIZE", False):
                    # A helper handler can queue behind another (device-extra
                    # shares the device handler's queue).
                    owner = getattr(bound_self, "_serial_owner", None) or bound_self
                    pool = serial_pools.get(id(owner))
                    if pool is None:
                        pool = ThreadPoolExecutor(
                            max_workers=1, thread_name_prefix="mobile-re-serial"
                        )
                        serial_pools[id(owner)] = pool
                    result = await asyncio.get_running_loop().run_in_executor(
                        pool, handler, args
                    )
                else:
                    result = await asyncio.to_thread(handler, args)
            if isinstance(result, dict):
                status = result.get("status")
                reason = result.get("reason")
                if status == "error":
                    is_error = True
                    structured = {
                        "status": "error",
                        "reason": reason if isinstance(reason, str) and reason else "error",
                    }
                    for key in _STRUCTURED_RESULT_KEYS:
                        if key in result:
                            structured[key] = result[key]
                elif status == "missing_tool":
                    is_error = True
                    structured = {
                        "status": "missing_tool",
                        "reason": reason if isinstance(reason, str) and reason else "missing_tool",
                    }
                elif isinstance(reason, str) and reason:
                    structured = {"status": status, "reason": reason}
        except Exception as exc:  # noqa: BLE001
            logger.exception("Tool %s raised an exception", name)
            is_error = True
            structured = {"status": "error", "reason": "tool_exception"}
            result = {
                "status": "error",
                "tool": name,
                "reason": "tool_exception",
                "error": f"{_sanitize_error(exc)} (reason=tool_exception)",
            }

    try:
        # a Path, bytes or set in a result is written as its str()
        text = json.dumps(result, indent=2, default=str)
    except (TypeError, ValueError, RecursionError) as exc:  # a circular result
        logger.exception("Tool %s returned a result that does not encode", name)
        is_error = True
        structured = {"status": "error", "reason": "tool_exception"}
        text = json.dumps({"status": "error", "tool": name, "reason": "tool_exception",
                           "error": f"{_sanitize_error(exc)} (reason=tool_exception)"}, indent=2)
    return CallToolResult(
        content=[TextContent(type="text", text=text)],
        is_error=is_error,
        structured_content=structured,
    )


# WP16: the server instructions a client sees at initialize. ≤150 words,
# covering the workflow the tools are designed for.
_SERVER_INSTRUCTIONS = (
    "Android RE server for a real device or APK: start with adb_devices, "
    "then check_tools. Device tools take an optional serial. Drive the UI "
    "with adb_ui_dump, act with ui_tap/ui_swipe/ui_text/ui_key, and verify "
    "with a fresh dump; the resident UI service ([ui] resident_service) "
    "makes dumps sub-second. adb_send_intent "
    "launches activities and deep links (VIEW recipe), adb_app_launch/stop/"
    "clear manage an app's lifecycle, adb_app_pull and adb_app_data copy its "
    "APKs and data, adb_shell_start pages long-running commands. Static "
    "work flows from apk_analyze_full to apktool/jadx/dex tools; dynamic "
    "work needs rasp_identify before Frida."
)
# Added only while the ui group is on, so the text never names hidden tools.
_UI_INSTRUCTIONS = (
    " ui_tap_selector taps by label or id (dry_run lists matches); "
    "ui_wait_for/ui_wait_idle handle transitions."
)



def _server_instructions() -> str:
    """The instructions, plus one line naming the opt-in groups that are off.

    A tool in an off group is not listed, so without this line a client
    could not know it exists.
    """
    on = guard.enabled_groups()
    text = _SERVER_INSTRUCTIONS + (_UI_INSTRUCTIONS if "ui" in on else "")
    off = [f"{g} ({len(t)} tools)" for g, t in sorted(guard.TOOL_GROUPS.items()) if g not in on]
    if not off:
        return text
    return (text + " Tool groups off (turn on with tool_groups when the user "
            "asks for them): " + ", ".join(off) + ".")


def _bind_is_loopback(host: str) -> bool:
    """True for addresses that only reach the local machine (R5-3)."""
    if host == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def _bind_is_wildcard(host: str) -> bool:
    """True for spellings that bind every interface (R5-3).

    uvicorn calls ``sock.bind((host, port))`` directly: ``''`` and ``0``
    bind 0.0.0.0, ``::0`` and ``0:0:0:0:0:0:0:0`` bind ``::``. ``[::]``
    is not a bindable address (the server fails to start), so it is
    classified like a specific host.
    """
    if host in ("", "0"):
        return True
    try:
        return ipaddress.ip_address(host).is_unspecified
    except ValueError:
        return False


def _sse_transport_settings(host: str, loopback: bool):
    """Transport settings for the SSE server (R4-3).

    A loopback bind keeps the exact-host allow-list. A wildcard bind
    (any unspecified address: 0.0.0.0, ::, '', 0, ::0, 0:0:0:0:0:0:0:0)
    skips the Host check entirely: mcp has no any-host wildcard, a
    remote client arrives via the machine's LAN address — never the
    bind address — and the bearer token (required for non-loopback
    binds) is the protection. A specific non-loopback address keeps
    the exact-host list.
    """
    from mcp.server.transport_security import TransportSecuritySettings

    if not loopback and _bind_is_wildcard(host):
        return TransportSecuritySettings(enable_dns_rebinding_protection=False)

    hosts = ["127.0.0.1:*", "localhost:*", "[::1]:*"]
    if not loopback:
        # an IPv6 literal appears bracketed in the Host header
        pattern = f"[{host}]:*" if ":" in host and not host.startswith("[") else f"{host}:*"
        hosts.append(pattern)
    return TransportSecuritySettings(
        enable_dns_rebinding_protection=True,
        allowed_hosts=hosts,
        # Every allowed Host pattern's own HTTP origin must also be allowed:
        # [::1] browsers send Origin http://[::1]:port and LAN clients on a
        # specific bind send http://<bind-host>:port (mcp checks both headers).
        allowed_origins=[f"http://{pattern}" for pattern in hosts],
    )


def _bearer_ok(auth_header: bytes, token: str) -> bool:
    """Constant-time bearer check that never raises (R4-2).

    The header arrives as raw bytes; compare bytes so a non-UTF-8 or
    non-ASCII header answers 401 instead of raising, and accept a
    non-ASCII token by encoding the expected value.
    """
    if not token:
        return True
    try:
        return hmac.compare_digest(bytes(auth_header), f"Bearer {token}".encode("utf-8"))
    except (TypeError, ValueError):
        return False


def _check_auth_header(scope: dict, token: str) -> bool:
    """True when the request may proceed (R4-2).

    Only lifespan passes unauthenticated: it carries no headers and no
    client. A websocket handshake needs the token like any HTTP request
    (Starlette would route one to a websocket route if one were added),
    and a scope type this gate does not know is refused.
    """
    kind = scope.get("type")
    if not token or kind == "lifespan":
        return True
    if kind not in ("http", "websocket"):
        return False
    return _bearer_ok(dict(scope.get("headers") or []).get(b"authorization", b""), token)


class _BearerAuth:
    """ASGI gate in front of the SSE app: every request carries the bearer token."""

    def __init__(self, app, token: str) -> None:  # noqa: ANN001
        self.app = app
        self.token = token

    async def __call__(self, scope, receive, send) -> None:  # noqa: ANN001
        if _check_auth_header(scope, self.token):
            await self.app(scope, receive, send)
            return
        if scope.get("type") == "websocket":
            # closing before accept refuses the handshake (the server answers 403)
            await send({"type": "websocket.close", "code": 1008})
        elif scope.get("type") == "http":
            from starlette.responses import PlainTextResponse

            await PlainTextResponse("unauthorized", status_code=401)(scope, receive, send)


def _sanitize_error(exc: BaseException) -> str:
    """Type + message for a failed tool call, host paths elided (R7-14.4).

    str(exc) could carry absolute home paths (a failed file read echoes
    the path it tried); the model sees `~` instead. The full text is in
    the log (logger.exception above).
    """
    home = str(Path.home())
    message = str(exc)
    if home and home != "/":
        message = message.replace(home, "~")
    return f"{type(exc).__name__}: {message}"


_BATCH_OUTPUT_MAX = 800


# What a group adds to a default tool's schema (guard.GROUP_PROPERTIES lists
# the keys and drops them while the group is off).
GROUP_SCHEMA_EXTRAS: dict[str, dict] = {
    "mitm_start": {
        "description": (
            " mode transparent takes `package` (the app to redirect) and `serial`; it changes the device's "
            "iptables through su until mitm_stop."
        ),
        "properties": {
            "package": {"type": "string", "description": "App whose traffic transparent mode redirects"},
            "serial": {"type": "string"},
        },
    },
    "scrcpy_screenshot": {
        "description": (
            " `max_size` 320-4096 scales the longer side down (the answer gives the "
            "coordinate ratio); a .jpg `output_path` saves JPEG at `quality` 1-100 "
            "(default 90); `annotate` draws a numbered box per element and "
            "returns the legend (as ui_screenshot_annotated). Needs Pillow."
        ),
        "properties": {
            "annotate": {"type": "boolean", "default": False},
            "max_size": {"type": "integer", "description": "Longest side in pixels"},
            "quality": {"type": "integer", "description": "JPEG quality, .jpg output only"},
        },
    },
    "adb_ui_dump": {
        "description": (
            " Paged or JSON: `format` report/json, `page_size` 50-400 (default "
            "200) and `cursor` (the previous page's next_cursor; a changed "
            "screen answers stale_snapshot). `collapse_web` folds WebView "
            "subtrees into WebText markdown plus their links and controls "
            "(needs [ui] resident_service)."
        ),
        "properties": {
            "format": {"type": "string", "enum": ["report", "json"], "default": "report"},
            "page_size": {"type": "integer", "default": 200},
            "cursor": {"type": "string", "description": "next_cursor from the previous page"},
            "collapse_web": {"type": "boolean", "default": False},
        },
    },
}


def _listed_schema(schema: dict, enabled_groups: set[str]) -> dict:
    """description and inputSchema as tools/list sends them, with group extras.

    Closed to unknown properties: a misspelled argument (``filterr`` for
    ``filter``) was accepted and ignored, so the call answered a different
    question than the one asked and looked correct doing it. Applied here, on
    the way out, so the listed schema and the schema arguments are validated
    against are the same object — and so no tool can be forgotten. A schema
    that composes with oneOf/anyOf/allOf is left open: the keyword would
    reject properties the branches legitimately add.
    """
    description, input_schema = schema["description"], schema["inputSchema"]
    spec = guard.GROUP_PROPERTIES.get(schema["name"])
    if spec is not None and spec[0] in enabled_groups:
        extra = GROUP_SCHEMA_EXTRAS[schema["name"]]
        description = description + extra["description"]
        input_schema = dict(input_schema, properties={**input_schema.get("properties", {}),
                                                      **extra["properties"]})
    if ("additionalProperties" not in input_schema
            and not any(key in input_schema for key in ("oneOf", "anyOf", "allOf", "$ref"))):
        input_schema = dict(input_schema, additionalProperties=False)
    return {"description": description, "inputSchema": input_schema}


# The request being answered, for the one tool (tool_groups) that has to notify its caller.
_request_ctx: contextvars.ContextVar[ServerRequestContext] = contextvars.ContextVar("request_ctx")

# Process-wide weak cleanup registry: ONE atexit callback for all create_server()
# instances (repeated create_server() calls in tests/embedders used to pin every
# DeviceHandler/NetworkHandler in global atexit for the life of the process).
_LIVE_SERVER_CLEANUPS: list[tuple["weakref.ReferenceType[object]", str]] = []
_ATEXIT_HOOK_INSTALLED = False


def _run_registered_cleanups() -> None:
    alive: list[tuple["weakref.ReferenceType[object]", str]] = []
    for ref, method_name in _LIVE_SERVER_CLEANUPS:
        obj = ref()
        if obj is not None:
            alive.append((ref, method_name))
            try:
                getattr(obj, method_name)()
            except Exception:  # noqa: BLE001 — best-effort exit cleanup
                pass
    _LIVE_SERVER_CLEANUPS[:] = alive


def _register_server_cleanups(specs: tuple) -> Callable[[], None]:
    """Register weak cleanup refs once at exit; return a one-shot cleanup for this server."""
    global _ATEXIT_HOOK_INSTALLED
    entries = [(weakref.ref(obj), method_name) for obj, method_name in specs]
    _LIVE_SERVER_CLEANUPS.extend(entries)
    if not _ATEXIT_HOOK_INSTALLED:
        atexit.register(_run_registered_cleanups)
        _ATEXIT_HOOK_INSTALLED = True

    def _cleanup() -> None:
        refs = {id(ref) for ref, _method_name in entries}
        done_targets: set[int] = set()
        for ref, method_name in list(entries):
            obj = ref()
            if obj is None:
                continue
            # Each (target, method) once; shutdown methods themselves are idempotent.
            key = id(obj)
            if key in done_targets:
                continue
            done_targets.add(key)
            try:
                getattr(obj, method_name)()
            except Exception:  # noqa: BLE001 — best-effort shutdown
                pass
        _LIVE_SERVER_CLEANUPS[:] = [
            (r, m) for (r, m) in _LIVE_SERVER_CLEANUPS if id(r) not in refs
        ]

    return _cleanup


def _schema_problem(name: str, arguments: dict) -> str | None:
    """Why the arguments do not fit the tool's listed schema, or None.

    mcp 1.x checked this before the handler; 2.x leaves it to the server.
    An unknown or disabled tool is left for the guard to refuse.
    """
    schema = next((s for s in TOOL_SCHEMAS if s["name"] == name), None)
    if schema is None or name in guard.disabled_tools():
        return None
    enabled = guard.enabled_groups()
    spec = guard.GROUP_PROPERTIES.get(name)
    if spec is not None and spec[0] not in enabled and isinstance(arguments, dict):
        # a group's own properties while the group is off are dropped by the guard, as they always were;
        # the closed schema must not refuse the call before it gets there
        arguments = {key: value for key, value in arguments.items() if key not in spec[1]}
    try:
        jsonschema.validate(arguments, _listed_schema(schema, enabled)["inputSchema"])
    except jsonschema.ValidationError as exc:
        return exc.message
    return None


def _call_result_body(result: CallToolResult) -> dict:
    """The JSON a tool call returned, as a dict."""
    for item in result.content:
        try:
            body = json.loads(getattr(item, "text", ""))
        except (TypeError, ValueError):
            continue
        if isinstance(body, dict):
            return body
    return {"status": "error", "reason": "tool_exception", "error": "the step returned no JSON"}


def _batch_output(output: object) -> object:
    """A step's output, or its keys when it is too long to repeat."""
    text = json.dumps(output, default=str)
    if len(text) <= _BATCH_OUTPUT_MAX:
        return output
    keys = sorted(output) if isinstance(output, dict) else []
    return {"truncated": True, "keys": keys}


def create_server() -> Server:
    """Build and return a configured MCP Server instance."""

    _config_warning = config_permission_warning()
    if _config_warning:
        logger.warning("%s", _config_warning)
    config_problem()  # logs once when config.toml exists but cannot be loaded (pass-2 F-33)

    # Instantiate stateful handlers
    static = StaticHandler()
    apkdiff = ApkDiffHandler()
    apiextractor = ApiExtractorHandler()
    googleservices = GoogleServicesHandler()
    dynamic = DynamicHandler()
    frida_server = FridaServerHandler()
    rasp = RaspHandler()
    device = DeviceHandler()
    hermes = HermesHandler(device)
    device_extra = DeviceExtraHandler(device)
    network = NetworkHandler()
    _cleanup_server_resources = _register_server_cleanups((
        (device, "shutdown_ui_services"),
        (device, "shutdown_shell_jobs"),
        (network, "shutdown"),
    ))
    proxypin = ProxyPinHandler()
    signing = SigningHandler()
    memory = MemoryHandler()
    native = NativeHandler()
    flutter = FlutterHandler()
    sosec = SoSecHandler()
    crypto_evidence = CryptoEvidenceHandler()
    dex = DexHandler()
    apkops = ApkOpsHandler()
    apkeditor = ApkEditorHandler()
    appdata = AppDataHandler()
    crashlog = CrashLogHandler()
    mapping = MappingHandler()
    jni = JniHandler()
    patcher = PatcherHandler()
    findings = FindingsHandler()
    framework_strings = FrameworkStringsHandler()
    supply_chain = SupplyChainHandler()
    content = ContentHandler()
    runtime_monitor = RuntimeMonitorHandler()
    sweep = SweepHandler(
        static=static, apkops=apkops, rasp=rasp, googleservices=googleservices,
        framework=framework_strings, supply=supply_chain, findings=findings,
    )

    # Dispatch table: tool_name → callable(args) → dict
    _dispatch: dict[str, object] = {
        # static
        "apk_decompile": static.apk_decompile,
        "apk_decompile_java": static.apk_decompile_java,
        "apk_identify": static.apk_identify,
        "apk_scan_secrets": static.apk_scan_secrets,
        "asset_scan": static.asset_scan,
        "apk_analyze_full": static.apk_analyze_full,
        "apk_diff": apkdiff.apk_diff,
        "android_api_extractor": apiextractor.android_api_extractor,
        "android_google_services": googleservices.android_google_services,
        "quark_scan": static.quark_scan,
        "manifest_parse": static.manifest_parse,
        "search_strings": static.search_strings,
        # dynamic (original)
        "frida_spawn": dynamic.frida_spawn,
        "frida_attach": dynamic.frida_attach,
        "frida_inject": dynamic.frida_inject,
        "oracle": dynamic.oracle,
        "java_inspect": dynamic.java_inspect,
        "unpack_runtime": dynamic.unpack_runtime,
        "module_dump": dynamic.module_dump,
        "so_reconstruct": dynamic.so_reconstruct,
        "frida_read_output": dynamic.frida_read_output,
        "frida_detach": dynamic.frida_detach,
        "frida_status": dynamic.frida_status,
        "objection_run": dynamic.objection_run,
        # dynamic — script library
        "frida_list_scripts": dynamic.frida_list_scripts,
        "frida_get_script": dynamic.frida_get_script,
        "frida_run_script": dynamic.frida_run_script,
        # dynamic — hluda / anti-detection
        "frida_spawn_hluda": dynamic.frida_spawn_hluda,
        "frida_server_push": dynamic.frida_server_push,
        "frida_server": frida_server.frida_server,
        # dynamic — memory operations
        "frida_memdump": dynamic.frida_memdump,
        "frida_find_bytes": dynamic.frida_find_bytes,
        # rasp
        "rasp_identify": rasp.rasp_identify,
        "rasp_bypass": rasp.rasp_bypass,
        # device
        "adb_devices": device.adb_devices,
        "adb_transport": device.adb_transport,
        "adb_send_intent": device.adb_send_intent,
        "adb_shell": device.adb_shell,
        "adb_shell_start": device._shell_start,
        "adb_shell_output": device._shell_output,
        "adb_shell_kill": device._shell_kill,
        "adb_app_launch": device.adb_app_launch,
        "adb_app_stop": device.adb_app_stop,
        "adb_app_clear": device.adb_app_clear,
        "adb_app_pull": device.adb_app_pull,
        "adb_app_data": appdata.adb_app_data,
        "adb_crash_log": crashlog.adb_crash_log,
        "adb_app_foreground": device.adb_app_foreground,
        "ui_scroll_to": device.ui_scroll_to,
        # device-extra (opt-in group)
        "ui_scroll": device_extra.ui_scroll,
        "ui_long_press": device_extra.ui_long_press,
        "ui_double_tap": device_extra.ui_double_tap,
        "ui_drag": device_extra.ui_drag,
        "adb_open_uri": device_extra.adb_open_uri,
        "adb_apps": device_extra.adb_apps,
        "ui_open_panel": device_extra.ui_open_panel,
        "ui_dismiss_keyboard": device_extra.ui_dismiss_keyboard,
        "adb_power": device_extra.adb_power,
        "ui_screenshot_annotated": device_extra.ui_screenshot_annotated,
        "ui_node_screenshot": device_extra.ui_node_screenshot,
        "ui_node_action": device_extra.ui_node_action,
        "ui_node_info": device_extra.ui_node_info,
        "ui_find": device_extra.ui_find,
        "adb_connect": device_extra.adb_connect,
        "adb_disconnect": device_extra.adb_disconnect,
        "adb_mdns_connect": device_extra.adb_mdns_connect,
        "adb_switch_transport": device_extra.adb_switch_transport,
        "adb_install": device.adb_install,
        "adb_uninstall": device.adb_uninstall,
        "adb_pull": device.adb_pull,
        "adb_push": device.adb_push,
        "adb_logcat_start": device.adb_logcat_start,
        "adb_logcat_read": device.adb_logcat_read,
        "adb_logcat_stop": device.adb_logcat_stop,
        "hermes_decode": hermes.hermes_decode,
        "scrcpy_start": device.scrcpy_start,
        "adb_ui_dump": device.adb_ui_dump,
        "scrcpy_screenshot": device.scrcpy_screenshot,
        "ui_tap": device.ui_tap,
        "ui_swipe": device.ui_swipe,
        "ui_text": device.ui_text_async,
        "ui_key": device.ui_key,
        "ui_tap_text": device.ui_tap_text,
        "ui_tap_id": device.ui_tap_id,
        "ui_tap_selector": device.ui_tap_selector,
        "ui_wait_idle": device.ui_wait_idle_async,
        "ui_wait_for": device.ui_wait_for_async,
        # network
        "mitm_start": network.mitm_start,
        "mitm_stop": network.mitm_stop,
        "mitm_replay": network.mitm_replay,
        "mitm_install_ca": network.mitm_install_ca,
        "traffic_diagnose": network.traffic_diagnose,
        "ssl_kill_switch": network.ssl_kill_switch,
        # proxypin — on-device capture app bridge (MCP over loopback HTTP)
        "proxypin_connect": proxypin.proxypin_connect,
        "proxypin_status": proxypin.proxypin_status,
        "proxypin_tools": proxypin.proxypin_tools,
        "proxypin_call": proxypin.proxypin_call,
        # signing
        "apk_sign": signing.apk_sign,
        "apk_rebuild_sign": signing.apk_rebuild_sign,
        # memory
        "memory_read": memory.memory_read,
        "memory_write": memory.memory_write,
        # vulnerability sweep, findings, runtime confirmation, supply chain
        "vuln_sweep": sweep.vuln_sweep,
        "framework_strings": framework_strings.framework_strings,
        "findings_add": findings.findings_add,
        "findings_list": findings.findings_list,
        "findings_update": findings.findings_update,
        "findings_report": findings.findings_report,
        "runtime_monitor": runtime_monitor.runtime_monitor,
        "supply_chain_audit": supply_chain.supply_chain_audit,
        "content_query": content.content_query,
        # static — deep androguard (Gap #7)
        "analyze_code": static.analyze_code,
        "find_crypto_usage": static.find_crypto_usage,
        "crypto_evidence": crypto_evidence.crypto_evidence,
        "find_urls": static.find_urls,
        # native (Gap #1 + #8)
        "native_strings": native.native_strings,
        "native_exports": native.native_exports,
        "native_disasm": native.native_disasm,
        "il2cpp_dump": native.il2cpp_dump,
        # native ELF security & code search (E-PY-16)
        "so_xrefs": sosec.so_xrefs,
        "rop_gadgets": sosec.rop_gadgets,
        "elf_checksec": sosec.elf_checksec,
        "native_initializers": sosec.native_initializers,
        "native_crypto_constants": sosec.native_crypto_constants,
        "syscall_lookup": sosec.syscall_lookup,
        "native_svc_scan": sosec.native_svc_scan,
        "native_detect_imports": sosec.native_detect_imports,
        "native_map_address": sosec.native_map_address,
        "native_patch_string": sosec.native_patch_string,
        "native_patch_instructions": sosec.native_patch_instructions,
        # dex surgery (E-PY-17)
        "dex_info": dex.dex_info,
        "dex_extract": dex.dex_extract,
        "dex_convert": dex.dex_convert,
        "dex_patch": dex.dex_patch,
        "dex_assemble": dex.dex_assemble,
        "dex_split": dex.dex_split,
        "dex_swap": dex.dex_swap,
        "dex_read_class_outline": dex.dex_read_class_outline,
        "mapping_lookup": mapping.mapping_lookup,
        "jni_bindings": jni.jni_bindings,
        "dex_read_pseudocode": dex.dex_read_pseudocode,
        "dex_validate": dex.dex_validate,
        "dex_repair": dex.dex_repair,
        "dex_coverage": dex.dex_coverage,
        "dex_recover": dex.dex_recover,
        "dex_disassemble": dex.dex_disassemble,
        "dex_xrefs": dex.dex_xrefs,
        "dex_strings": dex.dex_strings,
        "dex_merge": dex.dex_merge,
        # MT-MCP adoption: apk/zip surgery, signatures, resources, build checks
        "apk_read_signature": apkops.apk_read_signature,
        "zip_test": apkops.zip_test,
        "zip_extract": apkops.zip_extract,
        "zip_update": apkops.zip_update,
        "apk_build_check": apkops.apk_build_check,
        "resource_table_list": apkops.resource_table_list,
        "resource_read": apkops.resource_read,
        "resource_xref": apkops.resource_xref,
        # APKEditor bridge — split-delivery merge
        "apk_merge_splits": apkeditor.apk_merge_splits,
        # flutter (Gap #2)
        "flutter_version": flutter.flutter_version,
        "dart_snapshot_info": flutter.dart_snapshot_info,
        "blutter_extract": flutter.blutter_extract,
        # network — traffic reading (Gap #4)
        "mitm_read_flows": network.mitm_read_flows,
        "mitm_export_har": network.mitm_export_har,
        # patcher (Gap #6)
        "smali_patch": patcher.smali_patch,
        "inject_gadget": patcher.inject_gadget,
        # setup
        "check_tools": lambda _args: check_all_tools(),
        "install_tool": lambda args: _install_tool(args.get("tool_name", "")),
    }
    # One single-worker executor per stateful handler instance (F-PY-4):
    # dynamic (Frida session), network (mitm process), device (logcat/UI),
    # and HermesHandler (hermes_decode's own dedicated decompile queue).
    _serial_pools: dict[int, ThreadPoolExecutor] = {}

    async def ui_batch(args: dict) -> dict:
        """Run UI steps in order through the normal guard and dispatch (WP17)."""
        serial = args.get("serial")
        stop_on_error = args.get("stop_on_error", True) is not False
        steps_out: list[dict] = []
        failed_at = None
        for index, step in enumerate(args["steps"]):
            tool = step["tool"]
            step_args = dict(step.get("args") or {})
            if tool == "delay":
                await asyncio.sleep(int(step_args["milliseconds"]) / 1000)
                steps_out.append({"index": index, "tool": "delay", "status": "ok"})
                continue
            if serial and "serial" not in step_args:
                step_args["serial"] = serial
            body = _call_result_body(await _run_tool(tool, step_args, _dispatch, _serial_pools))
            entry = {"index": index, "tool": tool, "status": body.get("status")}
            if body.get("status") == "ok":
                entry["output"] = _batch_output(body.get("output"))
            else:
                entry["reason"] = body.get("reason")
                entry["error"] = str(body.get("error", ""))[:300]
                if failed_at is None:
                    failed_at = index
            steps_out.append(entry)
            if entry["status"] != "ok" and stop_on_error:
                break
        out: dict = {"steps": steps_out, "completed": sum(1 for e in steps_out if e["status"] == "ok")}
        if failed_at is not None:
            out["failed_at"] = failed_at
        if args.get("final_dump") is True:
            # A failed dump must not discard the step results.
            dump = _call_result_body(await _run_tool(
                "adb_ui_dump", {"serial": serial} if serial else {}, _dispatch, _serial_pools))
            if dump.get("status") == "ok":
                out["final_dump"] = (dump.get("output") or {}).get("report")
            else:
                out["final_dump_error"] = str(dump.get("error", ""))[:300]
        if failed_at is not None and stop_on_error:
            return {"status": "error", "tool": "ui_batch", "reason": "batch_step_failed",
                    "error": f"step {failed_at} ({steps_out[failed_at]['tool']}) failed "
                             "(reason=batch_step_failed)", "output": out}
        return {"status": "ok", "tool": "ui_batch", "output": out}

    _dispatch["ui_batch"] = ui_batch

    async def tool_groups(args: dict) -> dict:
        """List the opt-in groups, or switch them for the running server.

        The choice is process-wide: under SSE every connected client sees it. The
        list_changed notification goes to the caller, and to every client that
        opened a subscriptions/listen stream (protocol 2026-07-28)."""
        action = args.get("action", "list")
        known = set(guard.TOOL_GROUPS)
        before = guard.enabled_groups()
        note = []
        if action != "list":
            wanted = set(args.get("groups") or [])
            if "all" in wanted:
                wanted = set(known)
            unknown = wanted - known
            if unknown:
                return {"status": "error", "tool": "tool_groups", "reason": "invalid_argument",
                        "error": f"unknown group(s) {', '.join(sorted(unknown))}; known: "
                                 f"{', '.join(sorted(known))}"}
            if action == "reset":
                guard.set_session_groups(None)
            else:
                new = {"enable": before | wanted, "disable": before - wanted, "set": wanted}[action]
                for group, required in guard.GROUP_REQUIRES.items():
                    if group in new and not set(required) <= new:
                        if action == "disable":
                            new.discard(group)
                            note.append(f"{group} needs {', '.join(required)}, so it is off too")
                        else:
                            new |= set(required)
                            note.append(f"{group} brings {', '.join(required)} along")
                guard.set_session_groups(new)
            after = guard.enabled_groups()
            if after != before:
                try:
                    await subscriptions.publish(ToolsListChanged())
                    await _request_ctx.get().session.send_tool_list_changed()
                except Exception:  # noqa: BLE001 — the change stands; the client may need a reconnect
                    note.append("could not notify the client; reconnect the server to see the tools")
        on = guard.enabled_groups()
        groups = [{"group": g, "on": g in on, "tools": len(t), "about": guard.GROUP_DESCRIPTIONS.get(g, "")}
                  for g, t in sorted(guard.TOOL_GROUPS.items())]
        out = {"groups": groups, "source": "session" if guard.session_groups() is not None else "env/config"}
        if action != "list":
            out["changed"] = sorted(on ^ before)
            out["persist"] = ("this lasts until the server stops; to keep it, set [tools] groups in "
                              "~/.config/android-re-mcp/config.toml (ANDROID_RE_MCP_TOOL_GROUPS in the "
                              "client's env for this server wins over the file)")
        if note:
            out["note"] = "; ".join(note)
        return {"status": "ok", "tool": "tool_groups", "output": out}

    _dispatch["tool_groups"] = tool_groups

    # ── List tools ─────────────────────────────────────────────────────────

    async def list_tools(_ctx: ServerRequestContext, _params: PaginatedRequestParams | None) -> ListToolsResult:
        off = guard.disabled_tools()
        on = guard.enabled_groups()
        tools = [
            Tool(
                name=s["name"],
                # WP16: the hints are only useful if clients receive them.
                annotations=ToolAnnotations(**s["annotations"]),
                **_listed_schema(s, on),
            )
            for s in TOOL_SCHEMAS
            if s["name"] not in off
        ]
        return ListToolsResult(tools=tools)

    # ── Call tool ──────────────────────────────────────────────────────────

    async def call_tool(ctx: ServerRequestContext, params: CallToolRequestParams) -> CallToolResult:
        name, arguments = params.name, params.arguments or {}
        token = _request_ctx.set(ctx)
        try:
            problem = _schema_problem(name, arguments)
            if problem is None:
                return await _run_tool(name, arguments, _dispatch, _serial_pools)
            text = f"Input validation error: {problem}"
        except Exception as exc:  # noqa: BLE001 — mcp 2.x would answer "Internal server error"
            logger.exception("Tool call %s failed outside its handler", name)
            text = _sanitize_error(exc)
        finally:
            _request_ctx.reset(token)
        return CallToolResult(content=[TextContent(type="text", text=text)], is_error=True)

    # ── List resources ─────────────────────────────────────────────────────

    async def list_resources(_ctx: ServerRequestContext, _params: PaginatedRequestParams | None) -> ListResourcesResult:
        resources = [
            Resource(uri=uri, name=filename, description=desc, mime_type="text/markdown")
            for uri, filename, desc in RESOURCE_DEFS
        ]
        return ListResourcesResult(resources=resources)

    # ── Read resource ──────────────────────────────────────────────────────

    async def read_resource(_ctx: ServerRequestContext, params: ReadResourceRequestParams) -> ReadResourceResult:
        uri = str(params.uri)
        match = next(
            ((u, f, d) for u, f, d in RESOURCE_DEFS if u == uri),
            None,
        )
        if match is None:
            raise MCPError(INVALID_PARAMS, f"Unknown resource URI: {uri}")
        _uri, filename, _desc = match
        path = KNOWLEDGE_DIR / filename
        if not path.exists():
            text = f"# {filename}\n\n_Content not yet available._\n"
        else:
            text = render_pack(path.read_text(encoding="utf-8"))
        return ReadResourceResult(contents=[TextResourceContents(uri=uri, mime_type="text/markdown", text=text)])

    # ── List prompts ───────────────────────────────────────────────────────

    async def list_prompts(_ctx: ServerRequestContext, _params: PaginatedRequestParams | None) -> ListPromptsResult:
        arguments = [PromptArgument(name=arg, description=arg_desc, required=False)
                     for arg, arg_desc in PROMPT_ARGUMENTS]
        prompts = [
            Prompt(name=name, description=desc, arguments=arguments)
            for name, desc, _file in PROMPT_DEFS
        ]
        return ListPromptsResult(prompts=prompts)

    # ── Get prompt ─────────────────────────────────────────────────────────

    async def get_prompt(_ctx: ServerRequestContext, params: GetPromptRequestParams) -> GetPromptResult:
        name = params.name
        match = next((p for p in PROMPT_DEFS if p[0] == name), None)
        if match is None:
            raise MCPError(INVALID_PARAMS, f"Unknown prompt: {name}")
        _name, desc, filename = match
        values = dict(params.arguments or {})
        unknown = sorted(set(values) - {arg for arg, _desc in PROMPT_ARGUMENTS})
        if unknown:
            raise MCPError(INVALID_PARAMS, f"Unknown prompt argument(s) for {name}: {', '.join(unknown)}; "
                           f"prompts take {', '.join(arg for arg, _desc in PROMPT_ARGUMENTS)}")
        path = KNOWLEDGE_DIR / filename
        if path.exists():
            text = render_pack(path.read_text(encoding="utf-8"), values)
        else:
            text = f"# {name}\n\n_Prompt not yet implemented._\n"

        return GetPromptResult(
            description=desc,
            messages=[
                PromptMessage(
                    role="user",
                    content=TextContent(type="text", text=text),
                )
            ],
        )

    # ── Server ─────────────────────────────────────────────────────────────

    subscriptions = InMemorySubscriptionBus()
    server = Server(
        "android-re-mcp",
        version=__version__,
        on_list_tools=list_tools,
        on_call_tool=call_tool,
        on_list_resources=list_resources,
        on_read_resource=read_resource,
        on_list_prompts=list_prompts,
        on_get_prompt=get_prompt,
        on_subscriptions_listen=ListenHandler(subscriptions),
    )

    async def discover(_ctx: ServerRequestContext, _params: RequestParams | None) -> DiscoverResult:
        """server/discover, which replaces initialize from protocol 2026-07-28 on.

        The library's own answer has no way to follow the tool groups in the
        instructions, and it would promise change notifications for resources
        and prompts, which never change here.
        """
        return DiscoverResult(
            supported_versions=list(MODERN_PROTOCOL_VERSIONS),
            capabilities=server.get_capabilities(NotificationOptions(tools_changed=True)),
            instructions=_server_instructions(),
        )

    server.add_request_handler("server/discover", RequestParams, discover)

    # ── SSE helper ─────────────────────────────────────────────────────────

    async def run_stdio() -> None:
        from mcp.server.stdio import stdio_server

        options = server.create_initialization_options(NotificationOptions(tools_changed=True))
        options = options.model_copy(update={"instructions": _server_instructions()})
        try:
            async with stdio_server() as (read_stream, write_stream):
                await server.run(
                    read_stream,
                    write_stream,
                    options,
                )
        finally:
            await asyncio.to_thread(_cleanup_server_resources)

    async def run_sse(host: str = "127.0.0.1", port: int = 8765) -> None:
        import os

        import uvicorn
        from mcp.server.sse import SseServerTransport
        from starlette.applications import Starlette
        from starlette.responses import Response
        from starlette.routing import Mount, Route

        token = os.environ.get("ANDROID_RE_MCP_TOKEN", "")
        loopback = _bind_is_loopback(host)
        if not loopback and not token:
            raise SystemExit(
                f"Refusing to listen on {host} without ANDROID_RE_MCP_TOKEN. "
                "This server can run adb and Frida commands."
            )
        if loopback and not token:
            logger.warning(
                "SSE on %s has no ANDROID_RE_MCP_TOKEN: any local user can "
                "connect and run adb/Frida commands. Set a token on shared hosts.", host
            )

        # Fail closed: the declared mcp floor has transport_security. A
        # fallback without security_settings would silently drop the Host
        # allow-list (dead code under the declared floor, but it failed open).
        sse = SseServerTransport(
            "/messages/",
            security_settings=_sse_transport_settings(host, loopback),
        )

        async def handle_sse(request):  # noqa: ANN001
            async with sse.connect_sse(
                request.scope, request.receive, request._send  # type: ignore[attr-defined]
            ) as streams:
                options = server.create_initialization_options(NotificationOptions(tools_changed=True))
                options = options.model_copy(
                    update={"instructions": _server_instructions()},
                )
                await server.run(
                    streams[0], streams[1], options
                )
            return Response()

        app = _BearerAuth(
            Starlette(
                routes=[
                    Route("/sse", endpoint=handle_sse),
                    Mount("/messages/", app=sse.handle_post_message),
                ]
            ),
            token,
        )
        config = uvicorn.Config(app, host=host, port=port, log_level="warning")
        try:
            await uvicorn.Server(config).serve()
        finally:
            await asyncio.to_thread(_cleanup_server_resources)

    # Attach transport helpers to the server object so __main__ can call them
    server.run_stdio = run_stdio  # type: ignore[attr-defined]
    server.run_sse = run_sse  # type: ignore[attr-defined]

    return server
