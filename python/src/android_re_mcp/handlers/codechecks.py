"""GAP-1: the code-level evidence vuln_sweep's deep checks read, gathered with few dexfile-cli runs.

One ``xrefs`` run over every framework class the checks name gives each call site, grouped by the
calling method. ``hierarchy`` runs answer who implements an interface (trust managers, hostname
verifiers, WebView clients) and whether the override is trivial. ``xrefs --args`` runs give the
constants reaching a call's arguments; they run only for methods the first run found. Everything is
intra-method: no flow across methods, fields written at run time or string building is followed.

A check registers what it needs in ``NEEDS``; ``collect`` runs the union once per APK.
"""
from __future__ import annotations

import time

from android_re_mcp.handlers.dex import DexHandler, jar_capabilities
from android_re_mcp.paths import tools_dir

TOOL = "code_checks"
_REF_LIMIT = 200000
_ARG_LIMIT = 5000
_HIERARCHY_LIMIT = 2000
SCOPE = ("intra-method: constants and calls are read inside one method; flows across methods, fields "
         "written at run time and string building are not followed, and a call named through an app "
         "subclass of a framework class is not matched unless the check says so")

# check id -> {"classes": [...], "args": [(class, method)], "hierarchy": [(class, method, trivial_throw)],
#              "subclass_args": [(roots, method)]}
NEEDS: dict[str, dict] = {}


def need(check: str, classes: tuple[str, ...] = (), args: tuple[tuple[str, str], ...] = (),
         hierarchy: tuple[tuple[str, str, bool], ...] = (),
         subclass_args: tuple[tuple[tuple[str, ...], str], ...] = ()) -> None:
    """subclass_args: calls to a method named through the roots or any app subclass of them
    (this.openFileOutput names the app's own Activity), with their argument constants."""
    NEEDS[check] = {"classes": list(classes), "args": list(args), "hierarchy": list(hierarchy),
                    "subclass_args": list(subclass_args)}


def descriptor_of(dotted: str) -> str:
    return "L" + dotted.replace(".", "/") + ";"


def _union(key: str) -> list:
    out: list = []
    for spec in NEEDS.values():
        for item in spec[key]:
            if item not in out:
                out.append(item)
    return out


def collect(apk_path: str, dex: DexHandler | None = None) -> dict:
    """The stage: {status, tool, output} with refs, hierarchy and args results."""
    dex = dex or DexHandler()
    required = dex._require(TOOL)
    if isinstance(required, dict):
        return required
    caps = jar_capabilities(required[0])
    runs: list[dict] = []

    def jar(what: str, cli: list[str]) -> dict | None:
        started = time.monotonic()
        result = dex._run(TOOL, cli)
        runs.append({"run": what, "status": result.get("status"),
                     "ms": int((time.monotonic() - started) * 1000),
                     **({"error": str(result.get("error"))[:300]} if result.get("status") != "ok" else {})})
        return result.get("result") if result.get("status") == "ok" else None

    classes = _union("classes")
    refs = jar("xrefs classes", ["xrefs", apk_path, "--class=" + ",".join(classes), "--limit", str(_REF_LIMIT)]) \
        if classes else {"refs": [], "truncated": False}
    if refs is None:
        return {"status": "error", "tool": TOOL, "error": runs[-1].get("error", "xrefs failed"),
                "output": {"runs": runs}}
    by_target: dict[str, list[dict]] = {}
    by_method: dict[tuple[str, str], set[str]] = {}
    for row in refs.get("refs", []):
        target = row.get("target")
        if not isinstance(target, str) or "method" not in row:
            continue
        site = {"class": row["class"], "method": row["method"], **({"dex": row["dex"]} if row.get("dex") else {})}
        by_target.setdefault(target, []).append(site)
        by_method.setdefault((row["class"], row["method"]), set()).add(target)

    hierarchy: dict[str, dict] = {}
    if "hierarchy" in caps:
        for cls, method, trivial_throw in _union("hierarchy"):
            cli = ["hierarchy", apk_path, "--class=" + cls, "--method=" + method, "--limit", str(_HIERARCHY_LIMIT)]
            if trivial_throw:
                cli.append("--trivial-throw")
            result = jar(f"hierarchy {cls}", cli)
            if result is not None:
                hierarchy[f"{cls}.{method}"] = result

    args: dict[str, list[dict]] = {}
    if "args" in caps:
        for cls, method in _union("args"):
            prefix = f"{descriptor_of(cls)}->{method}("
            if not any(t.startswith(prefix) for t in by_target):
                continue
            result = jar(f"args {cls}.{method}", ["xrefs", apk_path, "--class=" + cls, "--method=" + method,
                                                   "--args", "--limit", str(_ARG_LIMIT)])
            if result is not None:
                args[f"{cls}.{method}"] = result.get("calls", [])

    # calls named through an app subclass of a framework class: hierarchy for the subclasses, one xrefs per
    # method over all of them, then --args only for the classes the calls name
    subclass_args: dict[str, list[dict]] = {}
    if {"hierarchy", "args"} <= caps:
        subclasses: dict[str, list[str]] = {}
        for roots, method in _union("subclass_args"):
            names: list[str] = list(roots)
            for root in roots:
                if root not in subclasses:
                    result = jar(f"hierarchy {root}", ["hierarchy", apk_path, "--class=" + root,
                                                       "--limit", str(_HIERARCHY_LIMIT)])
                    subclasses[root] = [row["class"] for row in (result or {}).get("subclasses", [])]
                names += [n for n in subclasses[root] if n not in names]
            found = jar(f"xrefs {method}", ["xrefs", apk_path, "--class=" + ",".join(names), "--method=" + method,
                                             "--limit", str(_ARG_LIMIT)])
            owners = sorted({row["target"].split(";->", 1)[0][1:].replace("/", ".")
                             for row in (found or {}).get("refs", []) if isinstance(row.get("target"), str)})
            calls: list[dict] = []
            for owner in owners:
                result = jar(f"args {owner}.{method}", ["xrefs", apk_path, "--class=" + owner, "--method=" + method,
                                                        "--args", "--limit", str(_ARG_LIMIT)])
                calls += (result or {}).get("calls", [])
            subclass_args[method] = calls

    output = {
        "capabilities": {"hierarchy": "hierarchy" in caps, "args": "args" in caps},
        "jar": str(tools_dir() / "dexfile-cli.jar"),
        "refs_total": refs.get("total", 0),
        "refs_truncated": bool(refs.get("truncated")),
        "by_target": by_target,
        "by_method": {f"{c}->{m}": sorted(t) for (c, m), t in by_method.items()},
        "hierarchy": hierarchy,
        "args": args,
        "subclass_args": subclass_args,
        "runs": runs,
        "scope": SCOPE,
    }
    return {"status": "ok", "tool": TOOL, "output": output}


# ── helpers the evaluators share ──────────────────────────────────────────

def sites(output: dict, cls: str, method: str) -> list[dict]:
    """Call sites of cls.method (any overload) from the xrefs run."""
    prefix = f"{descriptor_of(cls)}->{method}("
    out: list[dict] = []
    for target, rows in output.get("by_target", {}).items():
        if target.startswith(prefix):
            out += [{**row, "target": target} for row in rows]
    return out


def method_targets(output: dict, cls: str, method: str) -> list[str]:
    """Every framework target the calling method cls->method refers to."""
    return output.get("by_method", {}).get(f"{cls}->{method}", [])


def arg_values(call: dict, index: int) -> list[dict]:
    args = call.get("args") or []
    return args[index].get("values", []) if index < len(args) else []


def location(call: dict) -> str:
    return f"{call['class']}->{call['method']}" + (f" ({call['dex']})" if call.get("dex") else "")


def not_assessed_reason(output: dict | None, needs: tuple[str, ...]) -> str | None:
    """Why a check cannot run on this jar, or None."""
    if output is None:
        return None
    caps = output.get("capabilities", {})
    missing = [n for n in needs if not caps.get(n)]
    if missing:
        what = " and ".join("hierarchy" if n == "hierarchy" else "xrefs --args" for n in missing)
        return (f"the installed dexfile-cli jar has no {what} (dexfile-cli master after 0.10.1); "
                "the check did not run")
    return None


def constant_truth(values: list[dict]) -> str:
    """'true' when some reaching value is a non-zero int, 'false' when every one is zero, else 'not_constant'."""
    if any(v.get("kind") == "int" and v.get("value") for v in values):
        return "true"
    if values and all(v.get("kind") == "int" and v.get("value") == 0 for v in values):
        return "false"
    return "not_constant"


def evidence_for(sweep, ctx: dict, calls: list[dict], snippet) -> list[dict]:
    return [sweep._evidence(ctx, "dexfile-cli", location(c), snippet(c)) for c in calls[:25]]


# ── webview_config ─────────────────────────────────────────────────────────

_WEBSETTINGS = "android.webkit.WebSettings"
_WEBVIEW = "android.webkit.WebView"
# (class, method, argument index, what true means, severity, MASWE)
_WEB_FLAGS = [
    (_WEBSETTINGS, "setJavaScriptEnabled", 1, "JavaScript enabled in a WebView", "low", "MASWE-0033"),
    (_WEBSETTINGS, "setAllowFileAccess", 1, "WebView allows file:// access", "medium", "MASWE-0034"),
    (_WEBSETTINGS, "setAllowFileAccessFromFileURLs", 1,
     "WebView lets file:// pages read other files", "high", "MASWE-0034"),
    (_WEBSETTINGS, "setAllowUniversalAccessFromFileURLs", 1,
     "WebView lets file:// pages reach any origin", "high", "MASWE-0034"),
    (_WEBVIEW, "setWebContentsDebuggingEnabled", 0, "WebView remote debugging enabled", "medium", None),
]
_SSL_PROCEED = "Landroid/webkit/SslErrorHandler;->proceed()V"
need("webview_config", classes=(_WEBSETTINGS, _WEBVIEW, "android.webkit.SslErrorHandler"),
     args=tuple((c, m) for c, m, *_ in _WEB_FLAGS),
     hierarchy=(("android.webkit.WebViewClient", "onReceivedSslError", False),))


def eval_webview_config(sweep, ctx: dict, output: dict) -> dict:
    findings: list[dict] = []
    not_constant: list[dict] = []
    for cls, method, index, what, severity, maswe in _WEB_FLAGS:
        on = []
        for call in output["args"].get(f"{cls}.{method}", []):
            state = constant_truth(arg_values(call, index))
            if state == "true":
                on.append(call)
            elif state == "not_constant":
                not_constant.append({"api": f"{cls}.{method}", "at": location(call), "note": "value not constant"})
        if on:
            findings.append(sweep._finding(
                ctx, title=f"{what} ({method}(true))", severity=severity, confidence="high",
                description=f"{cls}.{method} is called with the constant true at {len(on)} call site(s).",
                recommendation="Leave it off unless the WebView loads only trusted, local content.",
                masvs=["MASVS-PLATFORM-2"], maswe=[maswe] if maswe else [],
                evidence=evidence_for(sweep, ctx, on, lambda c, m=method: f"{m}(true)")))
    bridges = sites(output, _WEBVIEW, "addJavascriptInterface")
    if bridges:
        findings.append(sweep._finding(
            ctx, title="JavaScript bridge exposed to WebView content (addJavascriptInterface)",
            severity="medium", confidence="medium",
            description=f"addJavascriptInterface is called at {len(bridges)} site(s); any page the WebView loads "
                        "can call the bridged object's @JavascriptInterface methods.",
            recommendation="Expose the bridge only to trusted origins and keep its methods narrow.",
            masvs=["MASVS-PLATFORM-2"], maswe=["MASWE-0033"],
            evidence=[sweep._evidence(ctx, "dexfile-cli", location(s), s["target"]) for s in bridges[:25]]))
    clients = output["hierarchy"].get("android.webkit.WebViewClient.onReceivedSslError", {})
    proceeding = [o for o in clients.get("overrides", [])
                  if _SSL_PROCEED in method_targets(output, o["class"], o["method"] + o["descriptor"])]
    if proceeding:
        findings.append(sweep._finding(
            ctx, title="WebView ignores TLS errors (onReceivedSslError calls proceed)",
            severity="high", confidence="high",
            description="These WebViewClient overrides call SslErrorHandler.proceed(), which loads the page "
                        "despite the certificate error.",
            recommendation="Call handler.cancel() (the default) and fix the server certificate instead.",
            masvs=["MASVS-PLATFORM-2", "MASVS-NETWORK-1"], maswe=["MASWE-0027"],
            evidence=[sweep._evidence(ctx, "dexfile-cli", f"{o['class']}->{o['method']}{o['descriptor']}",
                                      "SslErrorHandler.proceed()") for o in proceeding[:25]]))
    details = {"not_constant": not_constant[:50], "ssl_error_overrides": len(clients.get("overrides", [])),
               "scope": output["scope"]}
    return {"state": "checked", "findings": findings, "details": details}


# ── trust_all_tls ──────────────────────────────────────────────────────────

_TRUST_MANAGERS = ("javax.net.ssl.X509TrustManager", "javax.net.ssl.X509ExtendedTrustManager")
_HOSTNAME_VERIFIER = "javax.net.ssl.HostnameVerifier"
_ALLOW_ALL = ("Lorg/apache/http/conn/ssl/SSLSocketFactory;->ALLOW_ALL_HOSTNAME_VERIFIER:",
              "Lorg/apache/http/conn/ssl/NoopHostnameVerifier;",
              "Lorg/apache/http/conn/ssl/AllowAllHostnameVerifier;")
need("trust_all_tls",
     classes=("org.apache.http.conn.ssl.SSLSocketFactory", "org.apache.http.conn.ssl.NoopHostnameVerifier",
              "org.apache.http.conn.ssl.AllowAllHostnameVerifier"),
     # a throwing checkServerTrusted rejects everything, which is safe: --trivial-throw stays off
     hierarchy=tuple((cls, "checkServerTrusted", False) for cls in _TRUST_MANAGERS)
     + ((_HOSTNAME_VERIFIER, "verify", False),))


def _trivial_overrides(output: dict, cls: str, method: str, reasons: tuple[str, ...]) -> list[dict]:
    result = output["hierarchy"].get(f"{cls}.{method}", {})
    return [o for o in result.get("overrides", []) if o.get("trivial") and o.get("trivial_reason") in reasons]


def eval_trust_all_tls(sweep, ctx: dict, output: dict) -> dict:
    findings: list[dict] = []
    seen: set[str] = set()
    trusting = []
    for cls in _TRUST_MANAGERS:
        for o in _trivial_overrides(output, cls, "checkServerTrusted", ("return-void",)):
            key = o["class"] + o["descriptor"]
            if key not in seen:
                seen.add(key)
                trusting.append(o)
    if trusting:
        findings.append(sweep._finding(
            ctx, title="Trust manager accepts every certificate (empty checkServerTrusted)",
            severity="high", confidence="high",
            description="These X509TrustManager implementations return from checkServerTrusted without "
                        "checking anything; a connection that uses one trusts any certificate.",
            recommendation="Use the platform trust manager (or pin with a network security config).",
            masvs=["MASVS-NETWORK-1"], maswe=["MASWE-0027"],
            evidence=[sweep._evidence(ctx, "dexfile-cli", f"{o['class']}->checkServerTrusted{o['descriptor']}",
                                      o["trivial_reason"]) for o in trusting[:25]]))
    accepting = _trivial_overrides(output, _HOSTNAME_VERIFIER, "verify", ("returns 1",))
    if accepting:
        findings.append(sweep._finding(
            ctx, title="Hostname verifier accepts every host (verify returns true)",
            severity="high", confidence="high",
            description="These HostnameVerifier implementations return true without looking at the host.",
            recommendation="Use HttpsURLConnection.getDefaultHostnameVerifier() or OkHttp's default.",
            masvs=["MASVS-NETWORK-1"], maswe=["MASWE-0027"],
            evidence=[sweep._evidence(ctx, "dexfile-cli", f"{o['class']}->verify{o['descriptor']}",
                                      "returns true") for o in accepting[:25]]))
    legacy = [{**row, "target": target} for target, rows in output["by_target"].items()
              if target.startswith(_ALLOW_ALL) for row in rows]
    if legacy:
        findings.append(sweep._finding(
            ctx, title="Apache HTTP accept-all hostname verifier used",
            severity="high", confidence="medium",
            description="ALLOW_ALL_HOSTNAME_VERIFIER, NoopHostnameVerifier or AllowAllHostnameVerifier is "
                        "referenced: connections that use it skip hostname checks.",
            recommendation="Remove it and use a verifier that checks the host.",
            masvs=["MASVS-NETWORK-1"], maswe=["MASWE-0027"],
            evidence=[sweep._evidence(ctx, "dexfile-cli", location(r), r["target"]) for r in legacy[:25]]))
    details = {"trust_manager_overrides": sum(len(output["hierarchy"].get(f"{c}.checkServerTrusted", {})
                                                  .get("overrides", [])) for c in _TRUST_MANAGERS),
               "hostname_verifier_overrides": len(output["hierarchy"].get(f"{_HOSTNAME_VERIFIER}.verify", {})
                                                  .get("overrides", [])),
               "scope": output["scope"]}
    return {"state": "checked", "findings": findings, "details": details}


# ── crypto_misuse ──────────────────────────────────────────────────────────

_CIPHER = "javax.crypto.Cipher"
_IV = "javax.crypto.spec.IvParameterSpec"
_KEYSPEC = "javax.crypto.spec.SecretKeySpec"
_DIGEST = "java.security.MessageDigest"
_RANDOM = "java.util.Random"
_WEAK_CIPHERS = ("DES", "DESEDE", "TRIPLEDES", "3DES", "RC4", "ARCFOUR", "RC2", "BLOWFISH")
_BLOCK_CIPHERS = ("AES", "DES", "DESEDE", "TRIPLEDES", "BLOWFISH", "RC2")
_WEAK_DIGESTS = ("MD2", "MD4", "MD5", "SHA1", "SHA-1", "SHA")
_CRYPTO_TARGETS = tuple("L" + c.replace(".", "/") + ";" for c in
                        (_CIPHER, _IV, _KEYSPEC, "javax.crypto.KeyGenerator", "javax.crypto.Mac"))
need("crypto_misuse", classes=(_CIPHER, _IV, _KEYSPEC, _DIGEST, _RANDOM, "javax.crypto.KeyGenerator",
                               "javax.crypto.Mac"),
     args=((_CIPHER, "getInstance"), (_IV, "<init>"), (_KEYSPEC, "<init>"), (_DIGEST, "getInstance")))


def _strings(values: list[dict]) -> list[str]:
    return [v["value"] for v in values if v.get("kind") == "string"]


def cipher_problem(transformation: str) -> tuple[str, str] | None:
    """(kind, why) for a Cipher.getInstance transformation that is weak, else None."""
    parts = transformation.split("/")
    algorithm = parts[0].strip().upper()
    if algorithm in _WEAK_CIPHERS:
        return "weak", f"{parts[0]} is a broken or legacy cipher"
    if algorithm in _BLOCK_CIPHERS:
        if len(parts) == 1:
            return "ecb", f"\"{transformation}\" with no mode uses the provider default, ECB"
        if parts[1].strip().upper() == "ECB":
            return "ecb", f"\"{transformation}\" uses ECB, which leaks patterns in the plaintext"
    return None


def eval_crypto_misuse(sweep, ctx: dict, output: dict) -> dict:
    findings: list[dict] = []
    not_constant: list[dict] = []
    ecb: list[tuple[dict, str]] = []
    weak: list[tuple[dict, str]] = []
    for call in output["args"].get(f"{_CIPHER}.getInstance", []):
        values = arg_values(call, 0)
        names = _strings(values)
        if not names:
            not_constant.append({"api": f"{_CIPHER}.getInstance", "at": location(call), "note": "value not constant"})
        for name in names:
            problem = cipher_problem(name)
            if problem:
                (ecb if problem[0] == "ecb" else weak).append((call, problem[1]))
    for group, title, severity, maswe in ((ecb, "Block cipher in ECB mode", "medium", "MASWE-0007"),
                                          (weak, "Broken or legacy cipher (DES, 3DES, RC4, Blowfish)", "high",
                                           "MASWE-0007")):
        if group:
            findings.append(sweep._finding(
                ctx, title=title, severity=severity, confidence="high",
                description=f"Cipher.getInstance is called with a weak transformation at {len(group)} site(s).",
                recommendation="Use AES/GCM/NoPadding (or ChaCha20-Poly1305) with a fresh random nonce.",
                masvs=["MASVS-CRYPTO-1"], maswe=[maswe],
                evidence=[sweep._evidence(ctx, "dexfile-cli", location(c), why) for c, why in group[:25]]))
    for cls, title, severity, maswe, advice in (
            (_KEYSPEC, "Hardcoded encryption key (SecretKeySpec from a constant array)", "high", ["MASWE-0004"],
             "Generate keys at run time and keep them in the Android Keystore."),
            (_IV, "Static IV (IvParameterSpec from a constant array)", "medium", [],
             "Use a fresh random IV or nonce for every encryption.")):
        fixed = [c for c in output["args"].get(f"{cls}.<init>", [])
                 if any(v.get("kind") == "array" for v in arg_values(c, 1))]
        if fixed:
            findings.append(sweep._finding(
                ctx, title=title, severity=severity, confidence="high",
                description=f"{cls} is built from a byte array that is a constant in the calling method.",
                recommendation=advice, masvs=["MASVS-CRYPTO-2" if cls == _KEYSPEC else "MASVS-CRYPTO-1"],
                maswe=maswe,
                evidence=[sweep._evidence(ctx, "dexfile-cli", location(c),
                                          next(v["hex"] for v in arg_values(c, 1) if v.get("kind") == "array"))
                          for c in fixed[:25]]))
    digests = [(c, n) for c in output["args"].get(f"{_DIGEST}.getInstance", [])
               for n in _strings(arg_values(c, 0)) if n.strip().upper() in _WEAK_DIGESTS]
    if digests:
        findings.append(sweep._finding(
            ctx, title="Weak hash algorithm (MD5, SHA-1)", severity="low", confidence="medium",
            description="MessageDigest.getInstance is called with MD5, SHA-1 or older; this matters where the "
                        "hash protects integrity or passwords, not for checksums or cache keys.",
            recommendation="Use SHA-256 or better; for passwords use a slow KDF (PBKDF2, scrypt, Argon2).",
            masvs=["MASVS-CRYPTO-1"], maswe=["MASWE-0008"],
            evidence=[sweep._evidence(ctx, "dexfile-cli", location(c), n) for c, n in digests[:25]]))
    weak_random = [s for s in sites(output, _RANDOM, "<init>")
                   if any(t.startswith(_CRYPTO_TARGETS)
                          for t in method_targets(output, s["class"], s["method"]))]
    if weak_random:
        findings.append(sweep._finding(
            ctx, title="java.util.Random used next to cryptography", severity="medium", confidence="medium",
            description="java.util.Random is created in a method that also uses cipher, key or IV classes; "
                        "its output is predictable.",
            recommendation="Use SecureRandom for keys, IVs, nonces and tokens.",
            masvs=["MASVS-CRYPTO-1"], maswe=["MASWE-0012"],
            evidence=[sweep._evidence(ctx, "dexfile-cli", location(s), "new java.util.Random()")
                      for s in weak_random[:25]]))
    return {"state": "checked", "findings": findings,
            "details": {"not_constant": not_constant[:50], "scope": output["scope"]}}


# ── pending_intent ─────────────────────────────────────────────────────────

_PENDING = "android.app.PendingIntent"
_INTENT = "android.content.Intent"
_PI_FACTORIES = ("getActivity", "getActivities", "getBroadcast", "getService", "getForegroundService")
FLAG_IMMUTABLE = 0x04000000
FLAG_MUTABLE = 0x02000000
_EXPLICIT = ("Landroid/content/Intent;-><init>(Landroid/content/Context;Ljava/lang/Class;)V",
             "Landroid/content/Intent;-><init>(Ljava/lang/String;Landroid/net/Uri;Landroid/content/Context;"
             "Ljava/lang/Class;)V",
             "Landroid/content/Intent;->setClass(", "Landroid/content/Intent;->setClassName(",
             "Landroid/content/Intent;->setComponent(", "Landroid/content/Intent;->setPackage(",
             "Landroid/content/Intent;->setSelector(")
_INTENT_NEW = "Landroid/content/Intent;-><init>("
need("pending_intent", classes=(_PENDING, _INTENT), args=tuple((_PENDING, m) for m in _PI_FACTORIES))


def target_sdk(ctx: dict) -> int | None:
    manifest = ctx.get("outputs", {}).get("manifest", {}) or {}
    value = manifest.get("target_sdk") or manifest.get("min_sdk")
    return value if isinstance(value, int) else None


def intent_kind(output: dict, call: dict) -> str:
    """'explicit', 'implicit' or 'elsewhere' for the intent built in the calling method (intra-method)."""
    targets = method_targets(output, call["class"], call["method"])
    if any(t.startswith(_EXPLICIT) for t in targets):
        return "explicit"
    if any(t.startswith(_INTENT_NEW) for t in targets):
        return "implicit"
    return "elsewhere"


def eval_pending_intent(sweep, ctx: dict, output: dict) -> dict:
    target = target_sdk(ctx)
    risky: list[tuple[dict, str]] = []
    counts = {"immutable": 0, "mutable_explicit": 0, "mutable_elsewhere": 0, "not_constant_total": 0,
              "no_flag_throws": 0}
    not_constant: list[dict] = []
    for method in _PI_FACTORIES:
        for call in output["args"].get(f"{_PENDING}.{method}", []):
            values = arg_values(call, 3)
            if not values or any(v.get("kind") != "int" for v in values):
                counts["not_constant_total"] += 1
                not_constant.append({"api": f"{_PENDING}.{method}", "at": location(call), "note": "flags not constant"})
                continue
            for value in values:
                flags = value["value"]
                if flags & FLAG_IMMUTABLE:
                    counts["immutable"] += 1
                    continue
                if not flags & FLAG_MUTABLE and target is not None and target >= 31:
                    counts["no_flag_throws"] += 1  # Android 12+ refuses it for targetSdk 31+: a crash, not a hole
                    continue
                kind = intent_kind(output, call)
                if kind == "implicit":
                    why = "FLAG_MUTABLE" if flags & FLAG_MUTABLE else f"no FLAG_IMMUTABLE (mutable by default, targetSdk {target})"
                    risky.append((call, f"{method} flags {value['hex']}: {why}, implicit intent"))
                else:
                    counts["mutable_" + kind] += 1
    findings = []
    if risky:
        findings.append(sweep._finding(
            ctx, title="Mutable PendingIntent wrapping an implicit intent", severity="high", confidence="medium",
            description="A PendingIntent that is mutable and wraps an intent with no component or package can "
                        "be filled in by the app that receives it, which then acts with this app's identity.",
            recommendation="Pass FLAG_IMMUTABLE, or make the inner intent explicit (setComponent/setPackage).",
            masvs=["MASVS-PLATFORM-1"], maswe=[],
            evidence=[sweep._evidence(ctx, "dexfile-cli", location(c), why) for c, why in risky[:25]]))
    return {"state": "checked", "findings": findings,
            "details": {**counts, "target_sdk": target, "not_constant": not_constant[:50],
                        "intent_scope": "the intent counts as implicit when the calling method builds an Intent "
                                        "and calls none of setClass, setClassName, setComponent, setPackage, "
                                        "setSelector or the Context/Class constructors",
                        "scope": output["scope"]}}


# ── intent_redirection ─────────────────────────────────────────────────────

_EXTRA_READS = ("Landroid/content/Intent;->getParcelableExtra(", "Landroid/os/Bundle;->getParcelable(")
# the call names the caller's own class (this.startActivity), so the body is read instead of xrefs
_LAUNCHES = ("startActivity", "startActivityForResult", "startActivities", "startService",
             "startForegroundService", "bindService", "sendBroadcast", "sendOrderedBroadcast", "setResult")
_MAX_BODIES = 200
need("intent_redirection", classes=(_INTENT, "android.os.Bundle"))


def _launches_in(smali: str) -> list[str]:
    found = []
    for line in smali.splitlines():
        line = line.strip()
        if line.startswith("invoke-") and "->" in line:
            name = line.split("->", 1)[1].split("(", 1)[0]
            if name in _LAUNCHES and name not in found:
                found.append(name)
    return found


def eval_intent_redirection(sweep, ctx: dict, output: dict, dex: DexHandler | None = None) -> dict:
    components = {c["name"]: c for c in (ctx["outputs"].get("manifest_extras", {}) or {}).get("components") or []
                  if c.get("exported") and not c.get("protected") and c.get("type") != "provider"}
    candidates: dict[tuple[str, str], str] = {}
    for target, rows in output["by_target"].items():
        if target.startswith(_EXTRA_READS):
            for row in rows:
                owner = row["class"].split("$", 1)[0]
                if owner in components:
                    candidates.setdefault((row["class"], row["method"]), owner)
    dex = dex or DexHandler()
    redirects: list[tuple[str, str, list[str]]] = []
    unread: list[str] = []
    for (cls, method), owner in list(candidates.items())[:_MAX_BODIES]:
        name, _, rest = method.partition("(")
        body = dex.dex_disassemble({"apk_path": ctx["apk_path"], "class_name": cls, "method": name,
                                    "descriptor": "(" + rest, "max_lines": 2000})
        if body.get("status") != "ok":
            unread.append(f"{cls}->{method}")
            continue
        launches = _launches_in(body["result"].get("smali", ""))
        if launches:
            redirects.append((f"{cls}->{method}", owner, launches))
    findings = []
    if redirects:
        findings.append(sweep._finding(
            ctx, title="Possible intent redirection in an exported component", severity="high", confidence="low",
            description="An exported, unprotected component reads a Parcelable extra and, in the same method, "
                        "starts an activity or service, sends a broadcast or sets a result. If the extra is the "
                        "Intent being launched, any app can reach this app's private components through it "
                        "(intra-method: the data flow itself is not traced).",
            recommendation="Do not launch intents taken from extras; if needed, check the target component and "
                           "drop URI grant flags first.",
            masvs=["MASVS-PLATFORM-1"], maswe=["MASWE-0032"],
            evidence=[sweep._evidence(ctx, "dexfile-cli", where, f"{owner}: getParcelableExtra + {', '.join(l)}")
                      for where, owner, l in redirects[:25]]))
    return {"state": "checked", "findings": findings,
            "details": {"exported_components": len(components), "candidate_methods": len(candidates),
                        "bodies_read": min(len(candidates), _MAX_BODIES) - len(unread),
                        "unread": unread[:25], "label": "intra-method", "scope": output["scope"]}}


# ── dynamic_code_loading ───────────────────────────────────────────────────

_LOADERS = ("dalvik.system.DexClassLoader", "dalvik.system.PathClassLoader", "dalvik.system.DelegateLastClassLoader",
            "dalvik.system.InMemoryDexClassLoader", "dalvik.system.BaseDexClassLoader")
_EXTERNAL_MARKS = ("/sdcard", "/storage/", "/mnt/", "Android/data", "Download")
_EXTERNAL_TARGETS = ("Landroid/os/Environment;->getExternalStorage", "Landroid/os/Environment;->getExternalStoragePublic",
                     "Landroid/content/Context;->getExternalFilesDir", "Landroid/content/Context;->getExternalCacheDir")
need("dynamic_code_loading", classes=(*_LOADERS, "java.lang.System", "java.lang.Runtime", "android.os.Environment"),
     args=(*((c, "<init>") for c in _LOADERS[:3]), ("java.lang.System", "load"), ("java.lang.Runtime", "load")))


def _path_of(call: dict) -> tuple[str | None, str]:
    """The dex or library path argument as (constant or None, text for the evidence)."""
    target = call.get("target", "")
    index = 0 if target.startswith("Ljava/lang/System;") else 1
    values = arg_values(call, index)
    strings = [v["value"] for v in values if v.get("kind") == "string"]
    if strings:
        return strings[0], strings[0]
    reasons = sorted({v.get("reason", v.get("kind", "?")) for v in values})
    return None, "path not constant (" + ", ".join(reasons) + ")"


def eval_dynamic_code_loading(sweep, ctx: dict, output: dict) -> dict:
    external: list[tuple[dict, str]] = []
    other: list[tuple[dict, str]] = []
    for key, calls in output["args"].items():
        cls = key.rsplit(".", 1)[0]
        if cls not in _LOADERS and cls not in ("java.lang.System", "java.lang.Runtime"):
            continue
        for call in calls:
            constant, text = _path_of(call)
            in_method = method_targets(output, call["class"], call["method"])
            outside = (constant is not None and any(m in constant for m in _EXTERNAL_MARKS)) or \
                any(t.startswith(_EXTERNAL_TARGETS) for t in in_method)
            (external if outside else other).append((call, f"{call['target'].split('(')[0]}: {text}"))
    memory = sites(output, "dalvik.system.InMemoryDexClassLoader", "<init>")
    other += [(s, "InMemoryDexClassLoader: dex from a buffer") for s in memory]
    findings = []
    if external:
        findings.append(sweep._finding(
            ctx, title="Code loaded from external storage", severity="high", confidence="medium",
            description="A class loader or System.load takes a path on shared storage (a constant path, or the "
                        "method also asks for an external storage directory). Other apps can replace the file.",
            recommendation="Load code only from the APK or app-private storage, and verify it before loading.",
            masvs=["MASVS-CODE-4"], maswe=["MASWE-0049"],
            evidence=[sweep._evidence(ctx, "dexfile-cli", location(c), t) for c, t in external[:25]]))
    if other:
        findings.append(sweep._finding(
            ctx, title="Dynamic code loading", severity="low", confidence="medium",
            description="The app builds class loaders or loads native libraries from a path at run time; check "
                        "where the file comes from.",
            recommendation="Keep loaded code in the APK or app-private storage and verify its integrity.",
            masvs=["MASVS-CODE-4"], maswe=["MASWE-0049"],
            evidence=[sweep._evidence(ctx, "dexfile-cli", location(c), t) for c, t in other[:25]]))
    return {"state": "checked", "findings": findings,
            "details": {"external": len(external), "other": len(other), "scope": output["scope"]}}


# ── storage_modes ──────────────────────────────────────────────────────────

MODE_WORLD_READABLE = 1
MODE_WORLD_WRITEABLE = 2
_CONTEXT_ROOTS = ("android.content.Context", "android.content.ContextWrapper", "android.app.Activity",
                  "android.app.Service", "android.app.Application", "android.app.IntentService",
                  "android.app.job.JobService", "android.app.backup.BackupAgent")
_MODE_APIS = ("openFileOutput", "getSharedPreferences", "openOrCreateDatabase", "getDir")
need("storage_modes", subclass_args=tuple((_CONTEXT_ROOTS, m) for m in _MODE_APIS))


def eval_storage_modes(sweep, ctx: dict, output: dict) -> dict:
    target = target_sdk(ctx)
    world: list[tuple[dict, str]] = []
    refused = 0
    for method in _MODE_APIS:
        for call in output.get("subclass_args", {}).get(method, []):
            for value in arg_values(call, 2):
                if value.get("kind") != "int" or not value["value"] & (MODE_WORLD_READABLE | MODE_WORLD_WRITEABLE):
                    continue
                if target is not None and target >= 24:
                    refused += 1  # Android 7+ throws SecurityException for these modes at targetSdk 24+
                    continue
                names = [n for bit, n in ((MODE_WORLD_READABLE, "MODE_WORLD_READABLE"),
                                          (MODE_WORLD_WRITEABLE, "MODE_WORLD_WRITEABLE")) if value["value"] & bit]
                world.append((call, f"{method}(..., {'|'.join(names)})"))
    findings = []
    if world:
        findings.append(sweep._finding(
            ctx, title="File created world-readable or world-writable", severity="high", confidence="high",
            description=f"Files, preferences or databases are opened with MODE_WORLD_READABLE or "
                        f"MODE_WORLD_WRITEABLE (targetSdk {target}): any app on the device can read or change them.",
            recommendation="Use MODE_PRIVATE and share data through a FileProvider or a ContentProvider.",
            masvs=["MASVS-STORAGE-2"], maswe=["MASWE-0002"],
            evidence=[sweep._evidence(ctx, "dexfile-cli", location(c), t) for c, t in world[:25]]))
    return {"state": "checked", "findings": findings,
            "details": {"target_sdk": target, "refused_by_platform": refused, "scope": output["scope"]}}


# ── sql_injection ──────────────────────────────────────────────────────────

_SQLITE = "android.database.sqlite.SQLiteDatabase"
_SUPPORT_SQLITE = "androidx.sqlite.db.SupportSQLiteDatabase"
# (class, method, index of the SQL argument counting the receiver)
_SQL_SINKS = ((_SQLITE, "rawQuery", 1), (_SQLITE, "execSQL", 1), (_SQLITE, "rawQueryWithFactory", 2),
              (_SQLITE, "compileStatement", 1), (_SUPPORT_SQLITE, "execSQL", 1), (_SUPPORT_SQLITE, "query", 1),
              (_SUPPORT_SQLITE, "compileStatement", 1))
_STRING_BUILDERS = ("Ljava/lang/StringBuilder;->toString(", "Ljava/lang/StringBuffer;->toString(",
                    "Ljava/lang/String;->format(", "Ljava/lang/String;->concat(", "Ljava/lang/String;->join(",
                    "Landroid/text/TextUtils;->join(", "Ljava/lang/String;->replace(")
need("sql_injection", classes=(_SQLITE, _SUPPORT_SQLITE), args=tuple((c, m) for c, m, _ in _SQL_SINKS))


def eval_sql_injection(sweep, ctx: dict, output: dict) -> dict:
    built: list[tuple[dict, str]] = []
    unknown: list[dict] = []
    for cls, method, index in _SQL_SINKS:
        for call in output["args"].get(f"{cls}.{method}", []):
            if method == "query" and "->query(Ljava/lang/String;" not in call.get("target", ""):
                continue  # the SupportSQLiteQuery overloads take no SQL text
            for value in arg_values(call, index):
                if value.get("kind") == "string":
                    continue
                detail = value.get("detail", "")
                if value.get("reason") == "return value" and detail.startswith(_STRING_BUILDERS):
                    built.append((call, f"{method}(<{detail.split(';->')[0][1:].replace('/', '.')}."
                                        f"{detail.split(';->')[1].split('(')[0]}()>)"))
                else:
                    unknown.append({"api": f"{cls}.{method}", "at": location(call),
                                    "note": "SQL not constant (" + str(value.get("reason", value.get("kind"))) + ")"})
    findings = []
    if built:
        findings.append(sweep._finding(
            ctx, title="SQL built by string concatenation", severity="medium", confidence="low",
            description="A SQL statement passed to SQLite is assembled with StringBuilder, concat or format in the "
                        "same method. If any part comes from input, it can change the statement.",
            recommendation="Use ? placeholders with selectionArgs/bindArgs instead of building SQL text.",
            masvs=["MASVS-CODE-4"], maswe=[],
            evidence=[sweep._evidence(ctx, "dexfile-cli", location(c), t) for c, t in built[:25]]))
    return {"state": "checked", "findings": findings,
            "details": {"not_constant": unknown[:50], "not_constant_total": len(unknown), "scope": output["scope"]}}


# ── zip_traversal ──────────────────────────────────────────────────────────

_ENTRY_NAMES = ("Ljava/util/zip/ZipEntry;->getName(",
                "Lorg/apache/commons/compress/archivers/zip/ZipArchiveEntry;->getName(",
                "Lorg/apache/commons/compress/archivers/ArchiveEntry;->getName(")
_FILE_SINKS = ("Ljava/io/File;-><init>(", "Ljava/io/FileOutputStream;-><init>(", "Ljava/nio/file/Path;->resolve(",
               "Ljava/nio/file/Paths;->get(", "Ljava/nio/file/Files;->copy(", "Ljava/nio/file/Files;->newOutputStream(")
_SANITIZERS = ("Ljava/io/File;->getCanonicalPath(", "Ljava/io/File;->getCanonicalFile(",
               "Ljava/nio/file/Path;->normalize(", "Ljava/nio/file/Path;->toRealPath(")
need("zip_traversal", classes=("java.util.zip.ZipEntry", "org.apache.commons.compress.archivers.zip.ZipArchiveEntry",
                               "org.apache.commons.compress.archivers.ArchiveEntry", "java.io.File",
                               "java.io.FileOutputStream", "java.nio.file.Path", "java.nio.file.Paths",
                               "java.nio.file.Files"))


def eval_zip_traversal(sweep, ctx: dict, output: dict) -> dict:
    unsafe: list[str] = []
    guarded = 0
    for key, targets in output["by_method"].items():
        if not any(t.startswith(_ENTRY_NAMES) for t in targets):
            continue
        if not any(t.startswith(_FILE_SINKS) for t in targets):
            continue
        if any(t.startswith(_SANITIZERS) for t in targets):
            guarded += 1
            continue
        unsafe.append(key)
    findings = []
    if unsafe:
        findings.append(sweep._finding(
            ctx, title="Zip entry names used as file paths without a canonical-path check", severity="medium",
            confidence="low",
            description="These methods read an archive entry's name and create a file in the same method, with no "
                        "getCanonicalPath/normalize call there. An entry named ../../x can write outside the target "
                        "directory (checks in another method are not seen).",
            recommendation="Resolve each entry against the target directory and refuse it unless its canonical "
                           "path stays inside.",
            masvs=["MASVS-CODE-4"], maswe=[],
            evidence=[sweep._evidence(ctx, "dexfile-cli", key, "ZipEntry.getName + file creation, no canonical check")
                      for key in sorted(unsafe)[:25]]))
    return {"state": "checked", "findings": findings,
            "details": {"guarded_methods": guarded, "label": "intra-method", "scope": output["scope"]}}
