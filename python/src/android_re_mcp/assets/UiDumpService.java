package com.androidremcp.uidump;

import android.app.UiAutomation;
import android.graphics.Point;
import android.graphics.Rect;
import android.hardware.display.DisplayManagerGlobal;
import android.os.Build;
import android.view.Display;
import android.view.accessibility.AccessibilityNodeInfo;
import android.view.accessibility.AccessibilityWindowInfo;

import com.android.uiautomator.core.UiAutomationShellWrapper;

import java.io.BufferedReader;
import java.io.File;
import java.io.IOException;
import java.io.InputStreamReader;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.List;
import java.util.concurrent.TimeoutException;

/**
 * Resident on-device uiautomator dump service for android-re-mcp (v2).
 *
 * v2 replaces the framework's AccessibilityNodeInfoDumper with an own
 * traversal + XML emitter so that:
 *   - every window is captured (permission dialogs, the IME, overlays) via
 *     UiAutomation.getWindows(), not only the active window's root;
 *   - virtual nodes (Chromium/Compose) are refreshed before their attributes
 *     are read. Content-changed events are throttled, so the framework cache
 *     can keep serving a stale tree; refresh() is the only way to re-fetch.
 *
 * UiAutomation exposes no equivalent of AccessibilityService.clearCache()
 * (that is an AccessibilityService API), so the per-node refresh pass below
 * is the freshness mitigation; a node whose refresh fails twice is dumped
 * from its cached state and carries stale="true" (informational for the
 * host parser, never an error).
 */
public final class UiDumpService {
    private static final int DEFAULT_PORT = 19876;
    // Owner-only directory: the device shell's umask is 000, and /data/local/tmp
    // is traversable by other uids, so a plain file there is readable by apps.
    private static final File DUMP_DIR = new File("/data/local/tmp/android_re_mcp_ui");
    private static final String TOKEN_HEADER = "x-android-re-mcp-token";
    private static final String SERVICE_NAME = "android-re-ui-resident";
    private static byte[] token;
    // Window count of the last dump, reported by /health.
    private static volatile int lastWindows = 0;

    private UiDumpService() {}

    public static void main(String[] args) throws Exception {
        int port = DEFAULT_PORT;
        String tokenArg = null;
        for (int i = 0; i + 1 < args.length; i++) {
            if ("--port".equals(args[i])) {
                port = Integer.parseInt(args[i + 1]);
            } else if ("--token".equals(args[i])) {
                tokenArg = args[i + 1];
            }
        }
        // Device loopback is shared by every app, so each request must carry the
        // per-launch token the host generated; refuse to run without one.
        if (tokenArg == null || tokenArg.length() < 32) {
            System.err.println("--token (at least 32 characters) is required");
            System.exit(2);
        }
        token = tokenArg.getBytes(StandardCharsets.US_ASCII);
        preparePrivateDir();
        ServerSocket server = bindWithRetry(port);

        final UiAutomationShellWrapper wrapper = new UiAutomationShellWrapper();
        wrapper.connect();
        wrapper.setCompressedLayoutHierarchy(false);
        Runtime.getRuntime().addShutdownHook(new Thread() {
            @Override
            public void run() {
                try {
                    wrapper.disconnect();
                } catch (Exception ignored) {
                    // Process exit releases the connection anyway.
                }
            }
        });
        UiAutomation automation = wrapper.getUiAutomation();
        // Window enumeration (getWindows) only answers when the service
        // info carries FLAG_RETRIEVE_INTERACTIVE_WINDOWS; the shell wrapper
        // connects without it, so re-set the service info with the flag
        // added (the real class lives in android.accessibilityservice and
        // has no copy constructor at API 36, so the fields are copied).
        try {
            android.accessibilityservice.AccessibilityServiceInfo info =
                    automation.getServiceInfo();
            if (info == null) {
                info = new android.accessibilityservice.AccessibilityServiceInfo();
                info.eventTypes = android.view.accessibility.AccessibilityEvent
                        .TYPE_WINDOW_STATE_CHANGED
                        | android.view.accessibility.AccessibilityEvent
                                .TYPE_WINDOW_CONTENT_CHANGED;
                info.feedbackType = android.accessibilityservice
                        .AccessibilityServiceInfo.FEEDBACK_GENERIC;
                info.notificationTimeout = 100;
            }
            info.flags |= android.accessibilityservice.AccessibilityServiceInfo
                    .FLAG_RETRIEVE_INTERACTIVE_WINDOWS;
            // FLAG_INCLUDE_NOT_IMPORTANT_VIEWS is deliberately NOT added:
            // the wrapper's own service info keeps the v1 view population
            // (adding it tripled Settings' node count and the warm latency).
            automation.setServiceInfo(info);
        } catch (Throwable exc) {
            // Window enumeration degrades to the single active window.
        }

        while (true) {
            Socket socket = server.accept();
            try {
                socket.setSoTimeout(10000);
                handle(socket, automation);
            } catch (Exception exc) {
                exc.printStackTrace(System.err);
                try {
                    writeResponse(socket, 500, "text/plain",
                            ("error: " + exc + "\n").getBytes(StandardCharsets.UTF_8));
                } catch (Exception ignored) {
                    // peer may already be gone
                }
            } finally {
                try {
                    socket.close();
                } catch (Exception ignored) {
                    // already closed
                }
            }
        }
    }

    private static void handle(Socket socket, UiAutomation automation) throws Exception {
        BufferedReader reader = new BufferedReader(
                new InputStreamReader(socket.getInputStream(), StandardCharsets.US_ASCII));
        String requestLine = reader.readLine();
        if (requestLine == null) {
            return;
        }
        String line;
        byte[] presented = null;
        while ((line = reader.readLine()) != null && !line.isEmpty()) {
            int colon = line.indexOf(':');
            if (colon > 0 && TOKEN_HEADER.equals(line.substring(0, colon).trim().toLowerCase())) {
                presented = line.substring(colon + 1).trim().getBytes(StandardCharsets.US_ASCII);
            }
        }
        if (presented == null || !MessageDigest.isEqual(token, presented)) {
            writeResponse(socket, 403, "text/plain",
                    "forbidden\n".getBytes(StandardCharsets.UTF_8));
            return;
        }
        String[] parts = requestLine.split(" ");
        String path = parts.length >= 2 ? parts[1] : "/";
        if ("/health".equals(path)) {
            String body = "{\"status\":\"ok\",\"service\":\"" + SERVICE_NAME
                    + "\",\"version\":2,\"windows\":" + lastWindows
                    + ",\"pid\":" + android.os.Process.myPid() + "}\n";
            writeResponse(socket, 200, "application/json",
                    body.getBytes(StandardCharsets.UTF_8));
            return;
        }
        if ("/shutdown".equals(path)) {
            writeResponse(socket, 200, "application/json",
                    "{\"status\":\"shutting_down\"}\n".getBytes(StandardCharsets.UTF_8));
            socket.close();
            System.exit(0);
            return;
        }
        if ("/dump".equals(path)) {
            long started = System.currentTimeMillis();
            byte[] xml = dumpAll(automation);
            long elapsed = System.currentTimeMillis() - started;
            writeResponse(socket, 200, "application/xml; charset=utf-8", xml,
                    "X-Dump-Ms", Long.toString(elapsed));
            return;
        }
        writeResponse(socket, 404, "text/plain",
                "not found\n".getBytes(StandardCharsets.UTF_8));
    }

    private static byte[] dumpAll(UiAutomation automation) throws Exception {
        try {
            automation.waitForIdle(100L, 1000L);
        } catch (TimeoutException ignored) {
            // Dump the current hierarchy even when the UI is not idle.
        }
        Display display = DisplayManagerGlobal.getInstance().getRealDisplay(0);
        int rotation = display.getRotation();

        List<AccessibilityWindowInfo> windows = null;
        try {
            windows = automation.getWindows();
        } catch (Exception exc) {
            // getWindows() can be refused in restricted setups; fall back to
            // the single active window below.
        }
        StringBuilder windowChunks = new StringBuilder(1 << 16);
        int emitted = 0;
        if (windows != null && !windows.isEmpty()) {
            // getWindows() lists windows top-most first; emit in that order so
            // the host's document order matches on-screen z-order.
            for (AccessibilityWindowInfo win : windows) {
                if (win == null) {
                    continue;
                }
                AccessibilityNodeInfo root = win.getRoot();
                if (root == null) {
                    continue;
                }
                emitted++;
                appendWindow(windowChunks, win, root);
                root.recycle();
            }
        }
        if (emitted == 0) {
            // Fallback: the single active window, marked degraded.
            AccessibilityNodeInfo root = automation.getRootInActiveWindow();
            if (root == null) {
                throw new IOException("null root in active window");
            }
            StringBuilder xml = new StringBuilder(1 << 16);
            xml.append("<?xml version='1.0' encoding='UTF-8' standalone='yes' ?>\n");
            xml.append("<hierarchy rotation=\"").append(rotation)
                    .append("\" windows=\"1\" degraded=\"true\">");
            appendWindow(xml, null, root);
            root.recycle();
            xml.append("</hierarchy>\n");
            lastWindows = 1;
            return xml.toString().getBytes(StandardCharsets.UTF_8);
        }
        StringBuilder xml = new StringBuilder(windowChunks.length() + 128);
        xml.append("<?xml version='1.0' encoding='UTF-8' standalone='yes' ?>\n");
        xml.append("<hierarchy rotation=\"").append(rotation)
                .append("\" windows=\"").append(emitted).append("\">");
        xml.append(windowChunks);
        xml.append("</hierarchy>\n");
        lastWindows = emitted;
        return xml.toString().getBytes(StandardCharsets.UTF_8);
    }

    private static void appendWindow(StringBuilder xml, AccessibilityWindowInfo win,
                                     AccessibilityNodeInfo root) {
        xml.append("<window id=\"").append(win != null ? win.getId() : 0)
                .append("\" type=\"").append(win != null ? windowTypeName(win.getType()) : "APPLICATION")
                // AccessibilityWindowInfo has no getPackageName(): the window's
                // package is the root node's.
                .append("\" pkg=\"").append(attr(windowRootPackage(root)))
                .append("\" title=\"").append(attr(win != null ? windowTitle(win) : null))
                .append("\" layer=\"").append(win != null ? win.getLayer() : 0)
                .append("\" active=\"").append(win != null && win.isActive())
                .append("\" focused=\"").append(win != null && win.isFocused())
                .append("\">\n");
        appendNode(xml, root, 0);
        xml.append("</window>\n");
    }

    private static String windowRootPackage(AccessibilityNodeInfo root) {
        if (root == null) {
            return null;
        }
        CharSequence pkg = root.getPackageName();
        return pkg != null ? pkg.toString() : null;
    }

    private static String windowTitle(AccessibilityWindowInfo win) {
        if (Build.VERSION.SDK_INT >= 24) {
            CharSequence title = win.getTitle();
            return title != null ? title.toString() : null;
        }
        return null;
    }

    private static String windowTypeName(int type) {
        switch (type) {
            case 1: return "APPLICATION";
            case 2: return "INPUT_METHOD";
            case 3: return "SYSTEM";
            case 4: return "ACCESSIBILITY_OVERLAY";
            case 5: return "SPLIT_SCREEN_DIVIDER";
            case 6: return "MAGNIFICATION_OVERLAY";
            default: return Integer.toString(type);
        }
    }

    private static void appendNode(StringBuilder xml, AccessibilityNodeInfo node, int index) {
        // Freshness: nodes without a view id are virtual nodes (Chromium,
        // Compose). Content-changed events are throttled, so the framework
        // cache may still serve stale text; refresh() is the only re-fetch.
        // (UiAutomation exposes no clearCache equivalent — this pass is the
        // mitigation.) The refresh targets nodes with no view id AND no
        // children: content lives on virtual leaves, while container
        // structure changes arrive as window-content events the next dump
        // reflects anyway — and a binder round trip per container node put
        // the warm dump past the latency budget. On a failed refresh, retry
        // once, then dump the cached state and mark the node stale="true"
        // (informational only).
        boolean stale = false;
        String viewIdEarly = node.getViewIdResourceName();
        if ((viewIdEarly == null || viewIdEarly.isEmpty())
                && node.getChildCount() == 0) {
            boolean ok;
            try {
                ok = node.refresh();
            } catch (Exception exc) {
                ok = false;
            }
            if (!ok) {
                try {
                    ok = node.refresh();
                } catch (Exception exc) {
                    ok = false;
                }
                if (!ok) {
                    stale = true;
                }
            }
        }

        Rect bounds = new Rect();
        node.getBoundsInScreen(bounds);
        CharSequence text = node.getText();
        CharSequence desc = node.getContentDescription();
        CharSequence cls = node.getClassName();
        CharSequence pkg = node.getPackageName();

        xml.append("<node index=\"").append(index)
                .append("\" text=\"").append(attr(text != null ? text.toString() : null))
                .append("\" class=\"").append(attr(cls != null ? cls.toString() : "android.view.View"))
                .append("\" package=\"").append(attr(pkg != null ? pkg.toString() : null))
                .append("\" content-desc=\"").append(attr(desc != null ? desc.toString() : null))
                .append("\"");
        if (node.isClickable()) xml.append(" clickable=\"true\"");
        if (node.isLongClickable()) xml.append(" long-clickable=\"true\"");
        if (node.isCheckable()) xml.append(" checkable=\"true\"");
        if (node.isChecked()) xml.append(" checked=\"true\"");
        if (node.isScrollable()) xml.append(" scrollable=\"true\"");
        if (node.isFocusable()) xml.append(" focusable=\"true\"");
        if (node.isFocused()) xml.append(" focused=\"true\"");
        if (node.isSelected()) xml.append(" selected=\"true\"");
        if (node.isPassword()) xml.append(" password=\"true\"");
        if (node.isEditable()) xml.append(" editable=\"true\"");
        if (!node.isEnabled()) xml.append(" enabled=\"false\"");
        if (stale) xml.append(" stale=\"true\"");
        CharSequence hint = null;
        if (Build.VERSION.SDK_INT >= 26) {
            try {
                hint = node.getHintText();
            } catch (Throwable ignored) {
                hint = null;
            }
        }
        if (hint != null && hint.length() > 0) {
            xml.append(" hint=\"").append(attr(hint.toString())).append("\"");
        }
        String viewId = node.getViewIdResourceName();
        if (viewId != null && !viewId.isEmpty()) {
            xml.append(" resource-id=\"").append(attr(viewId)).append("\"");
        }
        xml.append(" bounds=\"[").append(bounds.left).append(",").append(bounds.top)
                .append("][").append(bounds.right).append(",").append(bounds.bottom)
                .append("]\"");
        int children = node.getChildCount();
        if (children == 0) {
            xml.append("/>\n");
            return;
        }
        xml.append(">\n");
        for (int i = 0; i < children; i++) {
            AccessibilityNodeInfo child = null;
            try {
                child = node.getChild(i);
            } catch (Exception exc) {
                child = null;
            }
            if (child == null) {
                continue;
            }
            appendNode(xml, child, i);
        }
        xml.append("</node>\n");
    }

    /** XML attribute escaping for &, <, >, " and '. */
    private static String attr(String value) {
        if (value == null) {
            return "";
        }
        StringBuilder out = new StringBuilder(value.length() + 8);
        for (int i = 0; i < value.length(); i++) {
            char c = value.charAt(i);
            switch (c) {
                case '&': out.append("&amp;"); break;
                case '<': out.append("&lt;"); break;
                case '>': out.append("&gt;"); break;
                case '"': out.append("&quot;"); break;
                case '\'': out.append("&apos;"); break;
                default:
                    if (c < 0x20 && c != '\t') {
                        out.append(' ');
                    } else {
                        out.append(c);
                    }
            }
        }
        return out.toString();
    }

    private static void preparePrivateDir() throws IOException {
        if (!DUMP_DIR.isDirectory() && !DUMP_DIR.mkdir() && !DUMP_DIR.isDirectory()) {
            throw new IOException("cannot create " + DUMP_DIR);
        }
        ownerOnly(DUMP_DIR, true);
    }

    private static void ownerOnly(File file, boolean directory) throws IOException {
        boolean ok = file.setReadable(false, false) && file.setWritable(false, false)
                && file.setExecutable(false, false)
                && file.setReadable(true, true) && file.setWritable(true, true)
                && (!directory || file.setExecutable(true, true));
        if (!ok) {
            throw new IOException("cannot restrict permissions of " + file);
        }
    }

    private static ServerSocket bindWithRetry(int port) throws Exception {
        // A service from an earlier session may still be exiting after pkill.
        IOException last = null;
        for (int attempt = 0; attempt < 20; attempt++) {
            ServerSocket server = new ServerSocket();
            server.setReuseAddress(true);
            try {
                server.bind(new InetSocketAddress(InetAddress.getByName("127.0.0.1"), port), 8);
                return server;
            } catch (IOException exc) {
                last = exc;
                server.close();
                Thread.sleep(100);
            }
        }
        throw last;
    }

    private static void writeResponse(Socket socket, int status, String contentType,
                                      byte[] body, String... extraHeaders) throws IOException {
        StringBuilder head = new StringBuilder();
        head.append("HTTP/1.1 ").append(status).append(' ')
                .append(status == 200 ? "OK" : status == 403 ? "Forbidden" : status == 404 ? "Not Found" : "Error")
                .append("\r\n");
        head.append("Content-Type: ").append(contentType).append("\r\n");
        head.append("Content-Length: ").append(body.length).append("\r\n");
        for (int i = 0; i + 1 < extraHeaders.length; i += 2) {
            head.append(extraHeaders[i]).append(": ").append(extraHeaders[i + 1]).append("\r\n");
        }
        head.append("Connection: close\r\n\r\n");
        OutputStream out = socket.getOutputStream();
        out.write(head.toString().getBytes(StandardCharsets.US_ASCII));
        out.write(body);
        out.flush();
    }
}
