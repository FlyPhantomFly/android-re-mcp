package com.androidremcp.uidump;

import android.app.UiAutomation;
import android.graphics.Point;
import android.hardware.display.DisplayManagerGlobal;
import android.view.Display;
import android.view.accessibility.AccessibilityNodeInfo;

import com.android.uiautomator.core.AccessibilityNodeInfoDumper;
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
import java.nio.file.Files;
import java.security.MessageDigest;
import java.util.concurrent.TimeoutException;

/** Resident on-device uiautomator dump service for android-re-mcp. */
public final class UiDumpService {
    private static final int DEFAULT_PORT = 19876;
    // Owner-only directory: the device shell's umask is 000, and /data/local/tmp
    // is traversable by other uids, so a plain file there is readable by apps.
    private static final File DUMP_DIR = new File("/data/local/tmp/android_re_mcp_ui");
    private static final File DUMP_FILE = new File(DUMP_DIR, "dump.xml");
    private static final String TOKEN_HEADER = "x-android-re-mcp-token";
    private static byte[] token;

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

        while (true) {
            Socket socket = server.accept();
            try {
                socket.setSoTimeout(3000);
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
            String body = "{\"status\":\"ok\",\"service\":\"android-re-ui-resident\",\"version\":1,\"pid\":"
                    + android.os.Process.myPid() + "}\n";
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
            try {
                automation.waitForIdle(100L, 1000L);
            } catch (TimeoutException ignored) {
                // Dump the current hierarchy even when the UI is not idle.
            }
            AccessibilityNodeInfo root = automation.getRootInActiveWindow();
            if (root == null) {
                writeResponse(socket, 503, "text/plain",
                        "null root in active window\n".getBytes(StandardCharsets.UTF_8));
                return;
            }
            Display display = DisplayManagerGlobal.getInstance().getRealDisplay(0);
            int rotation = display.getRotation();
            Point size = new Point();
            display.getRealSize(size);
            byte[] xml;
            try {
                preparePrivateDir();
                if (DUMP_FILE.exists()) {
                    DUMP_FILE.delete();
                }
                // Pre-create the file owner-only: dumpWindowToFile opens it with
                // FileWriter, which truncates and keeps the existing mode.
                if (!DUMP_FILE.createNewFile()) {
                    throw new IOException("cannot create " + DUMP_FILE);
                }
                ownerOnly(DUMP_FILE, false);
                AccessibilityNodeInfoDumper.dumpWindowToFile(
                        root, DUMP_FILE, rotation, size.x, size.y);
                xml = Files.readAllBytes(DUMP_FILE.toPath());
            } finally {
                root.recycle();
                DUMP_FILE.delete();
            }
            long elapsed = System.currentTimeMillis() - started;
            writeResponse(socket, 200, "application/xml; charset=utf-8", xml,
                    "X-Dump-Ms", Long.toString(elapsed));
            return;
        }
        writeResponse(socket, 404, "text/plain",
                "not found\n".getBytes(StandardCharsets.UTF_8));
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
