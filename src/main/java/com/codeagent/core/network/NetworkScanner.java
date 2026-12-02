package com.codeagent.core.network;

import com.codeagent.core.SourceFiles;
import com.codeagent.core.model.CodeEdgeKind;
import com.codeagent.core.model.CodeGraphDraft;
import com.codeagent.core.model.CodeGraphDraft.NodeDraft;
import com.codeagent.core.model.CodeNodeKind;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.regex.Pattern;

/**
 * 웹 프레임워크 밖에서 여는 네트워크 포트와 뒷문 흔적을 줄 단위로 찾는다 (모든 백엔드 언어 공통).
 * <ul>
 *   <li>LISTENER (CWE-912): net.createServer, net.Listen, ServerSocket, TcpListener 처럼 HTTP 라우트 목록에 나오지 않는 소켓 서버</li>
 *   <li>LISTENER (CWE-489): 원격 디버거·프로파일러 (inspector.open, --inspect=0.0.0.0, net/http/pprof, debugpy.listen, Flask debug=True)</li>
 *   <li>EXPOSED_PORT: 배포 설정에서 밖에 연 위험한 포트 ({@link ConfigExposureScanner})</li>
 *   <li>BACKDOOR (CWE-506): 리버스 셸 흔적 (/dev/tcp, nc -e, bash -i, pty.spawn), 또는 같은 파일에서 밖으로 소켓을 잇고 셸을 띄우는 코드</li>
 * </ul>
 * 진입점 경로가 없으므로 파일 → 위험 지점으로만 잇는다. 정상적인 서버일 수도 있으니 누가 닿을 수 있는지, 인증이 있는지는 에이전트가 본다.
 */
public final class NetworkScanner {

    private static final Set<String> SKIP_DIRS = Set.of(".git", "node_modules", "bower_components", "vendor", "dist", "build", "out",
            "target", "bin", "obj", ".venv", "venv", "__pycache__", "test", "tests", "__tests__", "spec", "testdata", ".gradle", ".idea");
    private static final Map<String, String> LANGUAGES = Map.ofEntries(
            Map.entry("js", "node"), Map.entry("mjs", "node"), Map.entry("cjs", "node"), Map.entry("ts", "node"),
            Map.entry("go", "go"), Map.entry("py", "python"), Map.entry("java", "java"), Map.entry("kt", "kotlin"),
            Map.entry("php", "php"), Map.entry("rb", "ruby"), Map.entry("cs", "csharp"));
    private static final long MAX_BYTES = 1_000_000;

    private record Rule(String category, String cwe, String api, Pattern pattern) {
    }

    private static Rule rule(String category, String cwe, String api, String regex) {
        return new Rule(category, cwe, api, Pattern.compile(regex));
    }

    /** 한 줄만 보고 판단하는 규칙 */
    private static final List<Rule> LINE_RULES = List.of(
            // 소켓 서버
            rule("LISTENER", "CWE-912", "net.createServer", "\\b(net|tls)\\.createServer\\s*\\("),
            rule("LISTENER", "CWE-912", "dgram.createSocket", "\\bdgram\\.createSocket\\s*\\("),
            rule("LISTENER", "CWE-912", "WebSocketServer({ port })", "new\\s+(WebSocket\\.Server|WebSocketServer)\\s*\\(\\s*\\{[^}]*\\bport\\b"),
            rule("LISTENER", "CWE-912", "net.Listen", "\\bnet\\.Listen(TCP|UDP|Unix|Packet)?\\s*\\("),
            rule("LISTENER", "CWE-912", "socket.bind", "\\.bind\\s*\\(\\s*\\(\\s*['\"]"),
            rule("LISTENER", "CWE-912", "socketserver", "\\bsocketserver\\.(Threading|Forking)?(TCP|UDP)Server\\s*\\("),
            rule("LISTENER", "CWE-912", "asyncio.start_server", "\\basyncio\\.start_(unix_)?server\\s*\\("),
            rule("LISTENER", "CWE-912", "ServerSocket", "new\\s+([\\w.]+\\.)?(SSL)?ServerSocket\\s*\\(|\\b(Asynchronous)?ServerSocketChannel\\.open\\s*\\("),
            rule("LISTENER", "CWE-912", "DatagramSocket", "new\\s+([\\w.]+\\.)?DatagramSocket\\s*\\(\\s*\\d"),
            rule("LISTENER", "CWE-912", "TcpListener", "new\\s+([\\w.]+\\.)?TcpListener\\s*\\(|\\bTcpListener\\.Create\\s*\\("),
            rule("LISTENER", "CWE-912", "Socket.Bind", "\\.Bind\\s*\\(\\s*new\\s+IPEndPoint\\s*\\("),
            rule("LISTENER", "CWE-912", "stream_socket_server", "\\b(stream_socket_server|socket_create_listen|socket_bind)\\s*\\("),
            rule("LISTENER", "CWE-912", "TCPServer", "\\b(TCPServer|UNIXServer)\\.(new|open)\\b|\\bSocket\\.tcp_server_loop\\b"),
            // 원격 디버거·프로파일러
            rule("LISTENER", "CWE-489", "inspector.open", "\\binspector\\.open\\s*\\("),
            rule("LISTENER", "CWE-489", "--inspect", "--inspect(-brk)?=(0\\.0\\.0\\.0|\\*|::|\\[::\\])"),
            rule("LISTENER", "CWE-489", "net/http/pprof", "\"net/http/pprof\""),
            rule("LISTENER", "CWE-489", "debugpy.listen", "\\b(debugpy\\.listen|ptvsd\\.enable_attach|web_pdb\\.set_trace|rpdb\\.set_trace)\\s*\\("),
            rule("LISTENER", "CWE-489", "Flask debug=True", "\\.run\\s*\\([^)]*\\bdebug\\s*=\\s*True"),
            rule("LISTENER", "CWE-489", "remote_pry", "\\bbinding\\.remote_pry\\b|require\\s*\\(?\\s*['\"]pry-remote['\"]"),
            rule("LISTENER", "CWE-489", "jdwp", "-agentlib:jdwp=|-Xrunjdwp:"),
            // 리버스 셸
            rule("BACKDOOR", "CWE-506", "/dev/tcp", "/dev/(tcp|udp)/"),
            rule("BACKDOOR", "CWE-506", "nc -e", "\\bn(c|cat|etcat)\\b[^\\n]*\\s-[ce]\\s"),
            rule("BACKDOOR", "CWE-506", "interactive shell", "\\b(ba|z)?sh\\s+-i\\b"),
            rule("BACKDOOR", "CWE-506", "pty.spawn", "\\bpty\\.spawn\\s*\\("),
            rule("BACKDOOR", "CWE-506", "os.dup2", "\\bos\\.dup2\\s*\\(\\s*\\w+\\.fileno\\s*\\(")
    );

    /** 밖으로 소켓을 잇는 코드 */
    private static final Pattern OUTBOUND = Pattern.compile("\\bnet\\.(connect|createConnection)\\s*\\(|new\\s+net\\.Socket\\s*\\(|"
            + "\\bnet\\.Dial(TCP|Timeout)?\\s*\\(|new\\s+Socket\\s*\\(\\s*\"|new\\s+TcpClient\\s*\\(\\s*\"|\\bTCPSocket\\.(new|open)\\b|"
            + "\\bfsockopen\\s*\\(|\\bsocket\\.create_connection\\s*\\(|\\.connect\\s*\\(\\s*\\(\\s*['\"]");
    /** 셸을 띄우는 코드 (첫 인자가 셸 자체) */
    private static final Pattern SHELL = Pattern.compile("(spawn|exec|execFile|Popen|call|run|Command|ProcessBuilder|proc_open|popen|"
            + "IO\\.popen|Process\\.Start|getRuntime\\(\\)\\.exec)\\s*\\(\\s*\\[?\\s*(new\\s+String\\[\\]\\s*\\{\\s*)?['\"](/bin/|/usr/bin/)?"
            + "(ba|z)?sh(\\.exe)?['\"]|['\"](cmd|cmd\\.exe|powershell|powershell\\.exe)['\"]");

    /** @param line 1부터 */
    public record NetworkSink(String filePath, int line, String category, String cwe, String api, String snippet, String language) {
    }

    private NetworkScanner() {
    }

    public static List<NetworkSink> scan(Path root) {
        List<NetworkSink> result = new ArrayList<>();
        for (Path file : SourceFiles.find(root, SKIP_DIRS, MAX_BYTES, NetworkScanner::isCandidate)) {
            String rel = SourceFiles.relative(root, file);
            String name = file.getFileName().toString();
            String language = name.equals("package.json") ? "node"
                    : ConfigExposureScanner.isCandidate(file) ? "config" : LANGUAGES.get(extension(name));
            List<String> lines;
            try {
                lines = Files.readAllLines(file, StandardCharsets.UTF_8);
            } catch (IOException | RuntimeException e) {
                continue;
            }
            boolean outbound = lines.stream().anyMatch(l -> !isComment(l) && OUTBOUND.matcher(l).find());
            for (int i = 0; i < lines.size(); i++) {
                String text = lines.get(i);
                if (isComment(text) || text.length() > 2000) {
                    continue;
                }
                for (Rule rule : LINE_RULES) {
                    if (rule.pattern().matcher(text).find()) {
                        result.add(new NetworkSink(rel, i + 1, rule.category(), rule.cwe(), rule.api(), snippet(text), language));
                    }
                }
                if (outbound && SHELL.matcher(text).find()) {
                    result.add(new NetworkSink(rel, i + 1, "BACKDOOR", "CWE-506", "socket + shell", snippet(text), language));
                }
            }
        }
        // 배포 설정 파일의 포트 노출 (Dockerfile, docker-compose, Terraform)
        result.addAll(ConfigExposureScanner.scan(root));
        return result;
    }

    /** 그래프에 파일 → 위험 지점으로 더한다 */
    public static void contribute(Path root, CodeGraphDraft draft) {
        for (NetworkSink sink : scan(root)) {
            String fileKey = draft.addNode(new NodeDraft(CodeNodeKind.FILE, sink.filePath(), sink.filePath(), null, null,
                    Map.of("language", sink.language())));
            String fileName = sink.filePath().substring(sink.filePath().lastIndexOf('/') + 1);
            Map<String, Object> props = new LinkedHashMap<>();
            props.put("category", sink.category());
            props.put("cwe", sink.cwe());
            props.put("api", sink.api());
            props.put("method", fileName.contains(".") ? fileName.substring(0, fileName.lastIndexOf('.')) : fileName);
            props.put("snippet", sink.snippet());
            props.put("language", sink.language());
            props.put("network", true);
            String sinkKey = draft.addNode(new NodeDraft(CodeNodeKind.SINK,
                    sink.filePath() + "@L" + sink.line() + " " + sink.api(), sink.filePath(), sink.line(), sink.line(), props));
            draft.addEdge(fileKey, sinkKey, CodeEdgeKind.CONTAINS);
        }
    }

    private static boolean isCandidate(Path file) {
        String name = file.getFileName().toString();
        String lower = name.toLowerCase(Locale.ROOT);
        if (name.equals("package.json")) {
            return true;
        }
        // Dockerfile·compose 의 CMD·command 에 있는 --inspect=0.0.0.0, JDWP (Terraform 은 줄 규칙을 보지 않는다)
        if (ConfigExposureScanner.isCandidate(file)) {
            return !lower.endsWith(".tf");
        }
        if (!LANGUAGES.containsKey(extension(name)) || lower.endsWith(".d.ts") || lower.contains(".min.")) {
            return false;
        }
        // 테스트 파일
        return !(lower.matches(".*\\.(test|spec)\\.[a-z]+") || lower.endsWith("_test.go") || lower.endsWith("_test.py")
                || lower.startsWith("test_") || name.matches(".*(Test|Tests|Spec)\\.(java|kt|cs)") || lower.endsWith("_spec.rb"));
    }

    private static String extension(String name) {
        int dot = name.lastIndexOf('.');
        return dot < 0 ? "" : name.substring(dot + 1).toLowerCase(Locale.ROOT);
    }

    private static boolean isComment(String line) {
        String t = line.strip();
        return t.startsWith("//") || t.startsWith("#") || t.startsWith("*") || t.startsWith("/*");
    }

    private static String snippet(String line) {
        String t = line.strip();
        return t.length() > 160 ? t.substring(0, 160) + "…" : t;
    }
}
