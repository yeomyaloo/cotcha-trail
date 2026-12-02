package com.codeagent.core.network;

import com.codeagent.core.SourceFiles;
import com.codeagent.core.network.NetworkScanner.NetworkSink;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * 배포 설정 파일에서 외부에 열면 위험한 포트를 찾는다 (EXPOSED_PORT).
 * <ul>
 *   <li>Dockerfile: 디버거 포트 EXPOSE (CWE-489)</li>
 *   <li>docker-compose: 위험한 포트를 127.0.0.1 이 아닌 모든 인터페이스로 내놓는 ports (CWE-1327)</li>
 *   <li>Terraform: 위험한 포트나 모든 포트를 0.0.0.0/0 에 여는 방화벽·보안 그룹 규칙 (AWS, GCP, Azure, CWE-284)</li>
 * </ul>
 * 웹 서비스가 원래 여는 포트(80, 443, 3000, 8080 …)는 보지 않는다.
 */
final class ConfigExposureScanner {

    private static final Set<String> SKIP_DIRS = Set.of(".git", "node_modules", "vendor", "dist", "build", "out", "target",
            ".terraform", "test", "tests", "testdata", "examples");
    private static final long MAX_BYTES = 1_000_000;

    /** 밖에 열면 위험한 포트 → 이름 */
    static final Map<Integer, String> SENSITIVE = Map.ofEntries(
            Map.entry(22, "SSH"), Map.entry(23, "Telnet"), Map.entry(2375, "Docker API"), Map.entry(2376, "Docker API"),
            Map.entry(3306, "MySQL"), Map.entry(5432, "PostgreSQL"), Map.entry(1433, "SQL Server"), Map.entry(1521, "Oracle"),
            Map.entry(6379, "Redis"), Map.entry(27017, "MongoDB"), Map.entry(9200, "Elasticsearch"), Map.entry(9300, "Elasticsearch"),
            Map.entry(11211, "Memcached"), Map.entry(5984, "CouchDB"), Map.entry(9042, "Cassandra"), Map.entry(5672, "RabbitMQ"),
            Map.entry(15672, "RabbitMQ admin"), Map.entry(9092, "Kafka"), Map.entry(2181, "ZooKeeper"), Map.entry(2379, "etcd"),
            Map.entry(8500, "Consul"), Map.entry(10250, "kubelet"), Map.entry(3389, "RDP"), Map.entry(5900, "VNC"),
            Map.entry(9229, "Node inspector"), Map.entry(5005, "JDWP"), Map.entry(5678, "debugpy"), Map.entry(6060, "pprof"));
    /** 원격 디버거 포트 */
    private static final Set<Integer> DEBUG_PORTS = Set.of(9229, 5005, 5678, 6060);

    private static final Pattern EXPOSE = Pattern.compile("(?i)^\\s*EXPOSE\\s+(.+)$");
    /** compose ports 항목: - "6379:6379", - 0.0.0.0:9229:9229, - "5432" */
    private static final Pattern COMPOSE_PORT = Pattern.compile("^\\s*-\\s*[\"']?((?:\\[[^\\]]+\\]|[\\w.\\-]*[A-Za-z.\\-][\\w.\\-]*):)?(\\d+)(?:-\\d+)?(?::(\\d+)(?:-\\d+)?)?(?:/(?:tcp|udp))?[\"']?\\s*(#.*)?$");
    private static final Pattern COMPOSE_TARGET = Pattern.compile("^\\s*(-\\s*)?target:\\s*(\\d+)");
    private static final Pattern COMPOSE_HOST_IP = Pattern.compile("^\\s*host_ip:\\s*[\"']?([\\w.:]+)");
    private static final Pattern OPEN_CIDR = Pattern.compile("\"0\\.0\\.0\\.0/0\"|\"::/0\"|source_address_prefix\\s*=\\s*\"(\\*|Internet|0\\.0\\.0\\.0/0)\"");
    private static final Pattern NUMBER = Pattern.compile("\\b(\\d{1,5})\\b");
    private static final Pattern RANGE = Pattern.compile("\"(\\d{1,5})-(\\d{1,5})\"");

    private ConfigExposureScanner() {
    }

    static boolean isCandidate(Path file) {
        String name = file.getFileName().toString().toLowerCase(Locale.ROOT);
        return isDockerfile(name) || isCompose(name) || name.endsWith(".tf");
    }

    static List<NetworkSink> scan(Path root) {
        List<NetworkSink> result = new ArrayList<>();
        for (Path file : SourceFiles.find(root, SKIP_DIRS, MAX_BYTES, ConfigExposureScanner::isCandidate)) {
            String rel = SourceFiles.relative(root, file);
            String name = file.getFileName().toString().toLowerCase(Locale.ROOT);
            List<String> lines;
            try {
                lines = Files.readAllLines(file, StandardCharsets.UTF_8);
            } catch (IOException | RuntimeException e) {
                continue;
            }
            if (isDockerfile(name)) {
                dockerfile(rel, lines, result);
            } else if (isCompose(name)) {
                compose(rel, lines, result);
            } else {
                terraform(rel, lines, result);
            }
        }
        return result;
    }

    private static boolean isDockerfile(String name) {
        return name.equals("dockerfile") || name.startsWith("dockerfile.") || name.endsWith(".dockerfile");
    }

    private static boolean isCompose(String name) {
        return (name.startsWith("docker-compose") || name.startsWith("compose")) && (name.endsWith(".yml") || name.endsWith(".yaml"))
                && !name.contains("test");
    }

    private static void dockerfile(String rel, List<String> lines, List<NetworkSink> out) {
        for (int i = 0; i < lines.size(); i++) {
            Matcher m = EXPOSE.matcher(lines.get(i));
            if (!m.find()) {
                continue;
            }
            for (String token : m.group(1).trim().split("\\s+")) {
                Integer port = port(token.replaceAll("/.*", ""));
                if (port != null && DEBUG_PORTS.contains(port)) {
                    out.add(sink(rel, i + 1, "CWE-489", "EXPOSE " + port + " (" + SENSITIVE.get(port) + ")", lines.get(i)));
                }
            }
        }
    }

    /** ports: 아래 짧은 형식과 긴 형식(target/host_ip) */
    private static void compose(String rel, List<String> lines, List<NetworkSink> out) {
        int portsIndent = -1;
        for (int i = 0; i < lines.size(); i++) {
            String line = lines.get(i);
            if (line.isBlank() || line.strip().startsWith("#")) {
                continue;
            }
            int indent = line.length() - line.stripLeading().length();
            if (line.strip().equals("ports:")) {
                portsIndent = indent;
                continue;
            }
            if (portsIndent >= 0 && indent <= portsIndent && !line.strip().startsWith("-")) {
                portsIndent = -1;
            }
            if (portsIndent < 0) {
                continue;
            }
            Matcher m = COMPOSE_PORT.matcher(line);
            if (m.find()) {
                String host = m.group(1);
                Integer container = port(m.group(3) != null ? m.group(3) : m.group(2));
                if (container != null && SENSITIVE.containsKey(container) && !localOnly(host)) {
                    out.add(sink(rel, i + 1, "CWE-1327", "compose ports " + container + " (" + SENSITIVE.get(container) + ")", line));
                }
                continue;
            }
            Matcher target = COMPOSE_TARGET.matcher(line);
            if (target.find()) {
                Integer container = port(target.group(2));
                if (container != null && SENSITIVE.containsKey(container) && !longFormLocal(lines, i, indent)) {
                    out.add(sink(rel, i + 1, "CWE-1327", "compose ports " + container + " (" + SENSITIVE.get(container) + ")", line));
                }
            }
        }
    }

    /** 긴 형식 항목 안에 host_ip: 127.0.0.1 이 있는지 */
    private static boolean longFormLocal(List<String> lines, int at, int indent) {
        for (int j = Math.max(0, at - 4); j < Math.min(lines.size(), at + 5); j++) {
            Matcher m = COMPOSE_HOST_IP.matcher(lines.get(j));
            if (m.find()) {
                return localOnly(m.group(1) + ":");
            }
        }
        return false;
    }

    private static boolean localOnly(String hostPrefix) {
        if (hostPrefix == null || hostPrefix.isEmpty()) {
            return false;
        }
        String host = hostPrefix.substring(0, hostPrefix.length() - 1);
        return host.equals("127.0.0.1") || host.equals("localhost") || host.equals("[::1]") || host.equals("::1");
    }

    /**
     * ingress 블록, aws_security_group_rule(type = "ingress"), google_compute_firewall, azurerm_network_security_rule 을
     * 중괄호로 나눠 보고, 0.0.0.0/0 에 위험한 포트나 모든 포트를 열면 기록한다.
     */
    private static void terraform(String rel, List<String> lines, List<NetworkSink> out) {
        for (int i = 0; i < lines.size(); i++) {
            String strip = lines.get(i).strip();
            boolean ingressBlock = strip.matches("ingress\\s*\\{.*");
            boolean ruleResource = strip.matches("resource\\s+\"(aws_security_group_rule|aws_vpc_security_group_ingress_rule|"
                    + "google_compute_firewall|azurerm_network_security_rule)\".*\\{.*");
            if (!ingressBlock && !ruleResource) {
                continue;
            }
            int end = blockEnd(lines, i);
            String block = String.join("\n", lines.subList(i, end + 1));
            if (!OPEN_CIDR.matcher(block).find()) {
                continue;
            }
            if (ruleResource && block.contains("aws_security_group_rule") && !block.matches("(?s).*type\\s*=\\s*\"ingress\".*")) {
                continue;
            }
            if (block.matches("(?s).*direction\\s*=\\s*\"(EGRESS|Outbound)\".*") || block.matches("(?s).*access\\s*=\\s*\"Deny\".*")) {
                continue;
            }
            String exposed = exposedPorts(block);
            if (exposed != null) {
                int at = cidrLine(lines, i, end);
                out.add(sink(rel, at + 1, "CWE-284", "0.0.0.0/0 → " + exposed, lines.get(at)));
            }
            if (ingressBlock) {
                i = end;
            }
        }
    }

    /** 블록에서 여는 포트 중 위험한 것 (모든 포트면 "all ports"), 없으면 null */
    private static String exposedPorts(String block) {
        Integer from = intAttr(block, "from_port");
        Integer to = intAttr(block, "to_port");
        if (from != null && to != null) {
            if ((from <= 0 && (to <= 0 || to >= 65535)) || block.matches("(?s).*protocol\\s*=\\s*\"(-1|all)\".*")) {
                return "all ports";
            }
            return sensitiveIn(from, to);
        }
        // GCP allow { ports = ["22", "8000-9000"] }, Azure destination_port_range = "*" | "22" | "1000-2000"
        Matcher azure = Pattern.compile("destination_port_ranges?\\s*=\\s*\\[?\\s*\"([^\"]+)\"").matcher(block);
        if (azure.find()) {
            String v = azure.group(1);
            if (v.equals("*")) {
                return "all ports";
            }
            return portSpec(v);
        }
        Matcher gcp = Pattern.compile("ports\\s*=\\s*\\[([^\\]]*)]").matcher(block);
        if (gcp.find()) {
            for (String item : gcp.group(1).split(",")) {
                String v = item.replace("\"", "").strip();
                String found = portSpec(v);
                if (found != null) {
                    return found;
                }
            }
            return null;
        }
        if (block.contains("google_compute_firewall") && block.matches("(?s).*protocol\\s*=\\s*\"(all|tcp)\".*")) {
            return "all ports";
        }
        return null;
    }

    private static String portSpec(String v) {
        Matcher range = Pattern.compile("^(\\d+)-(\\d+)$").matcher(v);
        if (range.find()) {
            int a = Integer.parseInt(range.group(1));
            int b = Integer.parseInt(range.group(2));
            return a <= 1 && b >= 65535 ? "all ports" : sensitiveIn(a, b);
        }
        Integer p = port(v);
        return p != null && SENSITIVE.containsKey(p) ? p + " (" + SENSITIVE.get(p) + ")" : null;
    }

    private static String sensitiveIn(int from, int to) {
        if (to - from > 1000) {
            return "ports " + from + "-" + to;
        }
        for (int p = from; p <= to; p++) {
            if (SENSITIVE.containsKey(p)) {
                return p + " (" + SENSITIVE.get(p) + ")";
            }
        }
        return null;
    }

    private static Integer intAttr(String block, String name) {
        Matcher m = Pattern.compile("\\b" + name + "\\s*=\\s*(-?\\d+)").matcher(block);
        return m.find() ? Integer.valueOf(m.group(1)) : null;
    }

    private static int blockEnd(List<String> lines, int start) {
        int depth = 0;
        for (int i = start; i < lines.size(); i++) {
            String line = lines.get(i);
            for (char c : line.toCharArray()) {
                if (c == '{') {
                    depth++;
                } else if (c == '}') {
                    depth--;
                    if (depth == 0) {
                        return i;
                    }
                }
            }
        }
        return lines.size() - 1;
    }

    private static int cidrLine(List<String> lines, int start, int end) {
        for (int i = start; i <= end; i++) {
            if (OPEN_CIDR.matcher(lines.get(i)).find()) {
                return i;
            }
        }
        return start;
    }

    private static Integer port(String text) {
        try {
            int p = Integer.parseInt(text.strip());
            return p > 0 && p <= 65535 ? p : null;
        } catch (NumberFormatException e) {
            return null;
        }
    }

    private static NetworkSink sink(String rel, int line, String cwe, String api, String text) {
        String t = text.strip();
        return new NetworkSink(rel, line, "EXPOSED_PORT", cwe, api, t.length() > 160 ? t.substring(0, 160) + "…" : t, "config");
    }
}
