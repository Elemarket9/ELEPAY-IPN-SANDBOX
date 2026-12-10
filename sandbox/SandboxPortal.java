import com.elepay.ipn.iso.IsoProfile;
import com.elepay.ipn.iso.iso8583.Iso8583Message;
import com.elepay.ipn.iso.iso8583.Iso8583Translator;
import com.elepay.ipn.kernel.SigningDomain;
import com.elepay.ipn.portal.PortalReads;
import com.elepay.ipn.proof.ParticipantClient;
import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import java.io.IOException;
import java.math.BigDecimal;
import java.net.InetSocketAddress;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyFactory;
import java.security.KeyStore;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.Signature;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.X509EncodedKeySpec;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.time.format.DateTimeFormatter;
import java.util.ArrayList;
import java.util.Base64;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.Executors;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import javax.net.ssl.KeyManagerFactory;
import javax.net.ssl.SSLContext;
import javax.net.ssl.TrustManagerFactory;

/**
 * Open-sandbox Developer Hub (/), Interactive Try-It API Console (/api/sandbox/try),
 * Postman Collection download (/api/sandbox/postman-collection.json), and live ELEPAY-IPN
 * Institutional Portal (/portal).
 * Connects to a live sandbox participant gateway over TLS 1.3 mTLS + ML-DSA-65/ECDSA-P256
 * signatures using PortalReads.forClient(...) — zero database access, zero hard-coded settings,
 * and zero private key material exposed.
 */
public final class SandboxPortal {
    private static final Map<String, Path> PUBLIC_ASSETS = Map.of(
        "/", Path.of("sandbox", "web", "index.html"),
        "/index.html", Path.of("sandbox", "web", "index.html"),
        "/sandbox.css", Path.of("sandbox", "web", "sandbox.css"),
        "/sandbox.js", Path.of("sandbox", "web", "sandbox.js"),
        "/portal", Path.of("portals", "index.html"),
        "/portal.css", Path.of("portals", "portal.css"),
        "/portal.js", Path.of("portals", "portal.js"),
        "/portal-model.mjs", Path.of("portals", "portal-model.mjs")
    );
    private static final Map<String, PortalReads.Read> READS = Map.of(
        "/read/liquidity", PortalReads.Read.LIQUIDITY,
        "/read/events", PortalReads.Read.EVENTS,
        "/read/risk", PortalReads.Read.RISK,
        "/read/alerts", PortalReads.Read.LIQUIDITY_ALERTS,
        "/read/directory", PortalReads.Read.DIRECTORY
    );
    private static final Map<String, PortalReads.Read> TRY_READS = Map.of(
        "liquidity", PortalReads.Read.LIQUIDITY,
        "directory", PortalReads.Read.DIRECTORY,
        "events", PortalReads.Read.EVENTS,
        "risk", PortalReads.Read.RISK,
        "alerts", PortalReads.Read.LIQUIDITY_ALERTS
    );
    private static final Map<String, PortalReads.Inquiry> INQUIRIES = Map.of(
        "/inquiry/request", PortalReads.Inquiry.REQUEST,
        "/inquiry/review", PortalReads.Inquiry.REVIEW,
        "/inquiry/finality", PortalReads.Inquiry.FINALITY,
        "/inquiry/claimStatus", PortalReads.Inquiry.CLAIM_STATUS,
        "/inquiry/claimResult", PortalReads.Inquiry.CLAIM_RESULT,
        "/inquiry/claimLocalDispatch", PortalReads.Inquiry.CLAIM_LOCAL_DISPATCH
    );
    private static final Pattern INQUIRY_BODY = Pattern.compile("\\{\"kind\":\"([a-zA-Z]+)\",\"reference\":\"([0-9a-f-]{36})\"\\}");
    private static final Pattern PARTICIPANT_ENTRY = Pattern.compile(
        "\\{\"id\":\"([^\"]+)\",\"type\":\"([^\"]+)\",\"name\":\"([^\"]+)\",\"gatewayUrl\":\"([^\"]+)\",\"initialLiquidityGhs\":\"([^\"]+)\"");
    private static final Pattern NATIVE_B64 = Pattern.compile("\"nativeBodyBase64\":\"([^\"]+)\"");
    private static final DateTimeFormatter ISO8583_TS = DateTimeFormatter.ofPattern("MMddHHmmss").withZone(ZoneOffset.UTC);
    private static final java.security.SecureRandom RANDOM = new java.security.SecureRandom();
    private static final Map<String, String> API_KEY_DIGESTS = new java.util.concurrent.ConcurrentHashMap<>();
    private static final int MAX_API_KEYS = Integer.parseInt(System.getenv().getOrDefault("SANDBOX_MAX_API_KEYS", "500"));

    public static void main(String[] args) throws Exception {
        if (args.length < 6) {
            System.err.println("Usage: SandboxPortal <bindHost> <port> <participantId> <gatewayUrl> <keysDir> <timeoutSeconds>");
            System.exit(2);
        }
        String bindHost = args[0];
        int port = Integer.parseInt(args[1]);
        String participant = args[2];
        URI gatewayOrigin = URI.create(args[3]);
        Path keysDir = Path.of(args[4]);
        Duration timeout = Duration.ofSeconds(Long.parseLong(args[5]));
        Path manifestPath = keysDir.getParent().resolve("sandbox-manifest.json");
        String slug = participant.toLowerCase().replace('-', '_');
        char[] pass = Files.readString(keysDir.resolve("store.pass"), StandardCharsets.US_ASCII).trim().toCharArray();

        SSLContext ssl = mutualTls(keysDir.resolve("client-" + slug + ".p12"), keysDir.resolve("client-trust.p12"), pass);
        PrivateKey pqPriv = KeyFactory.getInstance("ML-DSA-65").generatePrivate(new PKCS8EncodedKeySpec(Files.readAllBytes(keysDir.resolve("participant-" + slug + "-pq.key"))));
        PrivateKey ecPriv = KeyFactory.getInstance("EC").generatePrivate(new PKCS8EncodedKeySpec(Files.readAllBytes(keysDir.resolve("participant-" + slug + "-ec.key"))));
        PublicKey respPq = KeyFactory.getInstance("ML-DSA-65").generatePublic(new X509EncodedKeySpec(Files.readAllBytes(keysDir.resolve("resp-" + slug + "-pq.pub"))));
        PublicKey respEc = KeyFactory.getInstance("EC").generatePublic(new X509EncodedKeySpec(Files.readAllBytes(keysDir.resolve("resp-" + slug + "-ec.pub"))));

        ParticipantClient.Signer signer = new ParticipantClient.Signer() {
            @Override public byte[] pq(byte[] input) throws java.security.GeneralSecurityException {
                Signature s = Signature.getInstance("ML-DSA-65"); s.initSign(pqPriv); s.update(input); return s.sign();
            }
            @Override public byte[] ec(byte[] input) throws java.security.GeneralSecurityException {
                Signature s = Signature.getInstance("SHA256withECDSA"); s.initSign(ecPriv); s.update(input); return s.sign();
            }
        };
        Instant validFrom = Instant.now().minus(Duration.ofHours(2));
        Instant validUntil = Instant.now().plus(Duration.ofDays(365));
        ParticipantClient.Trust trust = keyId -> new ParticipantClient.ResponseKey(keyId, respPq, respEc, validFrom, validUntil, false);

        Clock clock = Clock.systemUTC();
        ParticipantClient client = new ParticipantClient(gatewayOrigin, participant, "sandbox-1", SigningDomain.development(), clock, ssl, signer, trust, timeout);
        PortalReads reads = PortalReads.forClient(client, clock);
        Iso8583Translator translator = new Iso8583Translator(new IsoProfile());
        String scope = UUID.randomUUID().toString();

        HttpServer server = HttpServer.create(new InetSocketAddress(bindHost, port), 16);
        server.setExecutor(Executors.newFixedThreadPool(4));
        server.createContext("/", ex -> {
            try {
                handle(ex, reads, translator, participant, scope, manifestPath);
            } catch (Exception err) {
                err.printStackTrace(System.err);
                send(ex, 503, "application/json", "{\"error\":\"unavailable\"}".getBytes(StandardCharsets.UTF_8));
            } finally {
                ex.close();
            }
        });
        server.start();
        System.out.println("ELEPAY-IPN Sandbox Hub & Portal listening on http://" + bindHost + ":" + port + " (connected to " + participant + " at " + gatewayOrigin + ")");
    }

    private static void handle(HttpExchange x, PortalReads reads, Iso8583Translator translator, String participant, String scope, Path manifestPath) throws Exception {
        String method = x.getRequestMethod();
        String path = x.getRequestURI().getPath();
        String query = x.getRequestURI().getRawQuery();

        if ("GET".equals(method) && "/portal/".equals(path)) {
            x.getResponseHeaders().set("Location", "/portal");
            x.sendResponseHeaders(302, -1);
            return;
        }
        if ("GET".equals(method) && PUBLIC_ASSETS.containsKey(path)) {
            Path asset = PUBLIC_ASSETS.get(path);
            String name = asset.getFileName().toString();
            String type = name.endsWith(".html") ? "text/html" : name.endsWith(".css") ? "text/css" : "text/javascript";
            send(x, 200, type, Files.readAllBytes(asset));
            return;
        }
        if ("GET".equals(method) && "/api/sandbox/info".equals(path)) {
            send(x, 200, "application/json", publicSandboxInfo(manifestPath, participant).getBytes(StandardCharsets.UTF_8));
            return;
        }
        if ("POST".equals(method) && "/api/sandbox/keys".equals(path)) {
            if (API_KEY_DIGESTS.size() >= MAX_API_KEYS) API_KEY_DIGESTS.clear();
            byte[] raw = new byte[24];
            RANDOM.nextBytes(raw);
            String apiKey = "elp_sbx_" + Base64.getUrlEncoder().withoutPadding().encodeToString(raw);
            String keyId = UUID.randomUUID().toString();
            API_KEY_DIGESTS.put(sha256Hex(apiKey), keyId);
            String out = "{\"apiKeyId\":" + quote(keyId) + ",\"apiKey\":" + quote(apiKey) +
                ",\"participant\":" + quote(participant) + ",\"header\":\"X-Sandbox-Api-Key\",\"mode\":\"sandbox-only\"}";
            send(x, 201, "application/json", out.getBytes(StandardCharsets.UTF_8));
            return;
        }
        if (path.startsWith("/sandbox-api/v1/")) {
            String supplied = x.getRequestHeaders().getFirst("X-Sandbox-Api-Key");
            if (supplied == null || supplied.isBlank() || !API_KEY_DIGESTS.containsKey(sha256Hex(supplied.trim()))) {
                send(x, 401, "application/json", "{\"error\":\"unauthorized\",\"hint\":\"Generate a sandbox key via POST /api/sandbox/keys and pass header X-Sandbox-Api-Key\"}".getBytes(StandardCharsets.UTF_8));
                return;
            }
            handleApiKeyRequest(x, method, path, reads, translator, participant, scope);
            return;
        }
        if ("GET".equals(method) && "/api/sandbox/postman-collection.json".equals(path)) {
            x.getResponseHeaders().set("Content-Disposition", "attachment; filename=\"elepay-ipn-sandbox.postman_collection.json\"");
            send(x, 200, "application/json", postmanCollection(manifestPath, participant).getBytes(StandardCharsets.UTF_8));
            return;
        }
        if ("POST".equals(method) && "/api/sandbox/try".equals(path)) {
            handleTryIt(x, reads, translator, participant, scope);
            return;
        }
        if ("GET".equals(method) && "/session".equals(path)) {
            String session = """
                {"schema":"ipn-portal-session-v1","identity":{"displayName":"%s (Open Sandbox)","scope":"%s"},
                "environment":"open-sandbox","views":["participant"],"endpoints":{"participant":{
                "liquidity":"/read/liquidity","events":"/read/events","risk":"/read/risk",
                "liquidityAlerts":"/read/alerts","directory":"/read/directory"}},
                "inquiries":{"request":"/inquiry/request","review":"/inquiry/review","finality":"/inquiry/finality",
                "claimStatus":"/inquiry/claimStatus","claimResult":"/inquiry/claimResult","claimLocalDispatch":"/inquiry/claimLocalDispatch"}}
                """.formatted(participant, scope);
            send(x, 200, "application/json", session.getBytes(StandardCharsets.UTF_8));
            return;
        }
        if (!scope.equals(x.getRequestHeaders().getFirst("X-IPN-Portal-Scope"))) {
            send(x, 403, "application/json", "{\"error\":\"scope_mismatch\"}".getBytes(StandardCharsets.UTF_8));
            return;
        }
        if ("GET".equals(method) && READS.containsKey(path)) {
            if (query != null && !query.matches("cursor=(0|[1-9][0-9]{0,18})")) {
                send(x, 400, "application/json", "{\"error\":\"invalid_cursor\"}".getBytes(StandardCharsets.UTF_8));
                return;
            }
            String cursor = query == null ? "0" : query.substring(7);
            send(x, 200, "application/json", reads.section(READS.get(path), scope, cursor).getBytes(StandardCharsets.UTF_8));
            return;
        }
        if ("POST".equals(method) && INQUIRIES.containsKey(path)) {
            if (!"read-only-inquiry".equals(x.getRequestHeaders().getFirst("X-IPN-Portal-Intent"))) {
                send(x, 403, "application/json", "{\"error\":\"intent_required\"}".getBytes(StandardCharsets.UTF_8));
                return;
            }
            String body = new String(x.getRequestBody().readNBytes(1024), StandardCharsets.UTF_8);
            var m = INQUIRY_BODY.matcher(body);
            if (!m.matches()) {
                send(x, 400, "application/json", "{\"error\":\"invalid_request\"}".getBytes(StandardCharsets.UTF_8));
                return;
            }
            send(x, 200, "application/json", reads.inquiry(INQUIRIES.get(path), scope, m.group(2)).getBytes(StandardCharsets.UTF_8));
            return;
        }
        send(x, 404, "application/json", "{\"error\":\"not_found\"}".getBytes(StandardCharsets.UTF_8));
    }

    private static void handleApiKeyRequest(HttpExchange x, String method, String path, PortalReads reads, Iso8583Translator translator, String participant, String scope) throws Exception {
        String op = switch (method + " " + path) {
            case "GET /sandbox-api/v1/liquidity" -> "liquidity";
            case "GET /sandbox-api/v1/participants" -> "directory";
            case "GET /sandbox-api/v1/events" -> "events";
            case "GET /sandbox-api/v1/risk/customer-alerts" -> "risk";
            case "GET /sandbox-api/v1/liquidity/alerts" -> "alerts";
            case "POST /sandbox-api/v1/iso8583/translate" -> "translate-8583";
            default -> null;
        };
        if (op == null) {
            send(x, 404, "application/json", "{\"error\":\"unknown_sandbox_endpoint\"}".getBytes(StandardCharsets.UTF_8));
            return;
        }
        String body = "POST".equals(method) ? new String(x.getRequestBody().readNBytes(4096), StandardCharsets.UTF_8) : "";
        executeOperation(x, op, body, reads, translator, participant, scope);
    }

    private static void handleTryIt(HttpExchange x, PortalReads reads, Iso8583Translator translator, String participant, String scope) throws Exception {
        String body = new String(x.getRequestBody().readNBytes(4096), StandardCharsets.UTF_8);
        String op = jsonField(body, "operation");
        if (op == null || op.isBlank()) {
            send(x, 400, "application/json", "{\"error\":\"missing_operation\"}".getBytes(StandardCharsets.UTF_8));
            return;
        }
        executeOperation(x, op, body, reads, translator, participant, scope);
    }

    private static void executeOperation(HttpExchange x, String op, String body, PortalReads reads, Iso8583Translator translator, String participant, String scope) throws Exception {
        long t0 = System.nanoTime();
        if (TRY_READS.containsKey(op)) {
            String envelope = reads.section(TRY_READS.get(op), scope, "0");
            long elapsedMs = (System.nanoTime() - t0) / 1_000_000L;
            Matcher m = NATIVE_B64.matcher(envelope);
            String decoded = m.find() ? new String(Base64.getDecoder().decode(m.group(1)), StandardCharsets.UTF_8) : envelope;
            String out = "{\"httpStatus\":200,\"operation\":" + quote(op) + ",\"participant\":" + quote(participant) +
                ",\"transport\":\"TLS 1.3 mTLS\",\"verifiedBy\":\"ML-DSA-65 + ECDSA-P256\",\"elapsedMs\":" + elapsedMs +
                ",\"response\":" + decoded + "}";
            send(x, 200, "application/json", out.getBytes(StandardCharsets.UTF_8));
            return;
        }
        if ("translate-8583".equals(op)) {
            String sender = nonBlank(jsonField(body, "sender"), participant);
            String receiver = nonBlank(jsonField(body, "receiver"), "WALLET-GAMMA");
            String amountStr = nonBlank(jsonField(body, "amount"), "250.75");
            String fromAcct = nonBlank(jsonField(body, "debtorAccount"), "ACCT-001001");
            String toAcct = nonBlank(jsonField(body, "creditorAccount"), "233240000001");
            if (!sender.matches("[A-Za-z0-9][A-Za-z0-9_-]{0,31}") || !receiver.matches("[A-Za-z0-9][A-Za-z0-9_-]{0,31}")
                || !amountStr.matches("[0-9]{1,10}(?:\\.[0-9]{1,2})?")
                || !fromAcct.matches("[A-Za-z0-9_-]{4,34}") || !toAcct.matches("[A-Za-z0-9_-]{4,34}")) {
                send(x, 400, "application/json", "{\"error\":\"invalid_iso8583_parameters\"}".getBytes(StandardCharsets.UTF_8));
                return;
            }
            BigDecimal minor = new BigDecimal(amountStr).movePointRight(2);
            if (minor.signum() <= 0) {
                send(x, 400, "application/json", "{\"error\":\"amount_must_be_positive\"}".getBytes(StandardCharsets.UTF_8));
                return;
            }
            String de4 = String.format("%012d", minor.longValueExact());
            Instant now = Instant.now();
            UUID uetr = UUID.randomUUID();
            String stan = String.format("%06d", Math.abs(uetr.hashCode()) % 1_000_000);
            String rrn = "SBX" + String.format("%09d", Math.abs((int) (now.toEpochMilli() % 1_000_000_000L)));
            var iso8583 = Iso8583Message.builder("0200")
                .field(3, Iso8583Translator.PROC_CREDIT)
                .field(4, de4)
                .field(7, ISO8583_TS.format(now))
                .field(11, stan)
                .field(32, sender)
                .field(33, receiver)
                .field(37, rrn)
                .field(48, "UETR=" + uetr + ";MSGID=SBX-" + stan + ";E2E=E2E-" + stan + ";TXID=TX-" + stan + ";DBTR=Sandbox Sender;CDTR=Sandbox Receiver;CH=DIGITAL;PAYEE_ADDED=UNKNOWN")
                .field(49, Iso8583Translator.GHS_NUMERIC)
                .field(102, fromAcct)
                .field(103, toAcct)
                .build();
            byte[] wire = iso8583.encode();
            var translated = translator.toIso20022(wire, sender, now);
            long elapsedMs = (System.nanoTime() - t0) / 1_000_000L;
            String out = "{\"httpStatus\":200,\"operation\":\"iso8583-to-pacs008\",\"elapsedMs\":" + elapsedMs +
                ",\"iso8583Wire\":" + quote(new String(wire, StandardCharsets.US_ASCII)) +
                ",\"iso20022Version\":" + quote(translated.version()) +
                ",\"iso20022Xml\":" + quote(translated.xml()) + "}";
            send(x, 200, "application/json", out.getBytes(StandardCharsets.UTF_8));
            return;
        }
        send(x, 400, "application/json", "{\"error\":\"unsupported_operation\"}".getBytes(StandardCharsets.UTF_8));
    }

    private static String sha256Hex(String input) throws Exception {
        byte[] digest = java.security.MessageDigest.getInstance("SHA-256").digest(input.getBytes(StandardCharsets.UTF_8));
        return java.util.HexFormat.of().formatHex(digest);
    }

    /** Returns strictly public sandbox metadata (no file paths, keys, keystores, or DB URLs). */
    private static String publicSandboxInfo(Path manifestPath, String activeParticipant) throws IOException {
        List<String> rows = new ArrayList<>();
        if (Files.isRegularFile(manifestPath)) {
            String raw = Files.readString(manifestPath, StandardCharsets.UTF_8);
            Matcher m = PARTICIPANT_ENTRY.matcher(raw);
            while (m.find()) {
                rows.add("{\"id\":\"" + m.group(1) + "\",\"type\":\"" + m.group(2) + "\",\"name\":\"" + m.group(3) +
                    "\",\"gatewayUrl\":\"" + m.group(4) + "\",\"initialLiquidityGhs\":\"" + m.group(5) + "\"}");
            }
        }
        return "{\"mode\":\"open-sandbox\",\"activePortalParticipant\":" + quote(activeParticipant) + ",\"participants\":[" + String.join(",", rows) + "]}";
    }

    private static String postmanCollection(Path manifestPath, String participant) throws IOException {
        String baseUrl = "https://localhost:19443";
        if (Files.isRegularFile(manifestPath)) {
            Matcher m = PARTICIPANT_ENTRY.matcher(Files.readString(manifestPath, StandardCharsets.UTF_8));
            if (m.find()) baseUrl = m.group(4);
        }
        return """
            {
              "info": {
                "name": "ELEPAY-IPN Open Sandbox",
                "description": "Ready-to-import Postman collection for ELEPAY-IPN TLS 1.3 mTLS + ML-DSA-65/ECDSA-P256 endpoints.",
                "schema": "https://schema.getpostman.com/json/collection/v2.1.0/collection.json"
              },
              "variable": [
                {"key": "gatewayUrl", "value": %s},
                {"key": "participantId", "value": %s},
                {"key": "keyId", "value": "sandbox-1"}
              ],
              "item": [
                {"name": "Get Settlement Liquidity", "request": {"method": "GET", "url": "{{gatewayUrl}}/v1/liquidity", "header": [{"key": "X-IPN-Participant", "value": "{{participantId}}"}, {"key": "X-IPN-Key-Id", "value": "{{keyId}}"}, {"key": "X-IPN-Operation", "value": "ipn.liquidity"}]}},
                {"name": "List Participant Directory", "request": {"method": "GET", "url": "{{gatewayUrl}}/v1/participants", "header": [{"key": "X-IPN-Participant", "value": "{{participantId}}"}, {"key": "X-IPN-Key-Id", "value": "{{keyId}}"}, {"key": "X-IPN-Operation", "value": "ipn.directory.list"}]}},
                {"name": "Fetch Event Stream", "request": {"method": "GET", "url": "{{gatewayUrl}}/v1/events", "header": [{"key": "X-IPN-Participant", "value": "{{participantId}}"}, {"key": "X-IPN-Key-Id", "value": "{{keyId}}"}, {"key": "X-IPN-Operation", "value": "ipn.events"}]}},
                {"name": "Fetch Customer Risk Alerts", "request": {"method": "GET", "url": "{{gatewayUrl}}/v1/risk/customer-alerts", "header": [{"key": "X-IPN-Participant", "value": "{{participantId}}"}, {"key": "X-IPN-Key-Id", "value": "{{keyId}}"}, {"key": "X-IPN-Operation", "value": "ipn.customer.alerts"}]}},
                {"name": "Submit ISO 20022 Credit Transfer (pacs.008)", "request": {"method": "POST", "url": "{{gatewayUrl}}/v1/messages", "header": [{"key": "X-IPN-Participant", "value": "{{participantId}}"}, {"key": "X-IPN-Key-Id", "value": "{{keyId}}"}, {"key": "X-IPN-Operation", "value": "pacs.008"}, {"key": "Content-Type", "value": "application/xml"}], "body": {"mode": "raw", "raw": "<!-- Signed ISO 20022 BAH + pacs.008.001.08 envelope -->"}}}
              ]
            }
            """.formatted(quote(baseUrl), quote(participant));
    }

    private static String jsonField(String json, String key) {
        Matcher m = Pattern.compile("\"" + Pattern.quote(key) + "\"\\s*:\\s*\"([^\"]{0,200})\"").matcher(json);
        return m.find() ? m.group(1) : null;
    }

    private static String nonBlank(String value, String fallback) {
        return (value == null || value.isBlank()) ? fallback : value.trim();
    }

    private static String quote(String s) {
        StringBuilder b = new StringBuilder("\"");
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            switch (c) {
                case '"' -> b.append("\\\"");
                case '\\' -> b.append("\\\\");
                case '\n' -> b.append("\\n");
                case '\r' -> b.append("\\r");
                case '\t' -> b.append("\\t");
                default -> {
                    if (c < 0x20) b.append(String.format("\\u%04x", (int) c));
                    else b.append(c);
                }
            }
        }
        return b.append('"').toString();
    }

    private static SSLContext mutualTls(Path ksPath, Path tsPath, char[] pass) throws Exception {
        KeyStore ks = KeyStore.getInstance("PKCS12");
        try (var in = Files.newInputStream(ksPath)) { ks.load(in, pass); }
        KeyStore ts = KeyStore.getInstance("PKCS12");
        try (var in = Files.newInputStream(tsPath)) { ts.load(in, pass); }
        KeyManagerFactory kmf = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm());
        kmf.init(ks, pass);
        TrustManagerFactory tmf = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm());
        tmf.init(ts);
        SSLContext ctx = SSLContext.getInstance("TLSv1.3");
        ctx.init(kmf.getKeyManagers(), tmf.getTrustManagers(), null);
        return ctx;
    }

    private static void send(HttpExchange x, int status, String type, byte[] body) throws IOException {
        var h = x.getResponseHeaders();
        h.set("Content-Type", type + "; charset=utf-8");
        h.set("Cache-Control", "no-store");
        h.set("X-Content-Type-Options", "nosniff");
        h.set("Content-Security-Policy", "default-src 'self'; script-src 'self'; style-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'");
        x.sendResponseHeaders(status, body.length);
        x.getResponseBody().write(body);
    }
}
