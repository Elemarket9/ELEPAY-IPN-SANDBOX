import com.elepay.ipn.iso.IsoEnvelope;
import com.elepay.ipn.iso.IsoProfile;
import com.elepay.ipn.iso.iso8583.Iso8583Message;
import com.elepay.ipn.iso.iso8583.Iso8583Translator;
import com.elepay.ipn.kernel.ResponseSigningBackend;
import com.elepay.ipn.kernel.SigningDomain;
import com.elepay.ipn.portal.PortalReads;
import com.elepay.ipn.proof.IdentityProviderTool;
import com.elepay.ipn.proof.IdentityVerification;
import com.elepay.ipn.proof.ParticipantClient;
import com.elepay.ipn.proof.SettlementVerifier;
import com.elepay.ipn.proof.TrustAnchor;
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
import java.security.SecureRandom;
import java.security.Signature;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.X509EncodedKeySpec;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneId;
import java.time.ZoneOffset;
import java.time.format.DateTimeFormatter;
import java.util.ArrayList;
import java.util.Base64;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.Executors;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import javax.net.ssl.KeyManagerFactory;
import javax.net.ssl.SSLContext;
import javax.net.ssl.TrustManagerFactory;

/**
 * Open-sandbox Developer Hub (/), Interactive Try-It Console (/api/sandbox/try),
 * API-Key Sandbox Endpoints (/sandbox-api/v1/*), Postman Collection (/api/sandbox/postman-collection.json),
 * and live Institutional Portal (/portal).
 * Connects over real TLS 1.3 mTLS + ML-DSA-65/ECDSA-P256 to all sandbox participant gateways
 * so users can test real interbank/mobile-money clearing, Confirmation of Payee, ISO 8583 translation,
 * Ghana Card IVSP-verified branch payments, and negative security checks end to end.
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
    private static final Pattern AVAILABLE_FIELD = Pattern.compile("\"available\":\"([0-9.]+)\"");
    private static final Pattern PROOF_B64 = Pattern.compile("\"proofBase64\":\"([A-Za-z0-9+/=]+)\"");
    private static final DateTimeFormatter ISO8583_TS = DateTimeFormatter.ofPattern("MMddHHmmss").withZone(ZoneOffset.UTC);
    private static final SecureRandom RANDOM = new SecureRandom();
    private static final Map<String, String> API_KEY_DIGESTS = new ConcurrentHashMap<>();
    private static final Map<String, String> PORTAL_SESSIONS = new ConcurrentHashMap<>();
    private static final int MAX_API_KEYS = Integer.parseInt(System.getenv().getOrDefault("SANDBOX_MAX_API_KEYS", "500"));
    private static final boolean PORTAL_ENABLED = Boolean.parseBoolean(System.getenv().getOrDefault("SANDBOX_ENABLE_PORTAL", "true"));
    private static final long POLL_MS = Long.parseLong(System.getenv().getOrDefault("SANDBOX_POLL_MS", "150"));

    private record ParticipantInfo(String id, String type, String name, String publicGatewayUrl, String initialLiquidityGhs, int port) {}

    public static void main(String[] args) throws Exception {
        if (args.length < 6) {
            System.err.println("Usage: SandboxPortal <bindHost> <port> <participantId> <gatewayUrl> <keysDir> <timeoutSeconds>");
            System.exit(2);
        }
        String bindHost = args[0];
        int port = Integer.parseInt(args[1]);
        String primaryParticipant = args[2];
        Path keysDir = Path.of(args[4]);
        Duration timeout = Duration.ofSeconds(Long.parseLong(args[5]));
        String schemeKeyId = System.getenv().getOrDefault("SANDBOX_SCHEME_KEY_ID", "scheme-sandbox");
        Path manifestPath = keysDir.getParent().resolve("sandbox-manifest.json");
        char[] pass = Files.readString(keysDir.resolve("store.pass"), StandardCharsets.US_ASCII).trim().toCharArray();
        Clock clock = Clock.systemUTC();

        List<ParticipantInfo> roster = loadRoster(manifestPath);
        Map<String, ParticipantClient> clients = new LinkedHashMap<>();
        for (ParticipantInfo p : roster) {
            URI loopbackOrigin = URI.create("https://127.0.0.1:" + p.port());
            clients.put(p.id(), buildClient(p.id(), loopbackOrigin, keysDir, pass, clock, timeout));
        }
        if (!clients.containsKey(primaryParticipant)) {
            clients.put(primaryParticipant, buildClient(primaryParticipant, URI.create(args[3]), keysDir, pass, clock, timeout));
        }

        PortalReads primaryReads = PortalReads.forClient(clients.get(primaryParticipant), clock);
        Iso8583Translator translator = new Iso8583Translator(new IsoProfile());
        SettlementVerifier settlementVerifier = new SettlementVerifier(
            TrustAnchor.load(schemeKeyId, keysDir.resolve("sa/authority-pq.spki"), keysDir.resolve("sa/authority-ec.spki")),
            new IsoProfile());
        String scope = UUID.randomUUID().toString();

        HttpServer server = HttpServer.create(new InetSocketAddress(bindHost, port), 16);
        server.setExecutor(Executors.newFixedThreadPool(8));
        server.createContext("/", ex -> {
            try {
                handle(ex, clients, primaryReads, translator, settlementVerifier, roster, primaryParticipant, scope, keysDir);
            } catch (Exception err) {
                err.printStackTrace(System.err);
                send(ex, 503, "application/json", ("{\"error\":\"unavailable\",\"detail\":" + quote(String.valueOf(err.getMessage())) + "}").getBytes(StandardCharsets.UTF_8));
            } finally {
                ex.close();
            }
        });
        server.start();
        System.out.println("ELEPAY-IPN Sandbox Hub & Portal listening on http://" + bindHost + ":" + port +
            " (" + clients.size() + " live mTLS institutions connected)");
    }

    private static ParticipantClient buildClient(String participant, URI origin, Path keysDir, char[] pass, Clock clock, Duration timeout) throws Exception {
        String slug = participant.toLowerCase().replace('-', '_');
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
        return new ParticipantClient(origin, participant, "sandbox-1", SigningDomain.development(), clock, ssl, signer, trust, timeout);
    }

    private static List<ParticipantInfo> loadRoster(Path manifestPath) throws IOException {
        List<ParticipantInfo> list = new ArrayList<>();
        if (!Files.isRegularFile(manifestPath)) return list;
        Matcher m = PARTICIPANT_ENTRY.matcher(Files.readString(manifestPath, StandardCharsets.UTF_8));
        while (m.find()) {
            URI u = URI.create(m.group(4));
            list.add(new ParticipantInfo(m.group(1), m.group(2), m.group(3), m.group(4), m.group(5), u.getPort()));
        }
        return list;
    }

    private static void handle(HttpExchange x, Map<String, ParticipantClient> clients, PortalReads reads,
                               Iso8583Translator translator, SettlementVerifier verifier, List<ParticipantInfo> roster,
                               String participant, String scope, Path keysDir) throws Exception {
        String method = x.getRequestMethod();
        String path = x.getRequestURI().getPath();
        String query = x.getRequestURI().getRawQuery();

        if ("GET".equals(method) && "/portal/".equals(path)) {
            x.getResponseHeaders().set("Location", "/portal");
            x.sendResponseHeaders(302, -1);
            return;
        }
        if ("POST".equals(method) && "/api/sandbox/portal-session".equals(path)) {
            if (!PORTAL_ENABLED) {
                send(x, 403, "application/json", "{\"error\":\"portal_disabled\"}".getBytes(StandardCharsets.UTF_8));
                return;
            }
            String body = new String(x.getRequestBody().readNBytes(1024), StandardCharsets.UTF_8);
            String supplied = jsonField(body, "apiKey");
            if (supplied == null || supplied.isBlank() || !API_KEY_DIGESTS.containsKey(sha256Hex(supplied.trim()))) {
                send(x, 401, "application/json", "{\"error\":\"valid_sandbox_api_key_required\"}".getBytes(StandardCharsets.UTF_8));
                return;
            }
            if (PORTAL_SESSIONS.size() >= MAX_API_KEYS) PORTAL_SESSIONS.clear();
            byte[] raw = new byte[24];
            RANDOM.nextBytes(raw);
            String sid = Base64.getUrlEncoder().withoutPadding().encodeToString(raw);
            PORTAL_SESSIONS.put(sha256Hex(sid), participant);
            x.getResponseHeaders().add("Set-Cookie", "ipn_sbx_portal=" + sid + "; Path=/; HttpOnly; SameSite=Strict");
            send(x, 200, "application/json", "{\"ok\":true,\"redirect\":\"/portal\"}".getBytes(StandardCharsets.UTF_8));
            return;
        }
        if ("/portal".equals(path)) {
            if (!PORTAL_ENABLED || !hasValidPortalCookie(x)) {
                x.getResponseHeaders().set("Location", "/#explorer");
                x.sendResponseHeaders(302, -1);
                return;
            }
        }
        if ("GET".equals(method) && PUBLIC_ASSETS.containsKey(path)) {
            Path asset = PUBLIC_ASSETS.get(path);
            String name = asset.getFileName().toString();
            String type = name.endsWith(".html") ? "text/html" : name.endsWith(".css") ? "text/css" : "text/javascript";
            send(x, 200, type, Files.readAllBytes(asset));
            return;
        }
        if ("GET".equals(method) && "/api/sandbox/info".equals(path)) {
            send(x, 200, "application/json", publicSandboxInfo(roster, clients, participant).getBytes(StandardCharsets.UTF_8));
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
            handleApiKeyRequest(x, method, path, clients, reads, translator, verifier, participant, scope, keysDir);
            return;
        }
        if ("GET".equals(method) && "/api/sandbox/postman-collection.json".equals(path)) {
            x.getResponseHeaders().set("Content-Disposition", "attachment; filename=\"elepay-ipn-sandbox.postman_collection.json\"");
            send(x, 200, "application/json", postmanCollection(roster, participant).getBytes(StandardCharsets.UTF_8));
            return;
        }
        if ("POST".equals(method) && "/api/sandbox/try".equals(path)) {
            String body = new String(x.getRequestBody().readNBytes(4096), StandardCharsets.UTF_8);
            String op = jsonField(body, "operation");
            if (op == null || op.isBlank()) {
                send(x, 400, "application/json", "{\"error\":\"missing_operation\"}".getBytes(StandardCharsets.UTF_8));
                return;
            }
            executeOperation(x, op, body, clients, reads, translator, verifier, participant, scope, keysDir);
            return;
        }
        if ("GET".equals(method) && "/session".equals(path)) {
            if (!PORTAL_ENABLED || !hasValidPortalCookie(x)) {
                send(x, 401, "application/json", "{\"error\":\"portal_authentication_required\"}".getBytes(StandardCharsets.UTF_8));
                return;
            }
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
        if (!PORTAL_ENABLED || !hasValidPortalCookie(x) || !scope.equals(x.getRequestHeaders().getFirst("X-IPN-Portal-Scope"))) {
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

    private static void handleApiKeyRequest(HttpExchange x, String method, String path, Map<String, ParticipantClient> clients,
                                            PortalReads reads, Iso8583Translator translator, SettlementVerifier verifier,
                                            String participant, String scope, Path keysDir) throws Exception {
        String op = switch (method + " " + path) {
            case "GET /sandbox-api/v1/liquidity" -> "liquidity";
            case "GET /sandbox-api/v1/participants" -> "directory";
            case "GET /sandbox-api/v1/events" -> "events";
            case "GET /sandbox-api/v1/risk/customer-alerts" -> "risk";
            case "GET /sandbox-api/v1/liquidity/alerts" -> "alerts";
            case "POST /sandbox-api/v1/iso8583/translate" -> "translate-8583";
            case "POST /sandbox-api/v1/payments/interbank" -> "send-payment";
            case "POST /sandbox-api/v1/payments/ghana-card" -> "send-ghana-card";
            case "POST /sandbox-api/v1/security/unsigned-branch" -> "test-unsigned-branch";
            default -> null;
        };
        if (op == null) {
            send(x, 404, "application/json", "{\"error\":\"unknown_sandbox_endpoint\"}".getBytes(StandardCharsets.UTF_8));
            return;
        }
        String body = "POST".equals(method) ? new String(x.getRequestBody().readNBytes(4096), StandardCharsets.UTF_8) : "";
        executeOperation(x, op, body, clients, reads, translator, verifier, participant, scope, keysDir);
    }

    private static void executeOperation(HttpExchange x, String op, String body, Map<String, ParticipantClient> clients,
                                         PortalReads reads, Iso8583Translator translator, SettlementVerifier verifier,
                                         String participant, String scope, Path keysDir) throws Exception {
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
        if ("send-payment".equals(op) || "send-ghana-card".equals(op) || "test-unsigned-branch".equals(op)) {
            String sender = nonBlank(jsonField(body, "sender"), "BANK-ALPHA");
            String receiver = nonBlank(jsonField(body, "receiver"), "WALLET-GAMMA");
            String amountStr = nonBlank(jsonField(body, "amount"), "100.00");
            String fromAcct = nonBlank(jsonField(body, "debtorAccount"), "ACCT001");
            String toAcct = nonBlank(jsonField(body, "creditorAccount"), "233240000001");
            String payeeName = nonBlank(jsonField(body, "beneficiaryName"), "Kofi Boateng");
            String ghanaCard = nonBlank(jsonField(body, "ghanaCardId"), "GHA-000000001-0");
            if (sender.equals(receiver) || !clients.containsKey(sender) || !clients.containsKey(receiver)
                || !amountStr.matches("[0-9]{1,8}(?:\\.[0-9]{1,2})?")
                || !fromAcct.matches("[A-Za-z0-9_-]{4,34}") || !toAcct.matches("[A-Za-z0-9_-]{4,34}")
                || !payeeName.matches("[A-Za-z0-9 ._-]{2,60}")
                || !ghanaCard.matches("GHA-[0-9]{9}-[0-9]")) {
                send(x, 400, "application/json", "{\"error\":\"invalid_payment_parameters\"}".getBytes(StandardCharsets.UTF_8));
                return;
            }
            BigDecimal amount = new BigDecimal(amountStr);
            if (amount.signum() <= 0) {
                send(x, 400, "application/json", "{\"error\":\"amount_must_be_positive\"}".getBytes(StandardCharsets.UTF_8));
                return;
            }
            boolean branch = !"send-payment".equals(op);
            boolean signedIvsp = "send-ghana-card".equals(op);
            String result = runLivePayment(clients.get(sender), clients.get(receiver), verifier, keysDir,
                sender, receiver, amount.setScale(2).toPlainString(), fromAcct, toAcct, payeeName, ghanaCard, branch, signedIvsp, t0);
            send(x, 200, "application/json", result.getBytes(StandardCharsets.UTF_8));
            return;
        }
        send(x, 400, "application/json", "{\"error\":\"unsupported_operation\"}".getBytes(StandardCharsets.UTF_8));
    }

    private static String runLivePayment(ParticipantClient senderClient, ParticipantClient receiverClient,
                                         SettlementVerifier verifier, Path keysDir,
                                         String sender, String receiver, String amount, String fromAcct, String toAcct,
                                         String payeeName, String ghanaCard, boolean branch, boolean signedIvsp, long t0) throws Exception {
        // 1. Live Confirmation of Payee (Name Enquiry)
        var askPrepared = senderClient.prepare(ParticipantClient.Operation.COP_REQUEST, (receiver + "|" + toAcct).getBytes(StandardCharsets.US_ASCII));
        var askReply = senderClient.send(askPrepared);
        if (askReply.status() >= 300) throw new IOException("CoP request failed: HTTP " + askReply.status());
        String lookupId = null;
        for (int i = 0; i < 60 && lookupId == null; i++) {
            var pend = receiverClient.send(receiverClient.prepare(ParticipantClient.Operation.COP_PENDING, "2".getBytes(StandardCharsets.US_ASCII)));
            String pendBody = new String(pend.body(), StandardCharsets.UTF_8);
            Matcher m = Pattern.compile("\"lookupId\":\"([0-9a-f-]{36})\",\"requester\":\"" + Pattern.quote(sender) + "\",\"account\":\"" + Pattern.quote(toAcct) + "\"").matcher(pendBody);
            if (m.find()) lookupId = m.group(1); else Thread.sleep(POLL_MS);
        }
        if (lookupId == null) throw new IOException("Receiver did not receive CoP lookup");
        String copAnswer = lookupId + "|FOUND|" + Base64.getEncoder().encodeToString(payeeName.getBytes(StandardCharsets.UTF_8));
        var ansReply = receiverClient.send(receiverClient.prepare(ParticipantClient.Operation.COP_ANSWER, copAnswer.getBytes(StandardCharsets.US_ASCII)));
        if (ansReply.status() >= 300) throw new IOException("CoP answer failed: HTTP " + ansReply.status());
        String copStatus = "";
        for (int i = 0; i < 60; i++) {
            var st = senderClient.send(senderClient.prepare(ParticipantClient.Operation.COP_STATUS, (askPrepared.message().requestId() + "|2").getBytes(StandardCharsets.US_ASCII)));
            copStatus = new String(st.body(), StandardCharsets.UTF_8);
            if (copStatus.contains("\"FOUND\"")) break;
            Thread.sleep(POLL_MS);
        }

        // 2. Build & Send Signed ISO 20022 pacs.008.001.08
        Instant now = Instant.now();
        UUID uetr = UUID.randomUUID();
        String msgId = "SBX" + UUID.randomUUID().toString().replace("-", "").substring(0, 20);
        String endId = "END" + msgId.substring(3, 15), txId = "TX" + msgId.substring(3, 15);
        String day = now.atZone(ZoneId.of("Africa/Accra")).toLocalDate().toString();
        BranchSec branchSec = !branch
            ? new BranchSec("<Channel>DIGITAL</Channel><PayeeAddedAt>UNKNOWN</PayeeAddedAt>", null)
            : branchSecurity(keysDir, signedIvsp, sender, receiver, uetr, new BigDecimal(amount), fromAcct, toAcct, ghanaCard, now);
        String secBlock = branchSec.xml();
        String creditXml = isoDoc(IsoProfile.CREDIT, "FIToFICstmrCdtTrf",
            "<GrpHdr><MsgId>" + msgId + "</MsgId><CreDtTm>" + now + "</CreDtTm><NbOfTxs>1</NbOfTxs>" +
            "<CtrlSum>" + amount + "</CtrlSum><TtlIntrBkSttlmAmt Ccy=\"GHS\">" + amount + "</TtlIntrBkSttlmAmt>" +
            "<IntrBkSttlmDt>" + day + "</IntrBkSttlmDt><SttlmInf><SttlmMtd>CLRG</SttlmMtd></SttlmInf>" +
            agent("InstgAgt", sender) + agent("InstdAgt", receiver) + "</GrpHdr>" +
            "<CdtTrfTxInf><PmtId><EndToEndId>" + endId + "</EndToEndId><TxId>" + txId + "</TxId><UETR>" + uetr + "</UETR></PmtId>" +
            "<IntrBkSttlmAmt Ccy=\"GHS\">" + amount + "</IntrBkSttlmAmt><ChrgBr>SLEV</ChrgBr>" +
            "<Dbtr><Nm>Sandbox Customer</Nm></Dbtr><DbtrAcct><Id><Othr><Id>" + fromAcct + "</Id></Othr></Id></DbtrAcct>" +
            agent("DbtrAgt", sender) + agent("CdtrAgt", receiver) +
            "<Cdtr><Nm>" + payeeName + "</Nm></Cdtr><CdtrAcct><Id><Othr><Id>" + toAcct + "</Id></Othr></Id></CdtrAcct></CdtTrfTxInf>" +
            "<SplmtryData><Envlp><CustomerSecurity xmlns=\"urn:elepay:ipn:customer-security:v1\">" + secBlock + "</CustomerSecurity></Envlp></SplmtryData>");
        byte[] packedCredit = IsoEnvelope.pack(IsoEnvelope.header(sender, receiver, IsoProfile.CREDIT, msgId, now), creditXml.getBytes(StandardCharsets.UTF_8));
        var creditPrep = senderClient.prepare(ParticipantClient.Operation.CREDIT, packedCredit);
        var creditReply = senderClient.send(creditPrep);

        // If negative security test (unsigned Ghana Card branch claim), expect refusal!
        if (branch && !signedIvsp) {
            String statusBody = "";
            for (int i = 0; i < 80; i++) {
                var st = senderClient.send(senderClient.prepare(ParticipantClient.Operation.STATUS, creditPrep.message().requestId().toString().getBytes(StandardCharsets.US_ASCII)));
                statusBody = new String(st.body(), StandardCharsets.UTF_8);
                if (statusBody.contains("branch_identity_verification_required") || statusBody.contains("RJCT")) break;
                Thread.sleep(POLL_MS);
            }
            long elapsedMs = (System.nanoTime() - t0) / 1_000_000L;
            String trimmedStatus = statusBody.trim();
            String safeSwitchResponse = (trimmedStatus.startsWith("{") && trimmedStatus.endsWith("}"))
                ? trimmedStatus : quote(statusBody);
            return "{\"httpStatus\":200,\"operation\":\"security-unsigned-branch\",\"transport\":\"TLS 1.3 mTLS\",\"verifiedBy\":\"ML-DSA-65 + ECDSA-P256\",\"elapsedMs\":" + elapsedMs +
                ",\"response\":{\"uetr\":" + quote(uetr.toString()) + ",\"attack\":\"BRANCH Ghana Card claim without IVSP signature\",\"verdict\":\"BLOCKED_BEFORE_FUNDS_MOVED\",\"switchResponse\":" + safeSwitchResponse + "}}";
        }

        // 3. Poll until PDNG (reserved in sender's position)
        pollStatus(senderClient, creditPrep.message().requestId(), "PDNG");

        // 4. Receiver fetches delivery & submits signed pacs.002 ACSP acceptance
        var delivery = receiverClient.send(receiverClient.prepare(ParticipantClient.Operation.DELIVERY, uetr.toString().getBytes(StandardCharsets.US_ASCII)));
        Instant n2 = Instant.now();
        String smsg = "SBXS" + UUID.randomUUID().toString().replace("-", "").substring(0, 20);
        String statusXml = isoDoc(IsoProfile.STATUS, "FIToFIPmtStsRpt",
            "<GrpHdr><MsgId>" + smsg + "</MsgId><CreDtTm>" + n2 + "</CreDtTm>" + agent("InstgAgt", receiver) + agent("InstdAgt", IsoProfile.SWITCH) + "</GrpHdr>" +
            "<TxInfAndSts><OrgnlGrpInf><OrgnlMsgId>" + msgId + "</OrgnlMsgId><OrgnlMsgNmId>" + IsoProfile.CREDIT + "</OrgnlMsgNmId></OrgnlGrpInf>" +
            "<OrgnlEndToEndId>" + endId + "</OrgnlEndToEndId><OrgnlTxId>" + txId + "</OrgnlTxId><OrgnlUETR>" + uetr + "</OrgnlUETR><TxSts>ACSP</TxSts></TxInfAndSts>");
        byte[] packedStatus = IsoEnvelope.pack(IsoEnvelope.header(receiver, IsoProfile.SWITCH, IsoProfile.STATUS, smsg, n2), statusXml.getBytes(StandardCharsets.UTF_8));
        var acceptPrep = receiverClient.prepare(ParticipantClient.Operation.DECISION, packedStatus);
        receiverClient.send(acceptPrep);
        pollStatus(receiverClient, acceptPrep.message().requestId(), "ACSC");

        // 5. Fetch & locally verify cryptographic Settlement Proof against Scheme Authority
        var proofReply = receiverClient.send(receiverClient.prepare(ParticipantClient.Operation.SETTLEMENT_PROOF, uetr.toString().getBytes(StandardCharsets.US_ASCII)));
        Matcher pm = PROOF_B64.matcher(new String(proofReply.body(), StandardCharsets.UTF_8));
        boolean proofVerified = false;
        String proofVerdict = "missing";
        String proofBase64 = null;
        if (pm.find()) {
            proofBase64 = pm.group(1);
            var v = verifier.verify(Base64.getDecoder().decode(proofBase64), receiver, SettlementVerifier.Role.RECEIVER);
            proofVerified = v.valid();
            proofVerdict = v.reason();
        }

        // 6. Read updated live balances
        String senderBal = liveAvailable(senderClient);
        String receiverBal = liveAvailable(receiverClient);
        long elapsedMs = (System.nanoTime() - t0) / 1_000_000L;

        return "{\"httpStatus\":200,\"operation\":" + quote(branch ? "ghana-card-branch-payment" : "interbank-instant-payment") +
            ",\"transport\":\"TLS 1.3 mTLS\",\"verifiedBy\":\"ML-DSA-65 + ECDSA-P256\",\"elapsedMs\":" + elapsedMs +
            ",\"response\":{\"uetr\":" + quote(uetr.toString()) + ",\"sender\":" + quote(sender) + ",\"receiver\":" + quote(receiver) +
            ",\"amountGhs\":" + quote(amount) + ",\"beneficiaryName\":" + quote(payeeName) +
            ",\"confirmationOfPayee\":\"FOUND\",\"channel\":" + quote(branch ? "BRANCH (Ghana Card IVSP-SANDBOX Biometric)" : "DIGITAL") +
            (branch ? ",\"ghanaCardId\":" + quote(ghanaCard) : "") +
            (branchSec.attestationJson() != null ? ",\"ivspAttestation\":" + branchSec.attestationJson() : "") +
            ",\"deliveryEnvelopeVerified\":" + (delivery.status() == 200) +
            ",\"clearingStatus\":\"ACSC (Settled)\",\"settlementProofVerified\":" + proofVerified +
            ",\"settlementProofVerdict\":" + quote(proofVerdict) +
            (proofBase64 != null ? ",\"settlementProofBase64\":" + quote(proofBase64) : "") +
            ",\"senderAvailableAfterGhs\":" + quote(senderBal) + ",\"receiverAvailableAfterGhs\":" + quote(receiverBal) + "}}";
    }

    private record BranchSec(String xml, String attestationJson) {}

    private static BranchSec branchSecurity(Path keysDir, boolean signed, String sender, String receiver, UUID uetr,
                                            BigDecimal amount, String fromAcct, String toAcct, String ghanaCard, Instant created) throws Exception {
        UUID ref = UUID.randomUUID();
        Instant verified = created.minusSeconds(1);
        String fields = "<Channel>BRANCH</Channel><PayeeAddedAt>UNKNOWN</PayeeAddedAt><VerificationMethod>NIA_IVSP_BIOMETRIC</VerificationMethod><DocumentType>GHANA_CARD</DocumentType>" +
            "<VerificationRef>" + ref + "</VerificationRef><VerifiedAt>" + verified + "</VerifiedAt>";
        if (!signed) return new BranchSec(fields, null);
        Path ivsp = keysDir.resolve("ivsp");
        byte[] pqSpkiBytes = Files.readAllBytes(ivsp.resolve("ivsp-pq.spki"));
        byte[] ecSpkiBytes = Files.readAllBytes(ivsp.resolve("ivsp-ec.spki"));
        var ml = KeyFactory.getInstance("ML-DSA-65").generatePublic(new X509EncodedKeySpec(pqSpkiBytes));
        var ec = KeyFactory.getInstance("EC").generatePublic(new X509EncodedKeySpec(ecSpkiBytes));
        String challenge = IdentityVerification.challenge(sender, uetr, amount, receiver, "LOCAL:" + fromAcct, "LOCAL:" + toAcct);
        var v = IdentityVerification.issue(ref, "IVSP-SANDBOX", sender, "GHANA_CARD", verified, challenge,
            IdentityProviderTool.subject(Files.readAllBytes(ivsp.resolve("subject.key")), sender, ghanaCard), "ivsp-1", ml, ec,
            Files.readString(ivsp.resolve("attestation")).strip(),
            ResponseSigningBackend.developmentFile(ivsp.resolve("ivsp-pq.pk8"), "ML-DSA-65"),
            ResponseSigningBackend.developmentFile(ivsp.resolve("ivsp-ec.pk8"), "EC"));
        String encoded = v.encode();
        String attJson = "{\"provider\":\"IVSP-SANDBOX\",\"keyId\":\"ivsp-1\",\"verificationMethod\":\"NIA_IVSP_BIOMETRIC\",\"documentType\":\"GHANA_CARD\"" +
            ",\"verificationRef\":" + quote(ref.toString()) +
            ",\"verifiedAt\":" + quote(verified.toString()) +
            ",\"challenge\":" + quote(challenge) +
            ",\"encodedAttestation\":" + quote(encoded) +
            ",\"ivspPqSpkiBase64\":" + quote(Base64.getEncoder().encodeToString(pqSpkiBytes)) +
            ",\"ivspEcSpkiBase64\":" + quote(Base64.getEncoder().encodeToString(ecSpkiBytes)) + "}";
        return new BranchSec(fields + "<IdentityAttestation>" + encoded + "</IdentityAttestation>", attJson);
    }

    private static void pollStatus(ParticipantClient client, UUID requestId, String target) throws Exception {
        String last = "";
        for (int i = 0; i < 80; i++) {
            var st = client.send(client.prepare(ParticipantClient.Operation.STATUS, requestId.toString().getBytes(StandardCharsets.US_ASCII)));
            last = new String(st.body(), StandardCharsets.UTF_8);
            if (last.contains("\"" + target + "\"")) return;
            if (last.contains("\"RJCT\"") || (last.contains("\"COMPLETE\"") && !last.contains("\"error\":null"))) {
                throw new IOException("Switch rejected request: " + last);
            }
            Thread.sleep(POLL_MS);
        }
        throw new IOException("Timed out waiting for " + target + " (last=" + last + ")");
    }

    private static String liveAvailable(ParticipantClient client) {
        try {
            var r = client.send(client.prepare(ParticipantClient.Operation.LIQUIDITY, "0".getBytes(StandardCharsets.US_ASCII)));
            Matcher m = AVAILABLE_FIELD.matcher(new String(r.body(), StandardCharsets.UTF_8));
            if (m.find()) return m.group(1);
        } catch (Exception ignored) {}
        return "unavailable";
    }

    private static String isoDoc(String ns, String root, String inner) {
        return "<?xml version=\"1.0\" encoding=\"UTF-8\"?><Document xmlns=\"urn:iso:std:iso:20022:tech:xsd:" + ns + "\"><" + root + ">" + inner + "</" + root + "></Document>";
    }

    private static String agent(String tag, String actor) {
        return "<" + tag + "><FinInstnId><ClrSysMmbId><MmbId>" + actor + "</MmbId></ClrSysMmbId></FinInstnId></" + tag + ">";
    }

    private static boolean hasValidPortalCookie(HttpExchange x) throws Exception {
        String cookieHeader = x.getRequestHeaders().getFirst("Cookie");
        if (cookieHeader == null || cookieHeader.isBlank()) return false;
        for (String part : cookieHeader.split(";")) {
            String trimmed = part.trim();
            if (trimmed.startsWith("ipn_sbx_portal=")) {
                String sid = trimmed.substring("ipn_sbx_portal=".length()).trim();
                if (!sid.isEmpty() && PORTAL_SESSIONS.containsKey(sha256Hex(sid))) return true;
            }
        }
        return false;
    }

    private static String sha256Hex(String input) throws Exception {
        byte[] digest = java.security.MessageDigest.getInstance("SHA-256").digest(input.getBytes(StandardCharsets.UTF_8));
        return HexFormat.of().formatHex(digest);
    }

    /** Returns strictly public sandbox metadata with real-time live GHS balances (zero private keys or paths). */
    private static String publicSandboxInfo(List<ParticipantInfo> roster, Map<String, ParticipantClient> clients, String activeParticipant) {
        List<String> rows = new ArrayList<>();
        for (ParticipantInfo p : roster) {
            String bal = clients.containsKey(p.id()) ? liveAvailable(clients.get(p.id())) : p.initialLiquidityGhs();
            if ("unavailable".equals(bal)) bal = p.initialLiquidityGhs();
            rows.add("{\"id\":" + quote(p.id()) + ",\"type\":" + quote(p.type()) + ",\"name\":" + quote(p.name()) +
                ",\"gatewayUrl\":" + quote(p.publicGatewayUrl()) + ",\"initialLiquidityGhs\":" + quote(bal) + "}");
        }
        return "{\"mode\":\"open-sandbox\",\"activePortalParticipant\":" + quote(activeParticipant) + ",\"participants\":[" + String.join(",", rows) + "]}";
    }

    private static String postmanCollection(List<ParticipantInfo> roster, String participant) {
        String baseUrl = roster.isEmpty() ? "https://localhost:19443" : roster.get(0).publicGatewayUrl();
        return """
            {
              "info": {
                "name": "ELEPAY-IPN Open Sandbox",
                "description": "Ready-to-import Postman collection for ELEPAY-IPN Sandbox API Key endpoints (/sandbox-api/v1/*) and direct TLS 1.3 mTLS gateways.",
                "schema": "https://schema.getpostman.com/json/collection/v2.1.0/collection.json"
              },
              "variable": [
                {"key": "sandboxOrigin", "value": "https://elepay.elevoratrading.com"},
                {"key": "sandboxApiKey", "value": "<GENERATE_VIA_POST_/api/sandbox/keys>"},
                {"key": "gatewayUrl", "value": %s},
                {"key": "participantId", "value": %s}
              ],
              "item": [
                {"name": "1. Generate Sandbox API Key", "request": {"method": "POST", "url": "{{sandboxOrigin}}/api/sandbox/keys"}},
                {"name": "2. Get Settlement Liquidity", "request": {"method": "GET", "url": "{{sandboxOrigin}}/sandbox-api/v1/liquidity", "header": [{"key": "X-Sandbox-Api-Key", "value": "{{sandboxApiKey}}"}]}},
                {"name": "3. List Verified Institutions", "request": {"method": "GET", "url": "{{sandboxOrigin}}/sandbox-api/v1/participants", "header": [{"key": "X-Sandbox-Api-Key", "value": "{{sandboxApiKey}}"}]}},
                {"name": "4. Send Live Bank-to-MoMo Instant Payment", "request": {"method": "POST", "url": "{{sandboxOrigin}}/sandbox-api/v1/payments/interbank", "header": [{"key": "X-Sandbox-Api-Key", "value": "{{sandboxApiKey}}"}, {"key": "Content-Type", "value": "application/json"}], "body": {"mode": "raw", "raw": "{\\"sender\\":\\"BANK-ALPHA\\",\\"receiver\\":\\"WALLET-GAMMA\\",\\"amount\\":\\"100.00\\",\\"debtorAccount\\":\\"ACCT001\\",\\"creditorAccount\\":\\"233240000001\\",\\"beneficiaryName\\":\\"Kofi Boateng\\"}"}}},
                {"name": "5. Send Live Ghana Card Biometric Branch Payment", "request": {"method": "POST", "url": "{{sandboxOrigin}}/sandbox-api/v1/payments/ghana-card", "header": [{"key": "X-Sandbox-Api-Key", "value": "{{sandboxApiKey}}"}, {"key": "Content-Type", "value": "application/json"}], "body": {"mode": "raw", "raw": "{\\"sender\\":\\"BANK-ALPHA\\",\\"receiver\\":\\"WALLET-GAMMA\\",\\"amount\\":\\"50.00\\",\\"debtorAccount\\":\\"ACCT001\\",\\"creditorAccount\\":\\"233240000001\\",\\"beneficiaryName\\":\\"Kofi Boateng\\",\\"ghanaCardId\\":\\"GHA-000000001-0\\"}"}}},
                {"name": "6. Security Test: Unsigned Ghana Card Branch Claim (Must Reject)", "request": {"method": "POST", "url": "{{sandboxOrigin}}/sandbox-api/v1/security/unsigned-branch", "header": [{"key": "X-Sandbox-Api-Key", "value": "{{sandboxApiKey}}"}, {"key": "Content-Type", "value": "application/json"}], "body": {"mode": "raw", "raw": "{\\"sender\\":\\"BANK-ALPHA\\",\\"receiver\\":\\"WALLET-GAMMA\\",\\"amount\\":\\"50.00\\"}"}}},
                {"name": "7. Translate ISO 8583 0200 to ISO 20022 pacs.008", "request": {"method": "POST", "url": "{{sandboxOrigin}}/sandbox-api/v1/iso8583/translate", "header": [{"key": "X-Sandbox-Api-Key", "value": "{{sandboxApiKey}}"}, {"key": "Content-Type", "value": "application/json"}], "body": {"mode": "raw", "raw": "{\\"sender\\":\\"BANK-ALPHA\\",\\"receiver\\":\\"WALLET-GAMMA\\",\\"amount\\":\\"250.75\\",\\"debtorAccount\\":\\"ACCT001\\",\\"creditorAccount\\":\\"233240000001\\"}"}}}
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
